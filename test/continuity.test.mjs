import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,generateKeyPairSync,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {execFileSync} from 'node:child_process';
import {openStore} from '../selfhost/store.mjs';
import {init} from '../selfhost/security/vault.mjs';
import {recovery} from '../selfhost/security/recovery.mjs';
import worker from '../selfhost/cloud/worker.mjs';
import {collector} from '../selfhost/cloud/sync.mjs';
import {screen} from '../selfhost/security/screen.mjs';
import {incoming} from '../public/desk/filter.js';
import {readMarker} from '../selfhost/cloud/trace.mjs';

const {privateKey:key,publicKey}=generateKeyPairSync('rsa',{modulusLength:3072});
const primary='local@example.test',sender='a@sender.test',day=86400000;
function fixture(t,opt={}){
 const root=mkdtempSync(join(tmpdir(),'srebi-continuity-')),master=randomBytes(32);
 const v=init(root,()=>master),copy=recovery(root);
 const path=join(root,'postroom.sqlite');
 openStore(path).close();
 const db=new DatabaseSync(path);
 db.exec("INSERT INTO domains VALUES('example.test','local-operator',1);INSERT INTO mailboxes VALUES('local@example.test','local-operator',1)");
 const cfg={key,primary,sender,receipts:true,mac:randomBytes(32)};
 const remote=new Map(),seen=[],ms=Date.now();
 let now=ms,fail=false,stall=false;
 const api={list:async()=>({keys:[...remote.keys()].filter(k=>!stall||k.startsWith('r1.'))}),
  remove:async k=>{
   if(fail===true)throw Error('offline');
   remote.delete(k);
   if(fail==='lost')throw Error('response lost');
   return true;
  },
  get:async k=>{seen.push(k);return remote.get(k)}};
 const env={TEST_FROM:sender,PRIMARY:primary,RECEIPT_DAYS:'30',INGRESS_MAC:cfg.mac.toString('base64'),
  PUBLIC_KEY:publicKey.export({type:'spki',format:'der'}).toString('base64'),
  BUFFER:{put:async(k,value,opts)=>{
   const marker=k.startsWith('r1.');
   if(!marker&&opt.drop)throw Error('write failed');
   assert.equal(opts.expirationTtl,marker?30*86400:604800);
   remote.set(k,marker||typeof value!=='string'?value:JSON.parse(value));
  }}};
 const start=()=>collector({root,cfg,verifyCopy:copy.verifiedReceipt,box:v,seal:v.seal,inspect:screen,connect:async()=>api,now:()=>now,capacity:()=>({hold:false})});
 let c=start();
 t.after(()=>{db.close();c.close();rmSync(root,{recursive:true,force:true})});
 async function receive(body='자료 확인'){
  const raw=Buffer.from('Authentication-Results: mx.cloudflare.net; dmarc=pass\r\nFrom: '+sender+'\r\nTo: '+primary+'\r\nSubject: trial\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'+body+'\r\n');
  await worker.email({from:sender,to:primary,raw,rawSize:raw.length,setReject:assert.fail},env);
  return raw;
 }
 function ack(){
  for(const {id,address,created,payload} of db.prepare('SELECT * FROM incoming WHERE payload IS NOT NULL').all()){
   const letter={...JSON.parse(v.open('in:'+id+':'+address,payload)),id,to:address,created};
   copy.put(incoming(letter));assert(copy.matches(letter));
   db.prepare('UPDATE incoming SET payload=NULL WHERE id=?').run(id);
  }
 }
 return {remote,receive,seen,db,ack,cfg,stall:b=>stall=b,fail:b=>fail=b,
  restart(){c.close();c=start()},snapshot:()=>c.snapshot(),
  async tick(delta=201000){now+=delta;await c.poll();return c.snapshot()},
  set:(enabled=true)=>c.archive.configure({enabled,limit:1048576}),
  export:(ids,format='eml')=>c.archive.output({ids,format},copy.canExport)};
}
test('signed attempt outlives an unseen packet and cannot be moved to another mailbox',async t=>{
 const x=fixture(t);await x.receive();
 const name=[...x.remote.keys()][0];
 assert(!name.includes('@'));assert(!name.includes('trial'));
 assert.throws(()=>readMarker(name,{...x.cfg,primary:'other@example.test'},Date.now()));
 assert.throws(()=>readMarker(name.slice(0,-1)+(name.endsWith('a')?'b':'a'),x.cfg,Date.now()));
 x.stall(true);
 const early=(await x.tick()).trace;assert.equal(early.checking,1);
 assert.equal(early.overdue,0);assert.equal(x.seen.length,0);
 assert.equal((await x.tick(6.25*day)).trace.soon,1);
 x.restart();
 const late=(await x.tick(day)).trace;
 assert.equal(late.overdue,1);assert.equal(late.confirmed,0);
 x.remote.clear();
 assert.equal((await x.tick(25*day)).trace.records,0);
});
test('a first write alone is an attempt, never an acceptance or a successful recovery',async t=>{
 const x=fixture(t,{drop:true});await assert.rejects(x.receive(),/write failed/);
 const r=(await x.tick(day)).trace;
 assert.equal(r.marked,1);assert.equal(r.pending,1);assert.equal(r.confirmed,0);
});
test('a delayed value resolves its marker, dedup preserves independent attempts and distinguishes local buffering',async t=>{
 const x=fixture(t);await x.receive();await x.receive();x.stall(true);
 assert.equal((await x.tick(day)).trace.pending,2);
 x.stall(false);assert.equal((await x.tick()).trace.pending,2);
 assert.equal((await x.tick(7*day)).trace.localOnly,2);
 x.ack();const s=(await x.tick()).trace;
 assert.equal(s.confirmed,2);assert.equal(s.delivered,1);assert.equal(s.cleaned,2);
 assert.equal(x.snapshot().originals.count,0);
});
test('opt-in MIME survives restart byte-for-byte, verified ACK gates EML and private Maildir export',async t=>{
 const x=fixture(t);x.set();
 const raw=await x.receive(),large=await x.receive('a'.repeat(69000));
 const ids=[raw,large].map(b=>createHash('sha256').update(primary+'\0').update(b).digest('hex'));
 assert.equal((await x.tick()).originals.count,2);
 const row=x.db.prepare('SELECT sealed FROM cloud_originals WHERE id=?').get(ids[0]);
 assert(!Buffer.from(row.sealed).includes('자료 확인'));
 assert.throws(()=>x.export([ids[0]]));x.restart();x.ack();
 x.fail(true);assert.equal((await x.tick()).errors,2);
 x.fail(false);const info=await x.tick();assert.equal(info.trace.cleaned,2);
 assert.deepEqual(x.export([ids[0]]),raw);assert.deepEqual(x.export([ids[1]]),large);
 assert.throws(()=>x.export([ids[0],ids[0]],'maildir'));
 assert.throws(()=>x.export(['../foo']));
 const bytes=x.export(ids,'maildir');
 const hashes=execFileSync('python3',['-I','-B','-c',`
import hashlib,io,sys,zipfile
z=zipfile.ZipFile(io.BytesIO(sys.stdin.buffer.read()))
assert z.testzip() is None
assert all((f.external_attr>>16)&0o077==0 for f in z.infolist())
assert all('Maildir/'+n+'/' in z.namelist() for n in ['tmp','cur','new'])
for name in z.namelist():
 if not name.endswith('/'):
  assert name.startswith('Maildir/new/')
  print(hashlib.sha256(z.read(name)).hexdigest())
`],{input:bytes}).toString().trim().split('\n');
 assert.deepEqual(hashes,[raw,large].map(b=>createHash('sha256').update(b).digest('hex')));
});
test('corrupt encrypted original blocks cleanup and export even after normal ACK',async t=>{
 const x=fixture(t);x.set();await x.receive();await x.tick();x.ack();
 const {id}=x.db.prepare('SELECT id FROM cloud_originals').get();
 x.db.exec('UPDATE cloud_originals SET sealed=zeroblob(100)');
 assert.throws(()=>x.export([id]));
 const s=await x.tick();assert.equal(s.errors,1);assert.equal(s.trace.cleaned,0);assert.equal(x.remote.size,2);
});
test('quarantined text cannot be exported and an archive quota cannot silently discard a delivery',async t=>{
 const x=fixture(t);x.set();await x.receive('verify your account');
 assert.equal((await x.tick()).originals.count,0);x.ack();await x.tick();
 const {id}=x.db.prepare('SELECT id FROM incoming').get();assert.throws(()=>x.export([id]));
 for(let i=0;i<12;i++)await x.receive(i+'x'.repeat(95000));
 const s=await x.tick();assert(s.archiveFull);assert(s.originals.count<12);assert.equal(s.trace.pending,12);
 x.set(false);const retry=await x.tick();assert.equal(retry.errors,0);
 assert.equal(retry.originals.count,s.originals.count);x.ack();
 assert.equal((await x.tick()).trace.confirmed,13);
});

import {trial} from '../selfhost/cloud/trial.mjs';
import {conversation,sendWarnings,fingerprint,distribution} from '../public/desk/continuity.js';
import {inspectLibrary} from '../selfhost/receive/library.mjs';
import {libraryHits} from '../public/desk/library.js';
test('standalone fault rehearsal drives all six stages offline',async()=>{
 const report=await trial();
 assert.equal(report.scope,'offline-simulation');
 assert.equal(Object.keys(report.checks).length,6);assert(report.ok);
});
test('conversation requires trusted participants and unique references, not similar subjects',()=>{
 const a={id:'a',folder:'inbox',fromMailbox:sender,to:primary,authentication:'cloudflare-dmarc',messageId:'<m@s.test>',subject:'hello',created:1};
 const b={id:'b',folder:'sent',from:primary,to:sender,inReplyTo:a.messageId,subject:'re: hello',created:2};
 const c={...a,id:'c',inReplyTo:'<b@example.test>',messageId:'<c@s.test>',created:3};
 const other={...a,id:'d',messageId:'<d@s.test>',inReplyTo:a.messageId};
 const items=[c,a,b,{...other,fromMailbox:'other@sender.test'},{...other,folder:'quarantine'},{...other,imported:true},{...other,authentication:'unverified'},{...other,inReplyTo:''}];
 assert.deepEqual(conversation(items,a),[a,b,c]);
 assert.deepEqual(conversation([...items,{...a,id:'ambiguous'}],a),[a]);
 assert.deepEqual(conversation(items,items[4]),[]);
});
test('send checks warn on omitted files and recent or uncertain duplicate without claiming placement',()=>{
 const msg={to:sender,from:primary,subject:'',body:'첨부드려요',created:10};
 const sent={...msg,folder:'sent',state:'uncertain'};
 assert.equal(sendWarnings(msg,[sent],9*day).length,4);
 assert.equal(sendWarnings({...msg,attachments:[{}]},[{...sent,state:'accepted'}],9*day).length,1);
 assert.deepEqual(distribution([sent,{...sent,state:'accepted'},{...sent,imported:true}]),{total:2,accepted:1,waiting:0,attention:1,submitted:0});
});
test('cross-store comparison authenticates bytes and distinguishes absent originals',async t=>{
 const root=mkdtempSync(join(tmpdir(),'srebi-audit-')),master=randomBytes(32);
 t.after(()=>rmSync(root,{recursive:true,force:true}));init(root,()=>master);
 const copy=recovery(root);
 const m={id:'t1',from:sender,to:primary,folder:'inbox',created:1,subject:'hello',body:'body',originalSaved:true,attachments:[{name:'a.txt',data:'Yg=='}]};
 copy.put(m);
 assert.equal(copy.compare('t1',await fingerprint(m)),'unknown');
 assert.equal(copy.compare('t1',await fingerprint(m),()=>{}),'verified');
 assert.equal(copy.compare('t1',await fingerprint({...m,body:'other'})),'mismatch');
 assert.equal(copy.compare('t1',await fingerprint({...m,attachments:[{name:'a.txt',data:'Yw=='}]})),'mismatch');
 assert.equal(copy.compare('t1',await fingerprint(m),()=>{throw Error()}),'damaged');
});
test('MBOX and EML search isolates untrusted HTML and reads encoded attachment names without content',async()=>{
 const b=s=>Buffer.from(s).toString('base64');
 const header='From: person@example.test\r\nTo: me@example.test\r\nSubject: =?UTF-8?B?'+b('회의 자료')+'?=\r\n';
 const plain=header+'Content-Type: multipart/mixed; boundary="ab"\r\n\r\n--ab\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n본문\r\nFrom somebody said hello\r\n--ab\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename="=?UTF-8?B?'+b('결과.pdf')+'?="\r\n\r\nnot-for-display\r\n--ab--\r\n';
 const html=header+'Content-Type: text/html\r\n\r\n<img src="https://invalid.test/pixel">\r\n';
 const sep='From sender@example.test Sun Jan  1 12:00:00 2023\n';
 const r=await inspectLibrary(b(sep+plain+sep+html));
 assert.equal(r.items.length,2);assert.equal(r.items[1].body,'');assert.equal(r.skipped,0);
 assert.equal(r.items[0].files[0],'결과.pdf');
 assert.equal(libraryHits(r.items,'자료 결과.PDF 본문').length,1);
 assert(!JSON.stringify(r).includes('not-for-display'));assert(!JSON.stringify(r).includes('img src'));
 assert.equal((await inspectLibrary(b(plain))).items[0].hash,r.items[0].hash);
 await assert.rejects(inspectLibrary(b('From invalid header\nTo: x\n')));
 await assert.rejects(inspectLibrary('!'));
});

test('A lost cleanup confirmation is reconciled by immutable key after restart without trusting list absence',async t=>{
 const x=fixture(t);
 await x.receive();await x.tick();x.ack();
 x.fail('lost');
 const before=await x.tick();
 assert.equal(before.errors,1);assert.equal(before.trace.cleaned,0);
 assert.equal([...x.remote.keys()].filter(k=>!k.startsWith('r1.')).length,0);
 x.restart();x.fail(false);
 const proof=x.db.prepare('SELECT proof FROM cloud_receipts').get().proof;
 x.db.exec('UPDATE cloud_receipts SET proof=NULL');
 const missing=await x.tick();
 assert.equal(missing.copyDamaged,true);assert.equal(missing.trace.cleaned,0);
 x.db.prepare('UPDATE cloud_receipts SET proof=?').run(proof);
 const after=await x.tick();
 assert.equal(after.trace.cleaned,1);assert.equal(after.imported,0);
 assert.equal((await x.tick()).errors,0);
});
