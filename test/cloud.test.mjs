import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {openStore} from '../selfhost/store.mjs';
import {collector,unpack} from '../selfhost/cloud/sync.mjs';
import worker from '../selfhost/cloud/worker.mjs';
const {privateKey:key,publicKey}=generateKeyPairSync('rsa',{modulusLength:3072});
const cfg={primary:'main@example.test',alias:'main@reply.example.test',sender:'friend@sender.test',key,mac:randomBytes(32)};
async function setup(t){
 const root=mkdtempSync(join(tmpdir(),'mail-cloud-')),path=join(root,'postroom.sqlite');
 openStore(path).close();
 const db=new DatabaseSync(path);
 db.exec("INSERT INTO domains VALUES('example.test','local-operator',1);INSERT INTO mailboxes VALUES('main@example.test','local-operator',1)");
 const remote=new Map();
 const env={PRIMARY:cfg.primary,RECIPIENT:cfg.alias,TEST_FROM:cfg.sender,PUBLIC_KEY:publicKey.export({type:'spki',format:'der'}).toString('base64'),INGRESS_MAC:cfg.mac.toString('base64'),BUFFER:{put:async(k,s,opts)=>{assert.equal(opts.expirationTtl,604800);remote.set(k,JSON.parse(s))}}};
 let now=Date.now(),offline=false,hold=false;
 const connect=async()=>({list:async()=>({keys:[...remote.keys()]}),get:async k=>remote.get(k),remove:async k=>{if(offline)throw Error();return remote.delete(k)}});
 const proofs=new Set();
 const box={fileId:bytes=>{const proof=createHash('sha256').update(bytes).digest('hex');proofs.add(proof);return proof}};
 const make=()=>collector({root,cfg,box,verifyCopy:(id,to,p)=>proofs.has(p),capacity:()=>({hold}),now:()=>now,inspect:async()=>{},seal:(scope,s)=>'stored:'+scope+':'+s.length,connect});
 let c=make();
 t.after(()=>{c.close();db.close();rmSync(root,{recursive:true,force:true})});
 async function deliver(to=cfg.primary,from=cfg.sender){
  const raw=Buffer.from('From: '+from+'\r\nTo: '+to+'\r\nSubject: hello\r\n\r\noffline mail\r\n');
  let accepted=true;
  await worker.email({from,to,raw,rawSize:raw.length,setReject(){accepted=false}},env);
  return accepted;
 }
 return {db,remote,deliver,freeze:v=>hold=v,async tick(fail=false){now+=200000;offline=fail;await c.poll();return c.status},restart(){c.close();c=make()}};
}
test('encrypted delivery survives a restart and failed cleanup, waits for local browser commit',async t=>{
 const x=await setup(t);
 assert(!await x.deliver('no@example.test'));assert(!await x.deliver(cfg.primary,'nobody@sender.test'));
 assert(await x.deliver());await x.deliver();
 const [name,packet]=[...x.remote.entries()][0];
 assert(!JSON.stringify(packet).includes('offline mail'));
 assert.throws(()=>unpack({...packet,ts:packet.ts+1},name,cfg));
 assert.throws(()=>unpack(packet,name.slice(2),cfg));
 assert.throws(()=>unpack(packet,name,cfg,Date.now()+8*86400000));
 const a=await x.tick();assert.equal(a.errors,0);assert.equal(a.imported,1);assert.equal(x.remote.size,2);
 x.restart();await x.tick();assert.equal(x.db.prepare('SELECT COUNT(*) n FROM incoming').get().n,1);
 x.db.exec('UPDATE incoming SET payload=NULL');
 assert.equal((await x.tick(true)).errors,2);assert.equal(x.remote.size,2);
 await x.tick();assert.equal(x.remote.size,0);
});
test('a corrupt packet or absent mailbox never erases an uncommitted letter or blocks its neighbor',async t=>{
 const x=await setup(t);await x.deliver();await x.deliver(cfg.alias);
 x.remote.values().next().value.tag='';
 const s=await x.tick();assert.equal(s.errors,1);assert.equal(s.imported,1);
 x.db.exec('DELETE FROM mailboxes');await x.tick();assert.equal(x.remote.size,2);
});
test('a full disk preserves the waiting packet and resumes ingestion when space returns',async t=>{
 const x=await setup(t);assert(await x.deliver());
 x.freeze(true);
 assert.equal((await x.tick()).errors,1);assert.equal(x.remote.size,1);
 assert.equal(x.db.prepare('SELECT count(*) n FROM incoming').get().n,0);
 x.freeze(false);
 assert.equal((await x.tick()).imported,1);
 assert.equal(x.remote.size,1);
});
test('bounded binary cloud envelope streams to one KV item, detects corruption and still reads old packets',async()=>{
 const env={PRIMARY:cfg.primary,RECIPIENT:cfg.alias,TEST_FROM:cfg.sender,PUBLIC_KEY:publicKey.export({type:'spki',format:'der'}).toString('base64'),INGRESS_MAC:cfg.mac.toString('base64')};
 let stored,reject=false;
 env.BUFFER={put:async(k,value,opts)=>{assert.equal(opts.expirationTtl,604800);stored={k,value}}};
 const max=25*1024*1024-1024;
 for(const size of [65537,1048576,1048577,max]){
  const b=Buffer.alloc(size,65);b[size-1]=66;
  const raw=new ReadableStream({start(c){for(let i=0;i<b.length;i+=51007)c.enqueue(b.subarray(i,i+51007));c.close()}});
  await worker.email({from:cfg.sender,to:cfg.primary,raw,rawSize:size,setReject(){reject=true}},env);
  assert(!reject);assert(stored.value instanceof ArrayBuffer);assert(stored.value.byteLength<25*1024*1024);
  assert(unpack(stored.value,stored.k,cfg).wire.equals(b));
  const data=Buffer.from(stored.value);
  for(const i of [3,11,19,412,data.length-1]){
   data[i]^=1;assert.throws(()=>unpack(data,stored.k,cfg));data[i]^=1;
  }
  assert.throws(()=>unpack(data,stored.k.slice(2),cfg));
  assert.throws(()=>unpack(data.subarray(0,-1),stored.k,cfg));
 }
 stored=null;
 await worker.email({from:cfg.sender,to:cfg.primary,rawSize:max+1,setReject(){reject=true}},env);
 assert(reject);assert(!stored);
});
