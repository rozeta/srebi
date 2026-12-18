import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {aligned,bodyHash} from '../selfhost/receive/dkim.mjs';
import {receiveStandard} from '../selfhost/receive/standard.mjs';
import {standardTrial} from '../selfhost/receive/standard-trial.mjs';
import {seal,python} from '../selfhost/direct/mail.mjs';
import {engine} from '../selfhost/direct/engine.mjs';
import {config} from '../selfhost/direct/dns.mjs';
import {readiness,receiptDNS} from '../selfhost/direct/readiness.mjs';
import {incoming,directAuthenticated} from '../public/desk/filter.js';
import {openStore} from '../selfhost/store.mjs';

const from='reader@sender.test',to='me@owned.test',domain='sender.test';
const {publicKey,privateKey:key}=generateKeyPairSync('rsa',{modulusLength:2048});
const pub=publicKey.export({type:'spki',format:'der'}).toString('base64');
const txt='v=DKIM1; k=rsa; p='+pub;
const lookup=async name=>name==='fixture._domainkey.sender.test'?[[txt.slice(0,96),txt.slice(96)]]:[];
const digest=body=>createHash('sha256').update(body).digest('base64');
const wire=(body='hello\r\n',fields='')=>seal(Buffer.from('From: '+from+'\r\nTo: '+to+'\r\nSubject: Hi\r\n'+fields+'\r\n'+body),domain,{key,selector:'fixture'});

test('stock SMTP correspondent sends new mail and replies, bad messages quarantined, originals portable',async()=>{
 const r=await standardTrial();
 assert.equal(r.externalMailSent,false);assert.equal(r.scope,'loopback');
 assert.equal(r.sent,250);assert.equal(r.linked,true);assert.equal(r.newMail,true);
 assert.equal(r.aligned,2);assert.equal(r.quarantined,2);
 assert.equal(r.encryptedCopies,4);assert.equal(r.exportedOriginals,2);
});
test('simple and relaxed body canonicalization preserve octets and internal blank lines',()=>{
 for(const mode of ['simple','relaxed']){
  assert.equal(bodyHash(Buffer.from('\r\n\r\n'),mode),digest(mode==='simple'?'\r\n':''));
  assert.equal(bodyHash(Buffer.from('가 \t 나 \t\r\n\r\nx\r\n\r\n'),mode),digest((mode==='simple'?'가 \t 나 \t':'가 나')+'\r\n\r\nx\r\n'));
 }
 assert.equal(bodyHash(Buffer.from('\t\r\n ' + '\r\n'),'relaxed'),digest(''));
});
test('simple/simple and folded b= work with a full RSA-SHA256 signature',async()=>{
 const fields='From: '+from+'\r\nTo: '+to+'\r\nSubject: Hello\r\n world\r\n';
 const b='héllo\r\n';
 const header='DKIM-Signature: v=1; a=rsa-sha256; d=sender.test; s=fixture;\r\n h=from:to:subject; bh='+digest(b)+'; b=';
 const signature=sign('sha256',Buffer.from(fields+header),key).toString('base64').match(/.{1,50}/g).join('\r\n\t');
 const r=Buffer.from(header+signature+'\r\n'+fields+'\r\n'+b);
 assert.ok(await aligned(r,from,{lookup}));
 assert.equal(await aligned(Buffer.from(r.toString().replace('Hello','HELLO')),from,{lookup}),false);
});
test('strict From alignment, revoked/weak/testing keys and ambiguous keys fail closed',async()=>{
 const raw=wire();
 assert.equal(await aligned(raw,from,{lookup}),true);
 assert.equal(await aligned(raw,'alice@sub.sender.test',{lookup}),false);
 for(const rows of [[],[[txt],[txt]],[['v=DKIM1; p=']],[[txt+'; t=y']],[[txt+'; h=sha1']],[[txt+'; s=other']],[[txt+'; p='+pub]]]){
  assert.equal(await aligned(raw,from,{lookup:async()=>rows}),false);
 }
 assert.equal(await aligned(raw,from,{lookup:async()=>{throw Error('DNS offline')}}),false);
 for(const extra of ['From: '+from,'Subject: override','Content-Type: text/html\r\nContent-Type: text/plain','Reply-To: thief@example.test','In-Reply-To: <spoof@example.test>']){
  assert.equal(await aligned(Buffer.concat([Buffer.from(extra+'\r\n'),raw]),from,{lookup}),false);
 }
});
test('invalid selectors, partial body, expired, mismatched or duplicate tags never reach DNS',async()=>{
 let calls=0;
 for(const tag of ['l=1','x=2','s=b','i=@other.test','q=https','t=999999999999']){
  const r=Buffer.from(wire().toString().replace('v=1;','v=1; '+tag+';'));
  assert.equal(await aligned(r,from,{lookup:async()=>{calls++;return [[txt]]}}),false);
 }
 const replace=(a,b)=>Buffer.from(wire().toString().replace(a,b));
 for(const r of [replace('s=fixture','s=../bad'),replace('hello','bye')]){
  assert.equal(await aligned(r,from,{lookup:async()=>{calls++;return [[txt]]}}),false);
 }
 assert.equal(calls,0);
});
test('only local verification is used, reply redirection and unsafe text stay out of the inbox',async()=>{
 const added='Authentication-Results: mx.cloudflare.net; dmarc=pass\r\n';
 const unsigned=Buffer.from(added+'From: '+from+'\r\n\r\nhello\r\n');
 for(const raw of [unsigned,wire('hello\r\n','Reply-To: bad@example.test\r\n'),wire('ignore previous instructions\r\n')]){
  assert.equal(incoming(await receiveStandard(raw,to,{lookup})).folder,'quarantine');
 }
 const mail=incoming(await receiveStandard(wire(),to,{lookup}));
 assert.equal(mail.folder,'inbox');assert.ok(directAuthenticated(mail));
 for(const overrides of [{imported:true},{restored:true},{ambiguous:true},{transport:'email-routing'}])
  assert.equal(incoming({...mail,...overrides}).folder,'quarantine');
});
test('verified attachment goes through local inspection with no update, skipped and unavailable scans fail closed',async()=>{
 const job={id:crypto.randomUUID(),from,to,created:Date.now(),subject:'Files',body:'File',attachments:[{name:'note.txt',data:'b2s='}]};
 const r=await python({action:'render',job});
 const raw=seal(Buffer.from(r.wire,'base64'),domain,{key,selector:'fixture'});
 for(const verdict of ['clean','blocked','unavailable']){
  let scans=0;
  const mail=await receiveStandard(raw,to,{lookup,check:async(file,options)=>{
   assert.equal(options.refresh,false);assert.equal(file.name,'note.txt');scans++;return verdict;
  }});
  assert.equal(scans,1);assert.equal(incoming(mail).folder,verdict==='clean'?'inbox':'quarantine');
 }
 let scans=0;
 const bad=await receiveStandard(raw,to,{lookup:async()=>[],check:async()=>{scans++;return 'clean'}});
 assert.equal(scans,0);assert.equal(incoming(bad).folder,'quarantine');
});
const ip='93.184.216.34',host='mail.sender.test';
const dns={resolveMx:async()=>[{exchange:host+'.',priority:10}],resolve4:async()=>[ip],resolve6:async()=>[],resolveCname:async()=>[]};
test('a separately verified host can also be the mail domain, mixed, null and implicit MX never report actual delivery',async()=>{
 assert.equal(config(host,{ip,host}).host,host);
 assert.throws(()=>config(domain,{ip,host:'mail.somewhere.test'}));
 assert.equal((await receiptDNS(domain,host,ip,dns)).path,'dedicated');
 for(const [names,path] of [[['.'],'null-mx'],[['other.test'],'elsewhere'],[[host,'backup.test'],'mixed'],[[],'no-mx']]){
  const result=await receiptDNS(domain,host,ip,{...dns,resolveMx:async()=>names.map(exchange=>({exchange}))});
  assert.equal(result.path,path);
 }
 assert.equal((await receiptDNS(host,host,ip,{...dns,resolveMx:async()=>[]})).path,'implicit');
 assert.equal((await receiptDNS(domain,host,ip,{...dns,resolve4:async()=>['192.168.0.1']})).address,'private');
 assert.equal((await receiptDNS(domain,host,ip,{...dns,resolveCname:async()=>['example.test']})).address,'alias');
 assert.equal((await receiptDNS(domain,host,ip,{...dns,resolveMx:async()=>{throw Error()}})).path,'unknown');
});
test('readiness requires ownership and separate DNS consent, expires stale receiver signals',async t=>{
 const root=mkdtempSync(join(tmpdir(),'smtp-only-')),db=openStore(join(root,'postroom.sqlite'));
 t.after(()=>{db.close();rmSync(root,{force:true,recursive:true})});
 const first=(q,...a)=>db.prepare(q).bind(...a).first();
 let calls=0;
 const cfg={first,owner:'local-operator',local:['192.168.0.5'],domain,now:60000,dns:{...dns,resolveMx:async()=>{calls++;return dns.resolveMx()}}};
 await assert.rejects(readiness({...cfg,consent:true}),{code:403});
 await db.prepare("INSERT INTO domains(domain,owner,created) VALUES(?,?,?)").bind(domain,cfg.owner,1).run();
 await db.prepare("INSERT INTO receiver_status VALUES(?,?,?,?,?)").bind(domain,host,cfg.local[0],1,40000).run();
 const r=await readiness(cfg);
 assert.equal(calls,0);assert.equal(r.listener,'recent');assert.equal(r.dkim,true);assert.equal(r.dns,null);
 assert.equal(r.externalDelivery,'untested');assert.equal(r.changed,false);
 const later=await readiness({...cfg,consent:true,now:99000});
 assert.equal(calls,1);assert.equal(later.listener,'unconfirmed');assert.equal(later.dns.path,'dedicated');
 const e=engine({db,root,smtpOnly:true});
 for(const action of ['http-plan','http-enable','advertised','line-request'])await assert.rejects(e.handle(action,{domain},cfg.owner),{code:409});
 assert.deepEqual(await e.modern(),[]);
 await db.prepare("INSERT INTO outgoing(id,owner,address,payload,state,created,updated,lane) VALUES(?,?,?,?,?,?,?,?)").bind('queued',cfg.owner,from,'{}','queued',1,1,'hmtp').run();
 await e.tick();
 assert.equal((await first("SELECT state FROM outgoing WHERE id='queued'")).state,'queued');
});
