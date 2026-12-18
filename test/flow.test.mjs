import test from 'node:test';
import assert from 'node:assert/strict';
import {mailApi} from '../core/mail-api.mjs';
import {openStore} from '../selfhost/store.mjs';

function setup(t){
 const db=openStore(':memory:');t.after(()=>db.close());
 const dnsRecords=new Map();
 const cfg={db,owner:'alice',mailHost:'mx.test.example',bridgeKey:'test-only',dns:async (name,type)=>dnsRecords.get(type+' '+name)||[]};
 async function call(path,body,opts={}){
  const {bearer,origin,...override}=opts;
  const headers={'content-type':'application/json'};
  if(bearer)headers.authorization='Bearer '+bearer;
  if(origin)headers.origin=origin;
  const r=await mailApi(new Request('http://postroom.test/api/v1/'+path,{method:body===undefined?'GET':'POST',headers,body:body===undefined?undefined:JSON.stringify(body)}),{...cfg,...override});
  return {status:r.status,...await r.json()};
 }
 const domain='personal.example',address='alice@'+domain;
 async function own(){
  const c=await call('domains',{domain});dnsRecords.set('TXT _postroom-verification.'+domain,['"'+c.token+'"']);
  assert.equal((await call('domains/verify',{domain})).verified,true);
  assert.equal((await call('addresses',{address})).status,201);
 }
 return {db,dnsRecords,call,domain,address,own,bridge:{bearer:'test-only',owner:null}};
}

test('only the account with the exact published TXT can own a domain and issue mailboxes',async t=>{
 const {call,domain,address,dnsRecords}=setup(t);
 assert.equal((await call('state',undefined,{owner:null})).status,401);
 assert.equal((await call('addresses',{address})).status,403);
 assert.equal((await call('domains',{domain},{origin:'https://other.test'})).status,403);
 const a=await call('domains',{domain}),b=await call('domains',{domain},{owner:'bob'});
 assert.notEqual(a.token,b.token);
 assert.equal((await call('domains',{domain})).token,a.token);
 dnsRecords.set('TXT _postroom-verification.'+domain,['"'+b.token+'"']);
 assert.equal((await call('domains/verify',{domain})).status,409);
 dnsRecords.set('TXT _postroom-verification.'+domain,['"'+a.token+'"']);
 assert.equal((await call('domains/verify',{domain})).verified,true);
 assert.equal((await call('addresses',{address})).status,201);
 dnsRecords.set('TXT _postroom-verification.'+domain,['"'+b.token+'"']);
 assert.equal((await call('domains/verify',{domain},{owner:'bob'})).status,409);
 assert.equal((await call('addresses',{address},{owner:'bob'})).status,403);
 dnsRecords.set('MX '+domain,['10 mail.example.']);
 assert.equal((await call('domains/dns',{domain})).ready,false);
 dnsRecords.set('MX '+domain,['10 mx.test.example.']);
 assert.equal((await call('domains/dns',{domain})).ready,true);
});

test('expired tokens must be replaced and a shared domain only activates after operator verification',async t=>{
 const {call,domain,db,dnsRecords}=setup(t),settings={sharedDomain:domain,adminId:'alice'};
 const a=await call('domains',{domain});
 await db.prepare('UPDATE challenges SET expires=0').bind().run();
 dnsRecords.set('TXT _postroom-verification.'+domain,[a.token]);
 assert.equal((await call('domains/verify',{domain})).status,409);
 const fresh=await call('domains',{domain},settings);assert.notEqual(fresh.token,a.token);
 assert.equal((await call('domains/verify',{domain},settings)).status,409);
 assert.equal((await call('state',undefined,settings)).sharedDomain,'');
 dnsRecords.set('TXT _postroom-verification.'+domain,[fresh.token]);await call('domains/verify',{domain},settings);
 assert.equal((await call('state',undefined,settings)).sharedDomain,domain);
 assert.equal((await call('addresses',{address:'bob@'+domain},{...settings,owner:'bob'})).status,201);
 assert.equal((await call('addresses',{address:'bob@'+domain},{...settings,owner:'claire'})).status,409);
});

test('direct handoff is authenticated, idempotent and bound to the sending mailbox',async t=>{
 const {call,own,address,bridge}=setup(t);await own();
 const body={id:crypto.randomUUID(),from:address,to:'tester@recipient.example',subject:'Hello',body:'Test body',attachments:[{name:'tiny.txt',data:'aGk='}]};
 assert.equal((await call('messages',body)).status,503);
 assert.equal((await call('bridge/claim',{}, {bearer:'wrong'})).status,403);
 assert.equal((await call('bridge/claim',{},bridge)).job,null);
 assert.equal((await call('state')).transportReady,true);
 assert.equal((await call('messages',body,{owner:'bob'})).status,403);
 assert.equal((await call('messages',body)).status,202);
 assert.equal((await call('messages',body)).status,200);
 const job=(await call('bridge/claim',{},bridge)).job;assert.equal(job.id,body.id);assert.deepEqual(job.attachments,body.attachments);
 assert.equal((await call('bridge/claim',{},bridge)).job,null);
 assert.equal((await call('bridge/report',{id:job.id,lease:'wrong',state:'submitted'},bridge)).status,409);
 assert.equal((await call('bridge/report',{id:job.id,lease:job.lease,state:'submitted'},bridge)).ok,true);
 assert.equal((await call('messages')).sent[0].state,'submitted');
 assert.equal((await call('messages',undefined,{owner:'bob'})).sent.length,0);
});

test('buffered incoming mail is retained until its owner acknowledges browser storage; duplicate delivery stays deduplicated',async t=>{
 const {call,own,address,bridge}=setup(t);await own();
 const mail={id:'b'.repeat(64),to:address,from:'sender@elsewhere.example',subject:'Hi',body:'Incoming body',attachments:[{name:'x.txt',data:'eA=='}]};
 assert.equal((await call('bridge/receive',{...mail,to:'unknown@personal.example'},bridge)).status,404);
 assert.deepEqual((await call('bridge/recipients',undefined,bridge)).addresses,[address]);
 assert.equal((await call('bridge/receive',mail,bridge)).ok,true);
 assert.equal((await call('messages',undefined,{owner:'bob'})).inbox.length,0);
 await call('messages/ack',{ids:[mail.id]},{owner:'bob'});
 assert.deepEqual((await call('messages')).inbox[0].attachments,mail.attachments);
 await call('messages/ack',{ids:[mail.id]});
 assert.equal((await call('messages')).inbox.length,0);
 await call('bridge/receive',mail,bridge);
 assert.equal((await call('messages')).inbox.length,0);
});
test('sync batches five short messages and defers a large next entry until the prior batch is saved',async t=>{
 const {db,call,own,address}=setup(t);await own();
 const insert='INSERT INTO incoming (id,address,payload,created) VALUES (?,?,?,?)';
 for(let n=0;n<6;n++)await db.prepare(insert).bind('mail'+n,address,'{"body":"ok"}',n).run();
 const batch=(await call('messages')).inbox.map(m=>m.id);
 assert.deepEqual(batch,['mail0','mail1','mail2','mail3','mail4']);
 await call('messages/ack',{ids:batch});
 await db.prepare('INSERT INTO incoming (id,address,payload,created) VALUES (?,?,zeroblob(46000000),?)').bind('large',address,6).run();
 assert.deepEqual((await call('messages')).inbox.map(m=>m.id),['mail5']);
 assert.equal((await db.prepare("SELECT length(payload) AS bytes FROM incoming WHERE id=?").bind('large').first()).bytes,46000000);
});
test('local outbound scan rejection and outage preserve drafts without queue insertion',async t=>{
 const {call,own,address,bridge}=setup(t);await own();
 assert.equal((await call('bridge/claim',{},bridge)).job,null);
 const job={id:crypto.randomUUID(),from:address,to:'tester@recipient.example',subject:'File',body:'',attachments:[{name:'hi.txt',data:'aGk='}]};
 assert.equal((await call('messages',{...job,attachments:[]})).status,400);
 for(const [result,status] of [['blocked',400],['unavailable',503]]){
  assert.equal((await call('messages',job,{checkAttachments:async()=>result})).status,status);
  assert.equal((await call('bridge/claim',{},bridge)).job,null);
 }
 assert.equal((await call('messages',job,{checkAttachments:async()=> 'clean'})).status,202);
 assert.deepEqual((await call('bridge/claim',{},bridge)).job.attachments,job.attachments);
});
test('decoded size boundaries reject oversize messages before scanning or queueing',async t=>{
 const {call,own,address,bridge}=setup(t);await own();
 await call('bridge/claim',{},bridge);
 let scans=0;
 const opt={checkAttachments:async()=>{scans++;return 'clean'}};
 const attach=n=>({name:'note.txt',data:Buffer.alloc(n,65).toString('base64')});
 const post=attachments=>call('messages',{id:crypto.randomUUID(),from:address,to:'person@example.test',body:'',subject:'bound',attachments},opt);
 assert.equal((await post([attach(20000001)])).status,413);
 const full=attach(20000000);
 assert.equal((await post([full,attach(5000001)])).status,413);
 assert.equal((await post(Array(11).fill(attach(1)))).status,400);
 assert.equal(scans,0);assert.equal((await call('bridge/claim',{},bridge)).job,null);
 assert.equal((await post([full,attach(4999992),...Array(8).fill(attach(1))])).status,202);
 assert.equal(scans,1);
});

test('burst protection is atomic across sender aliases without charging a repeated request',async t=>{
 const {db,call,own,address,domain,bridge}=setup(t);await own();
 const alias='second@'+domain;
 assert.equal((await call('addresses',{address:alias})).status,201);
 await call('bridge/claim',{},bridge);
 const bodies=Array.from({length:9},(_,i)=>({id:crypto.randomUUID(),from:i%2?alias:address,to:'friend@recipient.example',subject:'limit check',body:'plain text'}));
 const results=await Promise.all(bodies.map(b=>call('messages',b)));
 assert.equal(results.filter(x=>x.status===202).length,5);
 assert.equal(results.filter(x=>x.status===429).length,4);
 assert.equal((await call('messages',bodies[results.findIndex(x=>x.status===202)])).status,200);
 await db.prepare('UPDATE outgoing SET created=created-61000').bind().run();
 assert.equal((await call('messages',{...bodies[0],id:crypto.randomUUID()})).status,202);
});
