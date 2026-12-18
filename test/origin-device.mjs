// One disposable client process. No listening socket, inbound SMTP, router,
// external DNS or long-running connection. The caller waits for actual exit.
import assert from 'node:assert/strict';
import {Server} from 'node:net';
// A test guard in this disposable process only, covering HTTP, TLS and TCP.
let listeners=0;
Server.prototype.listen=function(){listeners++;throw Error('no listener allowed on the travelling device')};
import {readFileSync} from 'node:fs';
import {X509Certificate} from 'node:crypto';
import {join} from 'node:path';
import {client,hash,endpoint} from '../selfhost/origin/client.mjs';
import {keys,python,seal} from '../selfhost/direct/mail.mjs';
import {init} from '../selfhost/security/vault.mjs';
import {recovery} from '../selfhost/security/recovery.mjs';
import {receiveStandard} from '../selfhost/receive/standard.mjs';
import {openStore} from '../selfhost/store.mjs';
import {mailApi} from '../core/mail-api.mjs';

process.umask(0o077);
const [task,port,fingerprint]=process.argv.slice(2);
const dir=process.cwd(),root=join(dir,'mail');
const local='owner@mobile.test',other='reader@partner.test';
const identity={name:'sync.srebi.invalid',host:'127.0.0.1',port:Number(port),cert:readFileSync('cert.pem'),
 key:readFileSync('device.pem'),ca:readFileSync('partner.crt'),advertised:'origin-v1 '+fingerprint};
const db=openStoreAfterVault();
function openStoreAfterVault(){
 init(root);
 return openStore(join(root,'postroom.sqlite'));
}
const store=recovery(root);
const call=endpoint(identity),link=client(call);
const lookup=async name=>name==='fixture._domainkey.partner.test'?
 [['v=DKIM1; k=rsa; p='+readFileSync('partner.der').toString('base64')]]:[];
async function setup(){
 let published;
 const dns=async name=>name==='_postroom-verification.mobile.test'&&published?[published]:[];
 async function post(path,data,expected){
  const r=await mailApi(new Request('http://127.0.0.1/api/v1/'+path,{method:'POST',
   headers:{'content-type':'application/json'},body:JSON.stringify(data)}),{owner:'local-operator',db,dns});
  assert.equal(r.status,expected);return r.json();
 }
 const domain='mobile.test';
 const {token}=await post('domains',{domain},200);
 assert(token);await post('addresses',{address:local},403);
 published=token;await post('domains/verify',{domain},200);
 await post('addresses',{address:local},201);
 assert.throws(()=>endpoint({...identity,advertised:null}),/unsupported origin/);
 assert.throws(()=>endpoint({...identity,advertised:'origin-v1 '+'0'.repeat(64)}),/unsupported origin/);
 await assert.rejects(endpoint({...identity,key:undefined,cert:undefined})('GET','next'));
 assert.equal((await call('GET','admin')).code,404);
 assert.equal((await call('PUT','stored',{'If-Match':'"'+'0'.repeat(64)+'"'})).code,412);
 assert.equal(hash(new X509Certificate(identity.ca).raw),fingerprint);
}
async function save(id,wire){
 const mail=await receiveStandard(wire,local,{lookup,check:async()=>'blocked'});
 assert.equal(mail.fromMailbox.split('@')[1],'partner.test');
 assert.equal(mail.authentication,'dkim-aligned');
 assert.deepEqual(mail.flags,[]);
 const old=store.all().find(x=>x.id===id);
 const row={...mail,id,to:local,created:old?.created??Date.now(),transport:'origin-in',folder:'inbox'};
 if(!old)store.put(row);
 assert(store.matches(row));return id;
}
async function send(){
 const first=store.all().find(row=>row.messageId==='<first@partner.test>');
 assert.equal(first.messageId,'<first@partner.test>');
 const job={id:'mobile-answer',from:local,to:other,subject:'Re: '+first.subject,
  inReplyTo:first.messageId,created:Date.now(),body:'외부에서 회신합니다.',attachments:[{name:'hello.txt',data:'SGVsbG8='}]};
 const id='<mobile-answer@mobile.test>';
 const key=await keys(root,'mobile.test',true);
 async function render(change){
  const {wire}=await python({action:'render',job:{...job,...change}});
  return seal(Buffer.from(wire,'base64'),'mobile.test',key);
 }
 const denied=await render({to:'unrelated@third.test'});
 await assert.rejects(link.deliver(denied,id),/unconfirmed/);
 const sent=await render({});
 assert.deepEqual(await link.deliver(sent,id),{accepted:true,duplicate:false});
 assert.deepEqual(await link.deliver(sent,id),{accepted:true,duplicate:true});
 await assert.rejects(link.deliver(await render({body:'changed'}),id),/changed submission/);
 return {accepted:true,duplicateSuppressed:true,relayDenied:true,changedRejected:true};
}
async function run(){
 if(task==='interrupt'){
  await setup();
  await assert.rejects(link.receive(async()=>{throw Error('disk full')}),/disk full/);
  assert.equal(store.all().length,0);
  await assert.rejects(link.receive(async(id,wire)=>{
   await save(id,wire);throw Error('interrupted before ACK');
  }),/interrupted before ACK/);
  assert.equal(store.all().length,1);
  return {domainTXT:'fixture',missedAck:true,storageFailure:true,anonymousRejected:true};
 }
 if(task==='first'){
  const id=await link.receive(save);
  assert.equal(store.all().length,1);assert.equal(store.all()[0].id,id);
  assert.equal(store.all()[0].body.trim(),'처음 보낸 메일입니다.');
  assert.equal((await call('PUT','stored',{'If-Match':'"'+id+'"'})).code,204);
  const next=await link.receive(save);
  const newcomer=store.all().find(m=>m.id===next);
  assert(newcomer.fromMailbox!==other&&newcomer.subject==='새 발신자');
  assert.equal(await link.receive(save),null);
  return {firstContact:true,unknownAuthor:true,storedOnce:true,...await send()};
 }
 assert.equal(task,'reply');
 const id=await link.receive(save);
 const rows=store.all(),reply=rows.find(x=>x.id===id);
 assert.equal(rows.length,3);
 assert.equal(reply.body.trim(),'답장을 보냈습니다.');
 assert.equal(reply.inReplyTo,'<mobile-answer@mobile.test>');
 assert.equal(await link.receive(save),null);
 return {reply:true,linked:true,encryptedLocalCopies:rows.length,dkimVerified:3};
}
try{
 const result=await run();assert.equal(listeners,0);
 console.log(JSON.stringify({...result,listeners}));
}finally{db.close()}
