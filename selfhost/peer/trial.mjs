// Offline only. Two fresh vaults and verified .test addresses, no real mailbox access.
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {mailApi} from '../../core/mail-api.mjs';
import {openStore} from '../store.mjs';
import {init,releaseVault} from '../security/vault.mjs';
import {codecs} from '../security/storage.mjs';
import {recovery} from '../security/recovery.mjs';
import {incoming} from '../../public/desk/filter.js';
import {conversation} from '../../public/desk/continuity.js';
import {mailbox} from './mail.mjs';
import {listen,dial,exchange} from './wire.mjs';

export async function device(path,local,checkDisk){
 const key=randomBytes(32);
 init(path,()=>key);
 const storage=codecs(path),copy=recovery(path);
 let db,peer;
 function open(){
  db=openStore(join(path,'postroom.sqlite'));
  peer=mailbox({db,root:path,storage,checkDisk});
 }
 open();
 const domain=local.split('@')[1];
 let txt='';
 async function api(action,p){
  const request=new Request('http://127.0.0.1/api/v1/'+action,{method:p?'POST':'GET',
   headers:{'content-type':'application/json'},body:p?JSON.stringify(p):undefined});
  const response=await mailApi(request,{db,storage,owner:'local-operator',confirmLocal:copy.matches,
   dns:async(name,type)=>name==='_postroom-verification.'+domain&&type==='TXT'?[txt]:[],
   peer,direct:{active:async()=>[]},checkAttachments:async()=>{throw Error('no files in offline trial')}});
  const value=await response.json();
  if(!response.ok)throw Error(value.error);
  return value;
 }
 try{
  txt=(await api('domains',{domain})).token;
  await api('domains/verify',{domain});
  await api('addresses',{address:local});
  return {local,api,get config(){return {db,root:path,storage,checkDisk}},get db(){return db},get peer(){return peer},
   async inbox(){
    const messages=(await api('messages')).inbox.map(incoming);
    for(const m of messages)copy.put(m);
    await api('messages/ack',{ids:messages.map(m=>m.id)});
    return messages;
   },
   restart(){db.close();open()},close(){db.close();releaseVault(path)}};
 }catch(error){db.close();releaseVault(path);throw error}
}
export async function peers(work,checkDisk){
 const a=await device(join(work,'a'),'sender@one.test',checkDisk);
 try{
  const b=await device(join(work,'b'),'reader@two.test',checkDisk);
  try{
   const ca=await a.peer.card(a.local),cb=await b.peer.card(b.local);
   const ai=await a.peer.pair(a.local,cb.card,cb.pin),bi=await b.peer.pair(b.local,ca.card,ca.pin);
   return {a,b,ca,cb,ai:ai.id,bi:bi.id};
  }catch(error){b.close();throw error}
 }catch(error){a.close();throw error}
}
// Only A has a listener. B makes the sole connection for both directions.
export async function round(left,right,{host='127.0.0.1',expectDrop=false}={}){
 const server=listen(left.me,left.peer,()=>{});
 let peerSocket,socket;
 const accept=once(server,'secureConnection',{signal:AbortSignal.timeout(8000)});
 accept.catch(()=>{});
 try{
  server.listen(0,host);await once(server,'listening');
  socket=dial(right.me,right.peer,host,server.address().port);
  await once(socket,'secureConnect');
  [peerSocket]=await accept;
  const results=await Promise.allSettled([exchange(peerSocket,left,false),exchange(socket,right,true)]);
  if(expectDrop)assert(results.every(r=>r.status==='rejected'));
  else for(const result of results)if(result.status==='rejected')throw result.reason;
  return {version:socket.getProtocol(),left:results[0].value,right:results[1].value};
 }finally{socket?.destroy();peerSocket?.destroy();server.close()}
}
export function letter(from,to,pin,extra={}){
 return {id:randomUUID(),from,to,transport:'peer',peerPin:pin,subject:'기기 간 직접 메일',body:'받으면 답장해 주세요.',...extra};
}
export async function trial(checkDisk){
 const root=mkdtempSync(join(tmpdir(),'srebi-peer-'));
 let devices;
 try{
  devices=await peers(root,checkDisk);
  const {a,b,ca,cb,ai,bi}=devices;
  const original=letter(a.local,b.local,cb.pin);
  assert.equal((await a.api('messages',original)).state,'queued');
  a.restart();
  const left=await a.peer.link(ai),right=await b.peer.link(bi);
  const raw=(await left.next()).wire;
  // Simulate an interrupted connection after durable storage, before the reply.
  const drop={...right,store:async(...args)=>{await right.store(...args);throw Error('simulated lost ACK')}};
  await round(left,drop,{expectDrop:true});
  assert.equal((await a.api('messages')).sent[0].state,'queued');
  b.restart();
  const inbox=await b.inbox();
  assert.equal(inbox.length,1);
  const received=inbox[0];
  assert.equal(received.folder,'inbox');
  assert.equal(received.messageId,'<'+original.id+'@one.test>');
  const reply=letter(b.local,a.local,ca.pin,{body:'답장도 같은 경로로 보냅니다.',subject:'Re: '+original.subject,inReplyTo:received.messageId});
  await b.api('messages',reply);
  const last=await b.peer.link(bi);
  const replyWire=(await last.next()).wire;
  const result=await round(left,last);
  assert.equal(result.left.repeated,1);
  const answers=await a.inbox();
  assert.equal(answers.length,1);
  assert.equal((await b.inbox()).length,0);
  assert.equal(answers[0].folder,'inbox');
  const thread=conversation([{...original,folder:'sent'},answers[0]],answers[0]);
  assert.equal(thread.length,2);
  for(const peer of [a,b])assert.equal((await peer.api('messages')).sent[0].state,'accepted');
  return {scope:'loopback',protocol:result.version,queuedOffline:true,onlySenderListening:true,
   delivered:1,duplicates:0,replyStored:1,linked:true,recoveredAck:true,
   original:raw.toString('base64'),reply:replyWire.toString('base64')};
 }finally{devices?.a.close();devices?.b.close();rmSync(root,{recursive:true,force:true})}
}
