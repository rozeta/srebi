import {submissionDigest} from '../../public/desk/continuity.js';
import {join} from 'node:path';
import {once} from 'node:events';
import {generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {request} from 'node:http';
import assert from 'node:assert/strict';
import {travelClient} from './client.mjs';
import {homeService,exchange} from './sync.mjs';
import {card,createIdentity,profile,localOrigin} from './identity.mjs';
import {standardTrial} from '../receive/standard-trial.mjs';

export function testBrowser(){
 const {publicKey,privateKey}=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
 const key=publicKey.export({type:'spki',format:'der'}).toString('base64');
 return function signed(path,payload){
  const method=payload===undefined?'GET':'POST',url='/api/v1/'+path;
  const body=Buffer.from(JSON.stringify(payload)??'');
  const nonce=Date.now()+'.'+randomUUID();
  const signature=sign('sha256',Buffer.from([localOrigin,method,url,nonce,body].join('\n')),{key:privateKey,dsaEncoding:'ieee-p1363'});
  return {method,url,body,headers:{host:new URL(localOrigin).host,origin:localOrigin,'sec-fetch-site':'same-origin',
   'content-type':'application/json','content-length':body.length,
   'x-postroom-key':key,'x-postroom-nonce':nonce,'x-postroom-proof':signature.toString('base64')}};
 };
}
export async function listen(server,port=0){
 server.listen(port,'127.0.0.1');await once(server,'listening');return server.address().port;
}
export async function stop(server){
 if(server?.listening){
  const done=once(server,'close');server.close();server.closeAllConnections();await done;
 }
}
export function localRequest(server,{url,method,headers,body}){
 return new Promise((resolve,reject)=>{
  const r=request({host:'127.0.0.1',port:server.address().port,method,path:url,headers,agent:false},res=>{
   const chunks=[];
   res.on('data',chunk=>chunks.push(chunk));
   res.on('error',reject);
   res.on('end',()=>{
    try{resolve({status:res.statusCode,data:JSON.parse(Buffer.concat(chunks))})}catch(e){reject(e)}
   });
  });
  r.on('error',reject);r.end(body);
 });
}
async function journey({dir,db,direct,storage,copy}){
 const a=join(dir,'away'),h=join(dir,'home');
 createIdentity(a,'away');createIdentity(h,'home');
 const signed=testBrowser(),other=testBrowser(),report={};
 let enrollment,service,client;
 async function close(){await Promise.all([enrollment,service,client].map(stop))}
 try{
  let enrolled=false;
  enrollment=travelClient({enroll:a,registered(){enrolled=true}});
  await listen(enrollment);
  assert.equal((await localRequest(enrollment,signed('state'))).data.paired,true);
  assert(enrolled);await stop(enrollment);
  const hc=card(h),ac=card(a);
  assert.throws(()=>profile(a,'away',hc.path,ac.hash));
  const home=profile(h,'home',ac.path,ac.hash),away=profile(a,'away',hc.path,hc.hash);
  let outOfSpace=false;
  const archive={matches:copy.matches,put(mail){
   if(outOfSpace)throw Error('fixture full');
   copy.put(mail);
  }};
  const inspect=async files=>files.length===1&&files[0].name==='hello.txt'&&files[0].data==='SGVsbG8='?'clean':'blocked';
  service=homeService({identity:home,db,direct,storage,copy:archive,inspect});
  const dest={identity:away,port:await listen(service),host:'127.0.0.1'};
  client=travelClient({remote:dest});await listen(client);
  let homeId;
  const call=async(path,payload,status=200)=>{
   const message=signed(path,payload);
   if(homeId)message.headers['x-srebi-home']=homeId;
   const result=await localRequest(client,message);
   assert.equal(result.status,status,result.data.error);
   return result.data;
  };
  const badOrigin=signed('state');badOrigin.headers.origin='https://untrusted.invalid';
  assert.equal((await localRequest(client,badOrigin)).status,403);
  assert.equal((await localRequest(client,other('state'))).status,403);
  for(const path of ['local/ai','bridge/claim','direct/enable','local/recovery','domains'])await call(path,{},403);
  const state=await call('state');assert(state.travel&&state.transportReady&&state.addresses.length===1);
  homeId=state.vault;
  assert.equal((await localRequest(client,signed('messages'))).status,409);
  assert(!('token' in state)&&!state.challenges.length);
  const rpc=(msg,identity=away)=>exchange({...dest,identity},msg.method,msg.url,msg.headers,msg.body);
  const onceSigned=signed('state');
  assert.equal((await rpc(onceSigned)).status,200);
  assert.equal((await rpc(onceSigned)).status,403);
  assert.equal((await rpc(other('state'))).status,403);
  await assert.rejects(rpc(signed('state'),{...away,pinned:Buffer.alloc(32)}));
  await assert.rejects(rpc(signed('state'),{...away,config:{...away.config,key:undefined,cert:undefined}}));
  await assert.rejects(rpc(signed('messages',{transport:'hmtp'})));
  await assert.rejects(rpc(signed('messages',{transport:'peer'})));
  Object.assign(report,{mutualTLS:true,pinnedBrowser:true,replayRejected:true,adminBlocked:true});
  return {report,close,
   async submit(draft){
    // Simulate a lost response AFTER sqlite committed the message.
    service.prependOnceListener('request',(_req,res)=>{res.end=()=>res.destroy()});
    await call('messages',draft,504);
    const {sent}=await call('messages');
    assert.equal(sent[0].state,'queued');
    assert.equal(sent[0].receipt,await submissionDigest(draft));
    assert.equal((await call('messages',draft)).state,'queued');
    await call('messages',{...draft,body:'수정한 편지'},409);
    assert.equal((await call('messages')).sent.length,1);
    Object.assign(report,{lostReceiptRecovered:true,editedRetryBlocked:true,queuedCopies:1});
   },
   async disconnect(){
    await stop(service);
    assert.equal((await call('state')).offline,true);
    await call('messages',undefined,502);
   },
   async reconnect(){
    await listen(service,dest.port);
    assert(!(await call('state')).offline);
    const data=await call('messages');assert.equal(data.inbox.length,4);
    const again=await call('messages');assert.deepEqual(again.inbox,data.inbox);
    Object.assign(report,{receivedWhileDisconnected:true,readAgainBeforeAck:true});
    return data;
   },
   async ack(ids){
    outOfSpace=true;
    await call('messages/ack',{ids},409);
    assert.equal((await call('messages')).inbox.length,ids.length);
    outOfSpace=false;
    report.fullArchivePreservesMail=true;
    await call('messages/ack',{ids});
    await call('messages/ack',{ids});
    assert.equal((await call('messages')).inbox.length,0);
    report.ackAfterStorage=true;
   }
  };
 }catch(e){await close();throw e}
}
export const travelTrial=()=>standardTrial({journey});
