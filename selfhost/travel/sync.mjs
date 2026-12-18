// The Internet-facing service has four operations. No web content, arbitrary
// URL, browser enrollment, administration, agent commands or SMTP proxy.
import https from 'node:https';
import {X509Certificate} from 'node:crypto';
import {checkServerIdentity} from 'node:tls';
import {mailApi} from '../../core/mail-api.mjs';
import {submissionDigest} from '../../public/desk/continuity.js';
import {incoming} from '../../public/desk/filter.js';
import {pairing} from '../security/pair.mjs';
import {checkAttachments} from '../security/antivirus.mjs';
import {digest,localOrigin,serviceName} from './identity.mjs';

const operations=new Map([
 ['GET /api/v1/state','/mail/v1/status'],
 ['GET /api/v1/messages','/mail/v1/collect'],
 ['POST /api/v1/messages','/mail/v1/submit'],
 ['POST /api/v1/messages/ack','/mail/v1/stored']
]);
const routes=new Map([...operations].map(([key,path])=>[path,key.split(' ')]));
const proofs=['x-postroom-key','x-postroom-nonce','x-postroom-proof'];
export const allowed=(method,path)=>operations.has(method+' '+path);
export const fail=(status,error)=>({status,body:Buffer.from(JSON.stringify({error}))});
export function answer(res,{status,body}){
 res.writeHead(status,{'content-type':'application/json','content-length':body.length,'cache-control':'no-store',
  'x-content-type-options':'nosniff','connection':'close'}).end(body);
}
export async function collect(stream,limit){
 const parts=[];let length=0;
 if(Number(stream.headers['content-length'])>limit)throw Error('size');
 for await(const chunk of stream){
  length+=chunk.length;if(length>limit)throw Error('size');
  parts.push(chunk);
 }
 if(!stream.complete)throw Error('cut');
 return Buffer.concat(parts);
}
export function limit(method,path){
 return method==='GET'?0:path==='/api/v1/messages'||path==='/api/v1/local/document'?36000000:8192;
}
function envelope(method,path,proof,body){
 if(!allowed(method,path)||method==='GET'&&body.length)return false;
 if(method==='POST'&&path==='/api/v1/messages'){
  let p;try{p=JSON.parse(body)}catch{return false}
  if(!p||p.aiDraft||p.transport!=null&&p.transport!=='smtp')return false;
 }
 return proofs.every(k=>typeof proof[k]==='string');
}
export function homeService({identity,db,direct,storage,copy,inspect=checkAttachments}){
 if(!direct?.smtpOnly||!storage||!copy)throw Error('SMTP 전용 설치와 보호 저장소가 필요해요.');
 const verify=pairing(null,localOrigin,Date.now,identity.browser);
 const vault=digest(new X509Certificate(identity.config.cert).raw).slice(0,32);
 function confirmLocal(mail){
  // Reconstruct from the server's encrypted row. Never trust a client's
  // replacement letter, or discard a pending row when the archive is full.
  try{
   if(!copy.matches(mail))copy.put(incoming(mail));
   return copy.matches(mail);
  }catch{return false}
 }
 async function dispatch(req){
  const route=routes.get(req.url);
  if(!req.socket.authorized||!req.socket.getPeerCertificate().raw?.equals(identity.pinned)||
   !route||req.method!=='POST'||req.headers['content-type']!=='application/octet-stream')
    return fail(403,'연결 권한을 확인하세요.');
  const [method,path]=route;
  const body=await collect(req,limit(method,path));
  const h={...req.headers,origin:localOrigin,'sec-fetch-site':'same-origin'};
  if(!verify(method,path,h,body)||!envelope(method,path,h,body))return fail(403,'기기 서명과 시계를 확인하세요.');
  const request=new Request(localOrigin+path,{method,headers:{'content-type':'application/json'},body:method==='POST'?body:undefined});
  const result=await mailApi(request,{db,owner:'local-operator',direct,storage,confirmLocal,checkAttachments:inspect,bindSubmission:submissionDigest});
  if(result.ok&&path==='/api/v1/state'){
   const {addresses,directDomains,transportReady}=await result.json();
   const state={travel:true,protected:false,smtpOnly:true,vault,addresses,directDomains,transportReady,
    domains:[...new Set(addresses.map(a=>a.split('@')[1]))],httpDomains:[],challenges:[]};
   return {status:200,body:Buffer.from(JSON.stringify(state))};
  }
  return {status:result.status,body:Buffer.from(await result.arrayBuffer())};
 }
 let running=0;
 const server=https.createServer({...identity.config,requestCert:true,handshakeTimeout:8000,maxHeaderSize:4096,
  requestTimeout:60000,headersTimeout:10000},async(req,res)=>{
  if(running>=2)return answer(res,fail(429,'진행 중인 작업이 끝난 뒤 다시 시도하세요.'));
  running++;
  try{answer(res,await dispatch(req))}
  catch{answer(res,fail(400,'동기화할 수 없어요. 전송 크기와 연결을 확인하세요.'))}
  finally{running--}
 });
 server.maxConnections=12;server.maxRequestsPerSocket=1;
 server.setTimeout(65000,s=>s.destroy());
 return server;
}

// One short-lived connection per request. After changing networks the next
// read opens a fresh connection. A POST is never retried by this transport.
export function exchange({identity,host,port=443},method,path,headers,body){
 if(!envelope(method,path,headers,body)||body.length>limit(method,path))return Promise.reject(Error('operation'));
 const signed=Object.fromEntries(proofs.map(k=>[k,headers[k]]));
 return new Promise((resolve,reject)=>{
  const request=https.request({...identity.config,host,port,servername:serviceName,agent:false,autoSelectFamily:false,
   path:operations.get(method+' '+path),method:'POST',headers:{...signed,'content-type':'application/octet-stream','content-length':body.length},
   checkServerIdentity(name,cert){
    return checkServerIdentity(serviceName,cert)||(!cert.raw.equals(identity.pinned)?Error('pin'):undefined);
   }
  },async response=>{
   try{
    if(response.headers['content-type']!=='application/json'||response.statusCode>=300&&response.statusCode<400)throw Error('protocol');
    const bytes=await collect(response,method==='GET'&&path==='/api/v1/messages'?50000000:2000000);
    JSON.parse(bytes);
    resolve({status:response.statusCode,body:bytes});
   }catch(e){response.destroy();reject(e)}
  });
  const stop=setTimeout(()=>request.destroy(Error('timeout')),65000);
  request.on('close',()=>clearTimeout(stop));
  const handshake=setTimeout(()=>request.destroy(Error('connect')),10000);
  request.on('socket',socket=>socket.once('secureConnect',()=>clearTimeout(handshake)));
  request.on('close',()=>clearTimeout(handshake));
  request.once('error',reject);
  request.end(body);
 });
}
