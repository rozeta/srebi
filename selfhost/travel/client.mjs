import http from 'node:http';
import {assets,shield} from '../local-ui.mjs';
import {pairing} from '../security/pair.mjs';
import {inspectDocument} from '../security/document.mjs';
import {digest,localOrigin} from './identity.mjs';
import {allowed,collect,limit,exchange,answer,fail} from './sync.mjs';

const status='/api/v1/state';
const localDocument='/api/v1/local/document';
const success=value=>({status:200,body:Buffer.from(JSON.stringify(value))});
const denied=()=>fail(403,'등록된 이동용 브라우저와 기기 시계를 확인하세요.');

// During initial enrollment the process has no network destination or peer.
// In normal operation a missing or changed browser pin is never enrolled.
export function travelClient({enroll,registered,remote}){
 if(enroll?remote||!registered:!remote?.identity?.browser)throw Error('이동 기기 설정을 확인하세요.');
 const verify=pairing(enroll,localOrigin,Date.now,remote?.identity.browser);
 const vault=remote?digest(remote.identity.pinned).slice(0,32):null;
 let cached;
 async function dispatch(req){
  const {url:path,method,headers}=req;
  if(enroll&&!(path===status&&method==='GET'))return denied();
  if(!allowed(method,path)&&!(method==='POST'&&path===localDocument))return denied();
  if(headers.origin&&headers.origin!==localOrigin||method==='POST'&&headers['content-type']!=='application/json')return denied();
  const bytes=await collect(req,limit(method,path));
  if(!verify(method,path,headers,bytes))return denied();
  if(enroll){
   registered();
   return success({paired:true});
  }
  if(path!==status&&headers['x-srebi-home']!==vault)return fail(409,'메일 서버가 바뀌었어요. 이 창을 닫고 다시 여세요.');
  if(path===localDocument){
   const item=JSON.parse(bytes);
   if(item?.mode!=='check')return denied();
   const report=await inspectDocument(item.file,false);
   return report.ok?success(report):fail(400,'문서 구조나 검사기를 확인하세요.');
  }
  try{
   const result=await exchange(remote,method,path,headers,bytes);
   if(path===status&&result.status===200){
    const state=JSON.parse(result.body);
    if(!state.travel||state.vault!==vault)throw Error('profile');
    cached={...state,offline:true,directDomains:[],transportReady:false};
   }
   return result;
  }catch{
   if(path===status&&cached)return success(cached);
   if(method==='POST'&&path==='/api/v1/messages')return fail(504,'접수 결과가 불확실해요. 같은 초안을 유지하고 동기화한 뒤 확인하세요.');
   return fail(502,'내 메일 서버와 연결이 끊겼어요. 저장된 편지와 초안은 남아 있어요.');
  }
 }
 const server=http.createServer({maxHeaderSize:8192,headersTimeout:10000,requestTimeout:60000},async(req,res)=>{
  shield(res);
  try{
   if(req.headers.host!==new URL(localOrigin).host||!/^\/(?!\/)/.test(req.url))return answer(res,denied());
   if(req.url.startsWith('/api/')||req.url.startsWith('/agent/'))return answer(res,await dispatch(req));
   const url=new URL(req.url,localOrigin);
   if(url.origin!==localOrigin)return answer(res,denied());
   if(enroll){
    if(req.url==='/'){
     res.writeHead(200,{'content-type':'text/html; charset=utf-8'}).end('<!doctype html><html lang="ko"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Srebi · 기기 등록</title><main><h1>Srebi · 이동 기기 등록</h1><p>이 브라우저에서만 내 메일 서버에 연결할 수 있어요. 개인 기기에서 진행하세요.</p><button>이 브라우저 등록</button><p role="status"></p></main><script type="module" src="/desk/travel-pair.js"></script></html>');
     return;
    }
    if(!['/desk/travel-pair.js','/desk/device.js','/favicon.svg'].includes(req.url))return answer(res,denied());
   }
   assets(req,res,url);
  }catch{answer(res,fail(400,'요청 형식과 크기를 확인하세요.'))}
 });
 server.maxConnections=24;
 return server;
}
