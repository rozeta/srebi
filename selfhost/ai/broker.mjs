import {randomUUID,randomBytes} from 'node:crypto';
import {parseCall,permitted} from '../../public/desk/ai-tools.js';
const error=code=>({ok:false,error:code});
const ttl=15*60000;
// No filesystem, mailbox, key, or sending interface. Only an unlocked, paired
// tab can consume a request and decide what to return.
export function broker(origin,clock=Date.now,timeout=18000){
 const sessions=new Map();
 const base=origin+'/#ai';
 function finish(s,q,result){
  if(!q||!s.calls.delete(q.id))return;
  clearTimeout(q.timer);q.done(result);
 }
 function close(s){
  sessions.delete(s.secret);
  s.wait?.({closed:true});
  for(const q of s.calls.values())finish(s,q,error('disconnected'));
 }
 function sweep(){
  for(const s of sessions.values())if(clock()>=s.until||s.lease&&clock()-s.seen>45000)close(s);
 }
 function dispatch(s){
  if(!s.wait)return;
  const q=[...s.calls.values()].find(q=>!q.taken);
  if(!q)return;
  q.taken=true;
  s.wait({request:{id:q.id,name:q.name,args:q.args}});
 }
 function client(secret,name,args,signal){
  sweep();
  const key=parseCall(name,args);
  if(!key||typeof secret!=='string'||!/^[0-9a-f]{64}$/.test(secret))return error('invalid_call');
  let s=sessions.get(secret);
  if(key==='disconnect'){if(s)close(s);return {ok:true,state:'disconnected'}}
  if(key==='connect'&&!s){
   const id=randomBytes(6).toString('hex').toUpperCase();
   if(sessions.size>=6||[...sessions.values()].some(v=>v.id===id))return error('busy');
   s={id,secret,until:clock()+180000,calls:new Map(),budget:80};
   sessions.set(secret,s);
  }
  if(key==='connect'||key==='status')return {ok:true,state:!s?'disconnected':s.lease?'connected':'approval_required',
   reviewUrl:base,code:s?.id,expiresAt:s?.until,mailbox:s?.address,scopes:s?.scopes};
  if(!s?.lease)return {...error('approval_required'),reviewUrl:base};
  if(!permitted(key,args,s.scopes))return error('permission_required');
  if(s.calls.size>=4||s.budget<=0||signal?.aborted)return error('limit');
  s.budget--;
  return new Promise(resolve=>{
   const q={id:randomUUID(),name,args,done:resolve};
   const cancel=()=>finish(s,q,error('cancelled'));
   q.done=r=>{signal?.removeEventListener('abort',cancel);resolve(r)};
   signal?.addEventListener('abort',cancel,{once:true});
   q.timer=setTimeout(()=>finish(s,q,error(key==='prepare_send'?'check_drafts_before_retry':'browser_unavailable')),timeout);
   s.calls.set(q.id,q);dispatch(s);
  });
 }
 async function browser(p,addresses,signal){
  sweep();
  if(p?.action==='list')return {pending:[...sessions.values()].filter(s=>!s.lease).map(s=>s.id)};
  const s=[...sessions.values()].find(s=>s.id===p?.id);
  if(!s)return {closed:true};
  if(p.action==='grant'){
   if(s.lease||[...sessions.values()].some(v=>v.lease)||!addresses.includes(p.address)||!Array.isArray(p.scopes)||!p.scopes.includes('search')||
    p.scopes.some(x=>!['search','read','text','document','draft','sent'].includes(x))||p.scopes.some(x=>x==='text'||x==='document')&&!p.scopes.includes('read'))return {closed:true};
   s.lease=randomUUID();s.address=p.address;s.scopes=[...new Set(p.scopes)];s.until=clock()+ttl;s.seen=clock();
   return {lease:s.lease,until:s.until};
  }
  if(!s.lease||s.lease!==p.lease)return {closed:true};
  if(p.action==='revoke'){close(s);return {closed:true}}
  s.seen=clock();
  if(p.action==='answer'){
   const q=s.calls.get(p.requestId);
   if(!q?.taken)return {ignored:true};
   finish(s,q,p.result&&JSON.stringify(p.result).length<=40000?p.result:error('too_large'));
   return {ok:true};
  }
  if(p.action!=='wait'||s.wait||signal?.aborted)return {closed:true};
  return new Promise(resolve=>{
   const stop=()=>done({});
   const timer=setTimeout(stop,12000);
   function done(r){
    if(s.wait!==done)return;
    clearTimeout(timer);s.wait=null;signal?.removeEventListener('abort',stop);resolve(r);
   }
   s.wait=done;signal?.addEventListener('abort',stop,{once:true});dispatch(s);
  });
 }
 return {client,browser,sweep};
}
