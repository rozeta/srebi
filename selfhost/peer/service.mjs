import {networkInterfaces} from 'node:os';
import {isIPv4,isIPv6} from 'node:net';
import {once} from 'node:events';
import {resolver,internet4} from '../direct/dns.mjs';
import {internet6,normalized} from '../direct/ip.mjs';
import {mailbox} from './mail.mjs';
import {need,inspectCard} from './identity.mjs';
import {exchange,dial,listen,PORT} from './wire.mjs';
import {trial} from './trial.mjs';

export {systemDNS} from '../direct/dns.mjs';
export function permittedAddress(ip){
 if(typeof ip!=='string'||ip.length>45||ip.includes('%'))return false;
 return internet4(ip)||internet6(ip)||
  (isIPv4(ip)&&/^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(ip)&&!ip.endsWith('.255'))||
  (isIPv6(ip)&&/^f[cd]/i.test(ip)&&!ip.includes('.'));
}
function interfaces(){
 return [...new Set(Object.values(networkInterfaces()).flat().filter(i=>!i.internal&&permittedAddress(i.address)).map(i=>normalized(i.address)))];
}
const net={
 interfaces,
 bind(server,host){server.listen({host,port:PORT,exclusive:true,ipv6Only:isIPv6(host)})},
 dial
};
export function peerService(config,transport=net){
 const box=mailbox(config);
 let generation=0,active=null,previous=null,changing=false,inTrial=false,lastTrial=0;
 function stop(reason='stopped'){
  generation++;
  const s=active;
  if(!s)return;
  active=null;clearTimeout(s.timer);
  s.controller.abort();
  s.server?.close();
  s.socket?.destroy();
  for(const raw of s.sockets)raw.destroy();
  previous={...s.info,state:reason,until:0};
 }
 async function start(p,role){
  need(!active&&p.approved===true&&permittedAddress(p.ip),'연결 중인지, 허가된 IP인지 확인하세요.',409);
  const host=normalized(p.ip),expected=generation;
  if(role==='wait')need(transport.interfaces().includes(host),'이 기기에 할당된 주소를 하나 선택하세요.');
  const link=await box.link(p.id);
  need(generation===expected&&link.pin===p.pin,'상대의 기기 지문이 달라요.',409);
  const info={id:p.id,role,state:role==='wait'?'waiting':'connecting',until:Date.now()+300000,
   stats:{sent:0,received:0,repeated:0}};
  const s=active={info,controller:new AbortController(),sockets:new Set()};
  const finish=why=>{if(active===s)stop(why)};
  s.timer=setTimeout(()=>finish('expired'),300000);
  function connected(socket){
   if(active!==s||info.state==='connected')return socket.destroy();
   s.socket=socket;
   if(role==='wait')s.server.close();
   info.state='connected';
   socket.on('close',()=>finish('ended'));
   exchange(socket,link,role==='connect',{repeat:true,signal:s.controller.signal,stats:info.stats})
    .then(()=>finish('ended'),()=>finish('interrupted'));
  }
  try{
   if(role==='wait'){
    const server=s.server=listen(link.me,link.peer,connected);
    server.on('connection',raw=>{s.sockets.add(raw);raw.on('close',()=>s.sockets.delete(raw))});
    transport.bind(server,host);
    await once(server,'listening');
    server.on('error',()=>finish('interrupted'));
   }else{
    const socket=s.socket=transport.dial(link.me,link.peer,host);
    socket.once('secureConnect',()=>connected(socket));
    socket.on('close',()=>finish('interrupted'));
   }
   return info;
  }catch{finish('interrupted');need(false,'해당 IP에서 직접 교환을 시작하지 못했어요.',409)}
 }
 async function handle(op,p){
  if(op==='status')return {session:active?.info??previous,peers:await box.list(),port:PORT};
  if(op==='interfaces')return {addresses:transport.interfaces()};
  if(op==='inspect'){
   const {remote,pin,expires}=inspectCard(p.card);return {remote,pin,expires};
  }
  if(op==='trial'){
   need(!inTrial&&Date.now()-lastTrial>5000,'잠시 후 다시 시험하세요.',429);
   lastTrial=Date.now();inTrial=true;
   try{return await trial()}finally{inTrial=false}
  }
  if(op==='stop'){stop();return {stopped:true}}
  need(!changing,'앞의 작업이 끝난 뒤 다시 시도하세요.',409);
  changing=true;
  try{
   if(op==='card')return await box.card(p.local);
   if(op==='pair'&&p.approved===true)return await box.pair(p.local,p.card,p.pin);
   if(op==='cancel'&&p.approved===true){
    need(!active,'기기 간 교환을 먼저 종료하세요.',409);
    await box.cancel(p.job);return {cancelled:true};
   }
   if(op==='remove'&&p.approved===true){
    need(!active,'교환을 먼저 종료하세요.',409);
    await box.remove(p.id);previous=null;return {removed:true};
   }
   if(['wait','connect'].includes(op))return await start(p,op);
   need(false,'직접 교환 요청을 확인하세요.');
  }finally{changing=false}
 }
 return {list:box.list,enqueue:box.enqueue,handle,stop};
}
