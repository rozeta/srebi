import {connect,createServer} from 'node:tls';
import {setTimeout as wait} from 'node:timers/promises';
import {sha,need} from './identity.mjs';

export const PORT=48483, MAX=36_000_000;
const ALPN='srebi-mail/1';
const uuid=/^[a-f0-9-]{36}$/;
const hash=/^[0-9a-f]{64}$/;
function config(me,contact){
 return {key:me.key,cert:me.cert,ca:[contact.cert],minVersion:'TLSv1.3',maxVersion:'TLSv1.3',
   ALPNProtocols:[ALPN],rejectUnauthorized:true,requestCert:true,handshakeTimeout:8000};
}
export function listen(me,contact,accept){
 const server=createServer(config(me,contact),socket=>{
  socket.on('error',()=>{});
  if(!socket.authorized||socket.alpnProtocol!==ALPN||sha(socket.getPeerCertificate().raw)!==contact.pin)return socket.destroy();
  accept(socket);
 });
 server.on('tlsClientError',()=>{});
 server.maxConnections=4;
 return server;
}
export function dial(me,contact,host,port=PORT){
 const socket=connect({...config(me,contact),host,port,autoSelectFamily:false,
   checkServerIdentity:(_,peer)=>sha(peer.raw)===contact.pin?undefined:Error('pin mismatch')});
 socket.on('error',()=>{});
 socket.setTimeout(10000,()=>socket.destroy());
 return socket;
}
// A turn is one offer, optional MIME bytes and one durable storage acknowledgement.
// The initiator sends first, then receives over that same authenticated stream.
function channel(socket){
 const iterator=socket[Symbol.asyncIterator]();
 let rest=Buffer.alloc(0);
 async function read(n){
  const result=Buffer.alloc(n);
  for(let pos=0;pos<n;){
   if(!rest.length){
    const chunk=await iterator.next();
    need(!chunk.done);
    rest=chunk.value;
   }
   const take=Math.min(n-pos,rest.length);
   rest.copy(result,pos,0,take);pos+=take;rest=rest.subarray(take);
  }
  return result;
 }
 async function send(bytes){
  need(!socket.destroyed);
  if(!socket.write(bytes))await new Promise((ok,no)=>{
   const done=()=>{socket.off('close',closed);ok()};
   const closed=()=>{socket.off('drain',done);no(Error('closed'))};
   socket.once('drain',done);socket.once('close',closed);
  });
 }
 async function write(a){
  const s=Buffer.from(JSON.stringify(a),'ascii'),n=Buffer.alloc(2);
  need(s.length<=1024);n.writeUInt16BE(s.length);
  await send(Buffer.concat([n,s]));
 }
 async function next(){
  const n=(await read(2)).readUInt16BE();
  need(n>0&&n<=1024);
  const line=(await read(n)).toString('utf8'),a=JSON.parse(line);
  need(Array.isArray(a)&&JSON.stringify(a)===line);
  return a;
 }
 return {read,write,send,next};
}
function same(a,b){return JSON.stringify(a)===JSON.stringify(b)}
export async function exchange(socket,link,initiator,{repeat=false,signal,stats={sent:0,received:0,repeated:0}}={}){
 const {local,remote}=link;
 need(socket.authorized&&socket.alpnProtocol===ALPN&&sha(socket.getPeerCertificate().raw)===link.pin);
 socket.setTimeout(150000,()=>socket.destroy());
 const c=channel(socket);
 const active=()=>need(!socket.destroyed&&!signal?.aborted);
 await c.write([ALPN,local,remote]);
 need(same(await c.next(),[ALPN,remote,local]));
 async function transmit(){
  active();
  const item=await link.next();
  if(!item){await c.write(['idle']);return}
  const {id,wire}=item,digest=sha(wire);
  need(uuid.test(id)&&wire.length>0&&wire.length<=MAX);
  await c.write(['offer',id,wire.length,digest]);
  let ack=await c.next();
  if(same(ack,['send',id])){
   active();
   await c.send(wire);
   ack=await c.next();
  }else stats.repeated++;
  need(same(ack,['stored',id,digest]));
  await link.delivered(id);
  stats.sent++;
 }
 async function receive(){
  active();
  const offer=await c.next();
  if(same(offer,['idle']))return;
  const [op,id,n,digest]=offer;
  need(offer.length===4&&op==='offer'&&typeof id==='string'&&uuid.test(id)&&
    Number.isSafeInteger(n)&&n>0&&n<=MAX&&typeof digest==='string'&&hash.test(digest));
  if(!await link.seen(id,digest)){
   await c.write(['send',id]);
   const wire=await c.read(n);
   need(sha(wire)===digest);
   active();
   await link.store(id,digest,wire,active);
   stats.received++;
  }else stats.repeated++;
  active();
  await c.write(['stored',id,digest]);
 }
 try{
  do{
   if(initiator){await transmit();await receive()}
   else{await receive();await transmit()}
   if(repeat)await wait(2500,null,{signal});
  }while(repeat&&!socket.destroyed);
  return stats;
 }finally{socket.end()}
}
