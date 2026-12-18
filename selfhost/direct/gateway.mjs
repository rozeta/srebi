// RFC 6886 section 3.2. Only a two-byte external-address query. Never
// request a mapping or change the gateway, even if a reply is missing.
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {createSocket} from 'node:dgram';
import {isIPv4} from 'node:net';
import {networkInterfaces} from 'node:os';
import {internet4} from './ip.mjs';

export function addressClass(ip){
 if(!isIPv4(ip))return 'unknown';
 if(internet4(ip))return 'public';
 if(/^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip))return 'shared';
 if(/^(?:192\.168\.|10\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(ip))return 'private';
 return 'reserved';
}
export function decodeGateway(packet){
 if(packet.length!==12||packet[0]!==0||packet[1]!==128||packet.readUInt16BE(2)!==0)return {state:'unknown'};
 const ip=[...packet.subarray(8)].join('.');
 const state=addressClass(ip);
 return state==='public'?{state,ip}:{state};
}
async function gateway(){
 if(process.platform!=='darwin')return;
 const {stdout}=await promisify(execFile)('/sbin/route',['-n','get','default'],{timeout:2000,maxBuffer:8192});
 const ip=stdout.match(/^\s*gateway:\s*(\S+)/m)?.[1],nic=stdout.match(/^\s*interface:\s*(\S+)/m)?.[1];
 if(addressClass(ip)!=='private'||!nic)return;
 const num=s=>s.split('.').reduce((v,x)=>(v<<8)+Number(x),0);
 return networkInterfaces()[nic]?.some(i=>!i.internal&&i.family==='IPv4'&&i.address!==ip&&
  (num(i.address)&num(i.netmask))===(num(ip)&num(i.netmask)))?ip:undefined;
}
export async function readGateway(){
 const ip=await gateway().catch(()=>null);
 if(!ip)return {state:'unavailable'};
 return new Promise(resolve=>{
  const sock=createSocket('udp4');
  let done=false;
  const finish=result=>{
   if(done)return;
   done=true;
   clearTimeout(timer);
   try{sock.close()}catch{}
   resolve(result);
  };
  const timer=setTimeout(()=>finish({state:'unknown'}),2300);
  sock.on('error',()=>finish({state:'unknown'}));
  sock.on('message',packet=>finish(decodeGateway(packet)));
  sock.connect(5351,ip,()=>{if(!done)sock.send(Buffer.from([0,0]))});
 });
}
