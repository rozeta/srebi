import {target,probeIdentity,internet4,resolver} from '../direct/dns.mjs';
import {internet6,installed6} from '../direct/ip.mjs';
import {python} from '../direct/mail.mjs';
import {domainName} from '../../core/mail-api.mjs';
import {networkInterfaces} from 'node:os';
const addresses=()=>Object.values(networkInterfaces()).flat().filter(n=>!n.internal).map(n=>n.address);
export function classify({family,source,observation,identity,approved=false,staticIP=false,spf=false}){
 const publicAddress=family===6?internet6:internet4;
 if(family===6&&!publicAddress(source))return 'no-ipv6';
 if(!observation||observation.state!=='connected')return observation?.stage==='tls'?'tls-unavailable':'inconclusive';
 if(!publicAddress(observation.observed))return 'unknown-source';
 if(identity?.state==='different-ip')return 'changed-source';
 if(identity?.state!=='confirmed')return 'no-confirmed-ptr';
 if(!staticIP||!approved)return 'check-provider';
 if(!spf)return 'review-spf';
 return 'ready-for-dns-check';
}
// The only remote connection is a STARTTLS greeting to a public Gmail MX.
// Never persist a network ID or choose the operator's approval for the user.
export async function checkLine({domain,consent=false,run=python,dns=resolver,local=addresses()}){
 const host='mail.'+domainName(domain);
 const trials=[];
 for(const family of [4,6]){
  const sources=local.filter(family===4?internet4:internet6);
  const item={family,publicCount:sources.length,greeting:false,ptr:false,result:'not-tested'};
  trials.push(item);
  if(family===6&&!sources.length){item.result='no-ipv6';continue}
  if(!consent)continue;
  if(family===6&&sources.length!==1){item.result='select-ipv6';continue}
  try{
   const mx=await target('gmail.com',dns,family);
   const source=family===6?sources[0]:undefined;
   const observation=await run({action:'probe',host,...mx,source});
   item.greeting=observation.state==='connected';
   const identity=item.greeting?await probeIdentity(observation.observed,{family,ip:source},dns):null;
   item.ptr=identity?.state==='confirmed';
   item.result=classify({family,source,observation,identity});
  }catch{item.result='inconclusive'}
 }
 return {version:1,at:new Date().toISOString(),scope:consent?'gmail-starttls':'offline',mailSent:false,trials};
}
