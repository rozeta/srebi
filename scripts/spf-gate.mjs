// Setup only. No deployment, DNS writes or SMTP. Private credentials stay on
// their own sides: only the public signing key appears in the generated config.
import {resolve,join} from 'node:path';
import {createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {localProfile} from '../selfhost/cloud/policy.mjs';
import {devicePublic,gateCall,validGate} from '../selfhost/gate/client.mjs';
import {manualSPF,checkWildcard,spfKind,saveCredential} from '../selfhost/direct/temporary-spf.mjs';
import {resolver} from '../selfhost/direct/dns.mjs';
const ensure=v=>{if(!v)throw Error()};
const root=resolve(process.env.POSTROOM_DATA||'postroom-data');
const [op,address,host,zone,review,...etc]=process.argv.slice(2);
let step='usage: prepare|check|link me@example.org gate.account.workers.dev ZONE_ID [REVIEW]';
async function main(){
 ensure(['prepare','check','link'].includes(op)&&validGate(host)&&/^[0-9a-f]{32}$/.test(zone||'')&&
  (op==='link'?/^[0-9a-f]{24}$/.test(review||''):!review)&&!etc.length);
 step='verified primary, screened-v1 and bounce routing';
 const {cfg,domain}=localProfile(root,address);
 ensure(cfg.profile==='screened-v1'&&cfg.bounces&&!address.includes('+')&&address.split('@')[0].length<=28&&domain.length<=200);
 step='signing key';
 const pub=devicePublic(root,address,op==='prepare');
 const config={name:host.split('.')[0],main:'worker.mjs',compatibility_date:'2025-11-01',workers_dev:true,preview_urls:false,
  vars:{ZONE:zone,DOMAIN:domain,DEVICE:pub,HOST:host},
  durable_objects:{bindings:[{name:'LEASE',class_name:'DNSLease'}]},
  migrations:[{tag:'v1',new_sqlite_classes:['DNSLease']}]};
 if(op==='prepare')return config;
 const current=spfKind(root,address);
 const localCheck=()=>{
  step='finish pending cleanup and disable individual and server senders first';
  const db=new DatabaseSync(join(root,'postroom.sqlite'),{readOnly:true});
  try{
   ensure(!db.prepare('SELECT 1 FROM manual_spf_cleanup WHERE domain=? UNION ALL SELECT 1 FROM manual_senders WHERE address=? UNION ALL SELECT 1 FROM direct_routes WHERE domain=? AND active=1').get(domain,address,domain));
   ensure(current===spfKind(root,address));
  }finally{db.close()}
 };
 localCheck();
 step='matching published SPF, MX and wildcard check';
 const spf=(await resolver.resolveTxt(domain)).map(v=>v.join('')).filter(v=>/^v=spf1\b/i.test(v));
 const mx=await resolver.resolveMx(domain);
 ensure(spf.length===1&&spf[0]===manualSPF(domain)&&mx.length&&mx.every(m=>/^route[123]\.mx\.cloudflare\.net\.?$/i.test(m.exchange)));
 await checkWildcard(resolver,domain);
 step='signed gate check';
 const gate={kind:'gate',address,host};
 await gateCall(root,gate,'check');
 const digest=createHash('sha256').update(JSON.stringify([config,address,current])).digest('hex').slice(0,24);
 if(op==='check')return {address,host,replace:current||'none',review:digest,dnsChanged:false,sendsMail:false};
 step='matching review code';ensure(review===digest);
 localCheck();
 step='encrypted settings';
 saveCredential(root,gate);
 ensure(spfKind(root,address)==='gate');
 return {address,host,linked:true,restartRequired:true,revokePreviousTokenAtProvider:current==='zone'};
}
try{console.log(JSON.stringify(await main(),null,2))}
catch{console.error('SPF gate stopped. Check '+step);process.exitCode=1}
