import {networkInterfaces} from 'node:os';
import {internet4,resolver,norm} from './dns.mjs';
import {internet6,normalized} from './ip.mjs';
import {domainName} from '../../core/mail-api.mjs';

const localIPs=()=>Object.values(networkInterfaces()).flat().filter(i=>!i.internal).map(i=>normalized(i.address));
async function query(fn){
 try{return await fn()}catch(e){return ['ENOTFOUND','ENODATA'].includes(e.code)?[]:null}
}
// A positive DNS result only describes the advertised destination. It says
// nothing about the router, 25/tcp, subscriber policy or mailbox placement.
export async function receiptDNS(domain,host,source,dns=resolver){
 const [mx,v4,v6,aliases]=await Promise.all([
  query(()=>dns.resolveMx(domain)),query(()=>dns.resolve4(host)),
  query(()=>dns.resolve6(host)),query(()=>dns.resolveCname(host))
 ]);
 const names=mx?.map(m=>norm(m.exchange))??[];
 const ips=[...v4||[],...v6||[]].map(normalized);
 const path=mx===null?'unknown':names.includes('')?'null-mx':
  !names.length?(domain===host?'implicit':'no-mx'):
  !names.includes(host)?'elsewhere':names.some(n=>n!==host)?'mixed':'dedicated';
 const address=[v4,v6,aliases].includes(null)?'unknown':aliases.length?'alias':
  !ips.length?'missing':ips.some(ip=>!internet4(ip)&&!internet6(ip))?'private':
  !source?'no-plan':ips.length!==1||ips[0]!==normalized(source)?'mismatch':'matches';
 return {path,address,mx:names.slice(0,10),publicCount:ips.filter(ip=>internet4(ip)||internet6(ip)).length};
}
export async function readiness({first,domain,owner,dns=resolver,consent=false,local=localIPs(),now=Date.now()}){
 domain=domainName(domain);
 const owned=await first('SELECT 1 FROM domains WHERE domain=? AND owner=?',domain,owner);
 if(!owned)throw Object.assign(Error('도메인 소유권을 먼저 확인하세요.'),{code:403});
 const count=await first("SELECT COUNT(*) AS n FROM mailboxes WHERE owner=? AND substr(address,instr(address,'@')+1)=?",owner,domain);
 const route=await first('SELECT host,ip,active,profile,until_ms FROM direct_routes WHERE domain=?',domain);
 const run=await first('SELECT host,bind,dkim,updated FROM receiver_status WHERE domain=?',domain);
 const recent=!!run&&now>=run.updated&&now-run.updated<45000&&local.includes(normalized(run.bind));
 const host=domainName(recent?run.host:route?.host||'mail.'+domain);
 if(host!==domain&&!host.endsWith('.'+domain))throw Error('invalid receiver host');
 const plan=route?.ip||null;
 const selected=plan&&local.includes(normalized(plan));
 return {
  domain,host,addresses:count.n,sending:!!route?.active&&(route.profile!=='home'||route.until_ms>now),planned:!!route,
  public4:local.filter(internet4).length,public6:local.filter(internet6).length,
  source:!plan?'unset':selected?'local':internet6(plan)?'missing-v6':'check-router',
  listener:recent?'recent':'unconfirmed',dkim:recent&&!!run.dkim,
  externalDelivery:'untested',changed:false,
  dns:consent===true?await receiptDNS(domain,host,plan,dns):null
 };
}
