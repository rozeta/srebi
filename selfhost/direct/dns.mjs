import {homeSPF,homeChecks,validateHome} from './home.mjs';
import {internet6,normalized,reverse6} from './ip.mjs';
import {Resolver} from 'node:dns/promises';
import {internet4} from './ip.mjs';
import {domainName} from '../../core/mail-api.mjs';
import {bad} from './mail.mjs';

export {internet4} from './ip.mjs';
export const resolver=new Resolver({timeout:3200,tries:2});
export const norm=s=>String(s).toLowerCase().replace(/\.$/,'');
async function records(query) {
  try{return await query()}catch(e){if(['ENODATA','ENOTFOUND'].includes(e.code))return [];throw e}
}
export function config(domain,body) {
  if(!internet4(body.ip)&&!internet6(body.ip))bad(body.profile==='home'?'현재 단독으로 사용하는 공인 IPv4를 입력하세요.':'통신사가 할당한 고정 공인 IPv4 또는 IPv6를 입력해 주세요.');
  const host=domainName(body.host||'mail.'+domain);
  if(host.length>253||(host!==domain&&!host.endsWith('.'+domain))||domain.length>215)
    bad('메일 호스트는 인증한 도메인 또는 그 하위 주소여야 해요.');
  const c={domain,ip:normalized(body.ip),host};
  if(body.profile==='home'){validateHome(c);c.profile='home'}
  else if(body.profile!=null&&body.profile!=='fixed')bad('회선 방식을 확인하세요.');
  return c;
}

export function plan(c,k){
  const {host,ip,domain}=c,v6=internet6(ip);
  const rr=[
    {name:host,type:v6?'AAAA':'A',value:ip},
    {name:domain,type:'TXT',value:'v=spf1 '+(v6?'ip6:':'ip4:')+ip+' -all'},
    {name:k.selector+'._domainkey.'+domain,type:'TXT',value:'v=DKIM1; k=rsa; p='+k.publicData},
    {name:'_dmarc.'+domain,type:'TXT',value:'v=DMARC1; p=none'}
  ];
  if(c.profile==='home'){
    validateHome(c);
    rr[0].ttl=60;
    rr[1].value=homeSPF(host);
    rr.push({name:domain,type:'MX',value:'10 '+host+'.'});
  }
  const ptr={name:v6?reverse6(ip):ip.split('.').reverse().join('.')+'.in-addr.arpa',type:'PTR',value:host};
  return {config:c,rr,ptr,selector:k.selector};
}
function tag(txt,key){
  return txt.split(';').map(t=>t.trim()).find(t=>t.startsWith(key+'='))?.slice(key.length+1)?.trim();
}
async function forward(dns,ip,name){
  const rows=await records(()=>internet6(ip)?dns.resolve6(name):dns.resolve4(name));
  return rows.map(normalized);
}
// A provider-supplied hostname can satisfy FCrDNS even if it is not under the
// sender domain. Never use it as the sender identity or sign with that name.
export async function forwardConfirmed(ip,host,ptr,dns){
  const names=ptr.map(norm);
  if(names.includes(host))return host; // caller still verifies the host A record
  let uncertain=false;
  for(const name of names.slice(0,3)){
    try{domainName(name)}catch{continue}
    if(/\.(?:local|localhost|home|internal|arpa|onion)$/.test(name))continue;
    try{
      if((await forward(dns,ip,name)).includes(ip))return name;
    }catch{uncertain=true}
  }
  if(uncertain)throw Error('PTR forward lookup failed');
  return null;
}
// A TLS greeting can reveal the public address even behind a router. Only
// inspect that observation, never an arbitrary IP supplied in the request.
export async function probeIdentity(observed,{family=4,ip},dns){
  if(!(family===6?internet6:internet4)(observed))return {state:'unobserved'};
  const address=normalized(observed);
  if(ip&&normalized(ip)!==address)return {state:'different-ip'};
  try{
    const ptr=await records(()=>dns.reverse(address));
    if(!ptr.length)return {state:'missing'};
    // No A/AAAA check has run yet, even for the user's own mail hostname.
    const name=await forwardConfirmed(address,null,ptr,dns);
    return name?{state:'confirmed',name}:{state:'unconfirmed'};
  }catch{return {state:'unknown'}}
}
export async function inspect(c,k,dns=resolver){
  const p=plan(c,k),{domain,host,ip}=c;
  const txt=async name=>(await records(()=>dns.resolveTxt(name))).map(v=>v.join(''));
  const queries=[forward(dns,ip,host),records(()=>dns.reverse(ip)),txt(domain),
    txt(p.rr[2].name),txt(p.rr[3].name),records(()=>dns.resolveMx(domain))];
  const results=await Promise.allSettled(queries);
  const [a,ptr,all,dk,policy,mx]=results.map(r=>r.value||[]);
  let confirmed=null;
  try{confirmed=await forwardConfirmed(ip,host,ptr,dns)}catch{results[1]={status:'rejected'}}
  const spf=all.filter(t=>/^v=spf1(?:\s|$)/i.test(t));
  const dmarc=policy.filter(t=>/^v=DMARC1\s*;/i.test(t));
  const terms=spf[0]?.trim().toLowerCase().split(/\s+/)||[];
  const v6=internet6(ip);
  const mechanism=(terms[1]||'').replace(/^\+/,'');
  const [prefix,mask,extra]=mechanism.split('/');
  const authorizesIP=prefix.startsWith(v6?'ip6:':'ip4:')&&normalized(prefix.slice(4))===ip&&extra===undefined&&
    (mask===undefined||mask===(v6?'128':'32'));
  // Conservative profile; this is deliberately not a full RFC 7208 evaluator.
  const flags=[
    [v6?'AAAA':'A',a.length===1&&a[0]===ip,a.length?'이미 연결된 IP가 달라요. 다른 메일 호스트 이름을 선택하세요.':'메일 호스트에 공인 IP를 등록하세요.'],
    ['PTR',!!confirmed&&(confirmed!==host||a.includes(ip)),'통신사에 IP의 역방향 이름을 '+host+'로 요청하세요.'],
    ['SPF',c.profile==='home'?spf.length===1&&terms.join(' ')===homeSPF(host):spf.length===1&&authorizesIP&&['-all','~all'].includes(terms.at(-1))&&terms.slice(2,-1).every(t=>/^(?:ip4:|ip6:|include:)[^\s]+$/.test(t)),
       spf.length?'기존 SPF를 유지하고 발송 IP와 정책을 검토하세요. 두 번째 SPF를 만들지 마세요. 복잡한 정책은 자동 판정하지 않아요.':'기존 발신자가 없는 경우에만 새 SPF를 추가하세요.'],
    ['DKIM',dk.length===1&&/^v=DKIM1\s*;/.test(dk[0])&&(!tag(dk[0],'k')||tag(dk[0],'k')==='rsa')&&tag(dk[0],'p')?.replace(/\s/g,'')===k.publicData,
       dk.length?'이 선택자의 공개키가 기기와 달라요. 기존 키를 확인하세요.':'이 기기의 공개키를 DNS에 등록하세요.'],
    ['DMARC',dmarc.length===1&&['none','quarantine','reject'].includes(tag(dmarc[0],'p')),'도메인에 게시된 DMARC 정책을 확인하세요. 기존 정책을 완화하지 마세요.']
  ];
  const checks=flags.map(([name,pass,hint],i)=>({name,state:results[i].status==='rejected'?'unknown':pass?'ok':'pending',
    hint:results[i].status==='rejected'?'DNS 조회 실패. 다시 확인하세요.':pass?'확인됨':hint}));
  if(confirmed&&confirmed!==host)checks[1].hint='통신사 이름으로 정방향 일치 · '+confirmed;
  const inbound=results[5].status==='rejected'?null:mx.map(v=>norm(v.exchange));
  if(c.profile==='home')checks.push(...await homeChecks(c,dns,inbound));
  const conflict=[a.length,spf.length,dk.length,dmarc.length,mx.length];
  const zone=p.rr.map((r,i)=>{
    const index=[0,2,3,4,5][i];
    if(conflict[i]||results[index].status==='rejected')return '';
    const val=r.type==='TXT'?r.value.match(/.{1,200}/g).map(x=>'"'+x+'"').join(' '):r.value;
    return r.name+'. '+(r.ttl||300)+' IN '+r.type+' '+val;
  }).filter(Boolean).join('\n');
  return {...p,checks,zone,inbound,confirmed,dnsReady:checks.every(v=>v.state==='ok')};
}
export async function target(domain,dns=resolver,family=4){
  domain=domainName(domain);
  let mx;
  try{mx=await dns.resolveMx(domain)}catch(e){
    if(e.code==='ENODATA')mx=[];else throw e;
  }
  if(mx.some(v=>!norm(v.exchange)))bad('이 도메인은 메일을 받지 않는다고 공지했어요.',422);
  if(!mx.length)mx=[{exchange:domain,priority:0}];
  let transient=false;
  for(const {exchange} of mx.sort((a,b)=>a.priority-b.priority).slice(0,5)){
    const name=domainName(exchange);
    if(/\.(?:local|localhost|home|internal|arpa|onion)$/.test(name))continue;
    try{
      const ips=await records(()=>family===6?dns.resolve6(name):dns.resolve4(name));
      const ip=normalized(ips.find(family===6?internet6:internet4));
      if(ip)return {mx:name,ip};
    }catch{transient=true}
  }
  if(transient)throw Error('DNS temporarily unavailable');
  bad('상대 서버에 일치하는 공인 IP 버전의 수신 주소가 없어요.',422);
}

// Local domain verification follows the machine's configured DNS resolvers.
export async function systemDNS(name,type,dns=resolver){
 try{
  if(type==='TXT')return (await dns.resolveTxt(name)).map(chunks=>chunks.join(''));
  if(type==='MX')return (await dns.resolveMx(name)).map(r=>r.priority+' '+r.exchange);
  throw Error('unknown record');
 }catch(e){
  if(['ENODATA','ENOTFOUND'].includes(e.code))return [];
  throw Object.assign(Error('기기에 설정된 DNS 응답을 확인할 수 없어요.'),{code:503});
 }
}
