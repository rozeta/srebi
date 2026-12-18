import {domainName} from '../../core/mail-api.mjs';
import {bad} from './mail.mjs';
import {internet4} from './ip.mjs';

export const homeHost=domain=>'mail.'+domain;
export const homeSPF=host=>'v=spf1 a:'+host+' -all';
export function validateHome(c){
 const d=domainName(c.domain);
 if(d!==c.domain||d.split('.').length<3||d.length>215||c.host!==homeHost(d)||!internet4(c.ip))
  bad('별도로 인증한 하위 도메인과 공유기에서 현재 사용 중인 단독 공인 IPv4가 필요해요.');
}
export function homeApproval(body){
 if(body.approved!==true||body.dedicated!==true||body.authorized25!==true||
    body.confirmIP!==body.ip||![1,6,24].includes(body.hours))
  bad('현재 단독 공인 주소와 통신사의 유동 IP 서버 운영·TCP 25 허용 여부를 직접 확인하세요.');
 return body.hours*3600000;
}
async function optional(query){
 try{return await query()}catch(e){return e.code==='ENODATA'?[]:null}
}
// MX, SPF, selector, TLS name and domain remain stable across renewals.
// A changing address must never grant an unintended secondary host access.
export async function homeChecks(c,dns,inbound){
 validateHome(c);
 const [a,v6,cn]=await Promise.all([optional(()=>dns.resolve4(c.host,{ttl:true})),
   optional(()=>dns.resolve6(c.host)),optional(()=>dns.resolveCname(c.host))]);
 const only=inbound?.length===1&&inbound[0]===c.host;
 const single=a?.length===1&&a[0].address===c.ip&&Number.isInteger(a[0].ttl)&&a[0].ttl>=0&&a[0].ttl<=300;
 const check=(name,unknown,pass,hint)=>({name,state:unknown?'unknown':pass?'ok':'pending',
  hint:unknown?'DNS 응답을 확인할 수 없어요.':pass?'확인됨':hint});
 return [
  check('MX',!inbound,only,'이 도메인은 수신 서버로 '+c.host+' 한 곳만 사용해야 해요. 기존 MX를 덮어쓰지 마세요.'),
  check('TTL',!a,single,'현재 공인 IP 한 개와 짧은 TTL을 사용하세요. 캐시의 남은 시간만 확인할 수 있어요.'),
  check('별칭·IPv6',!v6||!cn,v6?.length===0&&cn?.length===0,'전용 수신 호스트에 CNAME이나 다른 주소가 있어요.')
 ];
}

// RFC 2136, one exact RRset prerequisite and one transaction. Output is a
// reviewable nsupdate request, never a shell command or secret.
export function updateRequest(c,previous){
 validateHome(c);
 if(!internet4(previous)||previous===c.ip)bad('이전 공인 주소와 변경된 단독 공인 IPv4가 필요해요.');
 const name=c.host+'.';
 return [
  'prereq yxrrset '+name+' IN A '+previous,
  'prereq nxrrset '+name+' IN CNAME',
  'prereq nxrrset '+name+' IN AAAA',
  'update delete '+name+' IN A '+previous,
  'update add '+name+' 60 IN A '+c.ip,
  'send',''
 ].join('\n');
}
