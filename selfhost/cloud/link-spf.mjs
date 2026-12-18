// Only the authenticated local operator can import a scoped credential. This
// path never provisions a zone, edits the apex policy or deploys a Worker.
import {localProfile,policy} from './policy.mjs';
import {wranglerAuth} from './sync.mjs';
import {checkNamespace,currentSPF,dnsAPI,manualSPF,spfKind,saveCredential,spfAvailable} from '../direct/temporary-spf.mjs';
import {resolver} from '../direct/dns.mjs';
import {bad} from '../direct/mail.mjs';
const check=v=>{if(!v)throw Error('check')};
const linking=new Set();
export async function linkSPF({root,db,address,token,replace=false,dns=resolver,request=fetch,login=wranglerAuth}){
 if(linking.has(root))bad('이미 연결을 확인하고 있어요.',409);
 linking.add(root);
 let stage='일반 수신 중인 기본 주소와 반송 설정';
 try{
  const {cfg,domain}=localProfile(root,address);
  check(cfg.profile==='screened-v1'&&cfg.bounces===true);
  const clear=async()=>{
   stage='기존 연결, 켜진 발신 또는 미정리 DNS 기록';
   check(spfKind(root,address)!=='gate'&&spfAvailable(root,address)===replace);
   const query="SELECT 1 FROM manual_senders WHERE address=? UNION ALL SELECT 1 FROM direct_routes WHERE domain=? AND active=1 UNION ALL SELECT 1 FROM manual_spf_cleanup WHERE domain=? LIMIT 1";
   check(!await db.prepare(query).bind(address,domain,domain).first());
  };
  await clear();
  stage='Cloudflare 사용자 API 토큰 형식';
  check(typeof token==='string'&&/^[0-9A-Za-z_-]{20,250}$/.test(token));
  stage='Cloudflare 수신 계정 로그인';
  const access=await login(cfg);
  const get=async path=>{
   const r=await request('https://api.cloudflare.com/client/v4'+path,{headers:{Authorization:'Bearer '+access},redirect:'error',signal:AbortSignal.timeout(15000)});
   check(r.ok);const data=await r.json();
   check(data.success&&data.result&&(path.endsWith('/deployments')||!(data.result_info?.total_pages>1)));
   return data.result;
  };
  const zones=await get('/zones?name='+encodeURIComponent(domain)+'&account.id='+cfg.account);
  check(zones.length===1&&zones[0].name===domain&&zones[0].account.id===cfg.account&&zones[0].status==='active');
  const zone=zones[0].id;
  stage='하위 주소와 수신 Worker';
  const active=await policy({root,primary:address,zone,get,target:'screened-v1'});
  check(active.bounces===true&&active.cloudProfile==='screened-v1'&&active.localProfile==='screened-v1');
  stage='이 도메인의 DNS 조회 권한과 SPF';
  const conf={address,zone,token},call=dnsAPI(conf,request);
  const rr=currentSPF(await call('GET','?per_page=100&name='+encodeURIComponent(domain)),domain);
  check(rr.value===manualSPF(domain));
  stage='공개 SPF와 수신 MX';
  const policies=(await dns.resolveTxt(domain)).map(x=>x.join('')).filter(v=>/^v=spf1(?:\s|$)/i.test(v));
  const mx=await dns.resolveMx(domain);
  check(policies.length===1&&policies[0]===rr.value&&mx.length&&mx.every(m=>/^route[123]\.mx\.cloudflare\.net\.?$/i.test(m.exchange)));
  stage='기존 임시 레코드 또는 와일드카드';
  await checkNamespace(call,dns,domain);
  await clear();
  stage='기기 암호화 저장소';
  saveCredential(root,conf);
  check(spfAvailable(root,address));
  return {address,connected:true};
 }catch{
  // Upstream exceptions and response bodies may contain credential material.
  bad('연결을 완료하지 못했어요. 확인할 항목은 '+stage+'입니다.',409);
 }finally{linking.delete(root)}
}
