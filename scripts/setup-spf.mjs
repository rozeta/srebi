// Local operator only. No credential in argv, HTTP responses, review or logs.
import {createHash} from 'node:crypto';
import {resolve,join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {policy,localProfile} from '../selfhost/cloud/policy.mjs';
import {wranglerAuth} from '../selfhost/cloud/sync.mjs';
import {resolver} from '../selfhost/direct/dns.mjs';
import {dnsAPI,checkNamespace,currentSPF,manualSPF,spfKind,originalSPF,saveCredential,removeCredential,releaseRecord} from '../selfhost/direct/temporary-spf.mjs';
process.umask(0o077);
const [action,address,review,...extra]=process.argv.slice(2);
const root=resolve(process.env.POSTROOM_DATA||'postroom-data');
let stage='입력 형식';
const check=x=>{if(!x)throw Error()};
async function setup(){
 const apply=action==='apply'||action==='restore',rollback=['restore','plan-restore'].includes(action);
 check(['plan','apply','cleanup','plan-restore','restore'].includes(action)&&address&&!extra.length&&(apply?/^[0-9a-f]{24}$/.test(review||''):review===undefined));
 stage='소유권을 인증한 Cloudflare 주소';
 const {cfg,domain}=localProfile(root,address);
 stage='기존 제한형 Worker 연결 보호';
 check(spfKind(root,address)!=='gate');
 stage='이 도메인 전용 DNS 편집 토큰';
 const token=process.env.POSTROOM_DNS_TOKEN;
 check(token);
 stage='Cloudflare 수신 조회 권한';
 delete process.env.POSTROOM_DNS_TOKEN;
 const auth=process.env.POSTROOM_CLOUDFLARE_TOKEN||await wranglerAuth(cfg);
 const get=async path=>{
  const res=await fetch('https://api.cloudflare.com/client/v4'+path,{headers:{Authorization:'Bearer '+auth},redirect:'error',signal:AbortSignal.timeout(15000)});
  const data=await res.json();
  check(res.ok&&data.success&&(path.endsWith('/deployments')||!(data.result_info?.total_pages>1)));
  return data.result;
 };
 const zones=await get('/zones?name='+encodeURIComponent(domain)+'&account.id='+cfg.account);
 check(zones.length===1&&zones[0].name===domain&&zones[0].account.id===cfg.account&&zones[0].status==='active');
 const zone=zones[0].id,conf={zone,address,token},call=dnsAPI(conf);
 const db=new DatabaseSync(join(root,'postroom.sqlite'));
 try{
  db.exec('PRAGMA busy_timeout=3000');
  const pending=db.prepare('SELECT * FROM manual_spf_cleanup WHERE domain=?').all(domain);
  if(action==='cleanup'){
   stage='중단된 발송의 임시 레코드와 식별자';
   for(const r of pending){
    check(r.address===address&&r.created<Date.now()-600000);
    await releaseRecord({call,exec:(sql,...args)=>db.prepare(sql).run(...args)},r);
   }
   return {address,cleared:pending.length};
  }
  stage='미정리 레코드 또는 켜진 개별 발송';
  check(!pending.length&&!db.prepare('SELECT 1 FROM manual_senders WHERE address=?').get(address));
  const status=async()=>{
   stage='Cloudflare 수신·하위 주소·반송 Worker 설정';
   if(!rollback){
    const remote=await policy({root,primary:address,zone,get,target:'screened-v1'});
    check(remote.bounces&&remote.cloudProfile==='screened-v1'&&cfg.profile==='screened-v1'&&cfg.bounces===true);
   }
   stage='전용 DNS 이름과 와일드카드';
   if(!rollback)await checkNamespace(call,resolver,domain);
   stage='기존 SPF 한 개 및 DNS 편집 권한';
   const rr=currentSPF(await call('GET','?per_page=100&name='+encodeURIComponent(domain)),domain);
   const after=rollback?originalSPF:manualSPF(domain);
   check(rr.value===after||!rr.locked&&!rr.meta?.managed_by_apps&&!rr.meta?.managed_by_argo_tunnel);
   const plan={address,before:rr.value,after,temporaryA:!rollback,ttlSeconds:60,changesMX:false,changesDKIM:false};
   return {rr,plan,review:createHash('sha256').update(JSON.stringify([plan,zone,rr.id,rr.modified_on])).digest('hex').slice(0,24)};
  };
  const next=await status();
  if(!apply)return {...next.plan,review:next.review};
  stage='변경 계획 일치 여부';
  check(review===next.review);
  const {rr,plan}=await status();
  check(rr.id===next.rr.id&&rr.value===next.rr.value&&rr.modified_on===next.rr.modified_on);
  if(rr.value!==plan.after){
   stage='기존 SPF 한 개 수정 및 확인';
   await call('PATCH','/'+rr.id,{content:'"'+plan.after+'"'});
   const updated=currentSPF(await call('GET','?per_page=100&name='+encodeURIComponent(domain)),domain);
   check(updated.id===rr.id&&updated.value===plan.after);
  }
  stage='기기의 암호화 저장소';
  if(rollback)removeCredential(root,address);
  else saveCredential(root,conf);
  return {address,policy:plan.after,checkPublicDNSBeforeSend:true,automaticSending:false};
 }finally{db.close()}
}
try{console.log(JSON.stringify(await setup(),null,2))}
catch{console.error('SPF 작업을 마치지 못했어요. 확인할 항목은 '+stage+'입니다. 변경 중 중단되었다면 plan으로 다시 확인하세요.');process.exitCode=1}
