import {execFileSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,existsSync} from 'node:fs';
import {join,resolve,isAbsolute} from 'node:path';
import {tmpdir} from 'node:os';
import {policy,localProfile} from '../selfhost/cloud/policy.mjs';
import {wranglerAuth} from '../selfhost/cloud/sync.mjs';
process.umask(0o077);
const [action,primary,target,review,...extra]=process.argv.slice(2);
const root=resolve(process.env.POSTROOM_DATA||'postroom-data');
const zone=process.env.POSTROOM_ZONE_ID;
let stageName='명령 형식';
try{
 if(!['plan','apply'].includes(action)||!['pilot','screened-v1'].includes(target)||!primary||extra.length||
  (action==='apply'?!/^[a-f0-9]{24}$/.test(review||''):review!==undefined))throw Error();
 stageName='기존 수신 설정과 주소';
 const cli=process.env.POSTROOM_WRANGLER||localProfile(root,primary).cfg.cli;
 stageName='Cloudflare 인증';
 if((action==='apply'||!process.env.POSTROOM_CLOUDFLARE_TOKEN)&&(!cli||!isAbsolute(cli)||!cli.endsWith('/wrangler/bin/wrangler.js')||!existsSync(cli)))throw Error();
 const token=process.env.POSTROOM_CLOUDFLARE_TOKEN||await wranglerAuth({cli});
 if(typeof token!=='string'||token.length<20)throw Error();
 async function get(path){
  stageName=path.includes('/workers/scripts/')?'Worker 버전과 설정':path.includes('/email/routing')?'수신 규칙':'도메인과 계정';
  const r=await fetch('https://api.cloudflare.com/client/v4'+path,{redirect:'error',signal:AbortSignal.timeout(20000),headers:{Authorization:'Bearer '+token}});
  if(!r.ok){stageName+=' (HTTP '+r.status+')';throw Error()}
  const result=await r.json();
  if(!result.success||(!path.endsWith('/deployments')&&result.result_info?.total_pages>1))throw Error();
  return result.result;
 }
 function deploy({source,config}){
  stageName='배포 인증';
  const stage=mkdtempSync(join(tmpdir(),'srebi-inbound-'));
  try{
   const opts={cwd:stage,timeout:30000,stdio:'ignore',env:{PATH:process.env.PATH,HOME:stage,WRANGLER_SEND_METRICS:'false',CLOUDFLARE_API_TOKEN:token,CLOUDFLARE_ACCOUNT_ID:config.account_id}};
   for(const [name,data] of [['receive.mjs',source],['wrangler.json',JSON.stringify(config)]])
    writeFileSync(join(stage,name),data,{mode:0o600,flag:'wx'});
   execFileSync(process.execPath,[cli,'whoami'],opts);
   stageName='수신 Worker 배포';
   // Wrangler retains the existing Worker secret. No mail key in this directory.
   execFileSync(process.execPath,[cli,'deploy','--config','wrangler.json'],{...opts,timeout:90000});
  }finally{rmSync(stage,{force:true,recursive:true})}
 }
 const setting=process.env.SREBI_SPF_BOUNCES;
 if(setting!==undefined&&!['0','1'].includes(setting))throw Error();
 const result=await policy({root,bounces:setting===undefined?undefined:setting==='1',primary,target,get,zone,deploy,review,apply:action==='apply'});
 console.log(JSON.stringify(result,null,2));
}catch(e){
 if(e.message==='subaddress')stageName='Cloudflare 하위 주소 수신 설정';
 if(e.message==='review'||e.message==='changed')stageName='변경 계획 일치 여부';
 console.error('수신 설정을 확인하지 못했어요. 점검 항목은 '+stageName+'입니다. 배포 중 중단됐다면 plan으로 실제 상태를 먼저 확인하세요.');
 process.exitCode=1;
}
