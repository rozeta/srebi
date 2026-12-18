import {execFileSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync,existsSync,unlinkSync} from 'node:fs';
import {join,resolve,isAbsolute} from 'node:path';
import {tmpdir} from 'node:os';
import {provision} from '../selfhost/cloud/provision.mjs';
process.umask(0o077);
const [action,primary,sender,review]=process.argv.slice(2);
const {POSTROOM_CLOUDFLARE_TOKEN:token,POSTROOM_WRANGLER:cli,POSTROOM_ZONE_ID:zone}=process.env;
const root=resolve(process.env.POSTROOM_DATA||'postroom-data');
async function api(path,data){
 const r=await fetch('https://api.cloudflare.com/client/v4'+path,{method:data?'POST':'GET',redirect:'error',signal:AbortSignal.timeout(20000),
  headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:data?JSON.stringify(data):undefined});
 const result=await r.json();
 if(!r.ok||!result.success||result.result_info?.total_pages>1)throw Error();
 return result.result;
}
async function deploy({source,config,mac}){
 const stage=mkdtempSync(join(tmpdir(),'postroom-setup-'));
 try{
  for(const [name,data] of [['receive.mjs',source],['wrangler.json',JSON.stringify(config)],['secret.json',JSON.stringify({INGRESS_MAC:mac})]])writeFileSync(join(stage,name),data,{mode:0o600,flag:'wx'});
  execFileSync(process.execPath,[cli,'whoami'],{cwd:stage,timeout:30000,stdio:'ignore',env:{PATH:process.env.PATH,HOME:stage,WRANGLER_SEND_METRICS:'false',CLOUDFLARE_API_TOKEN:token}});
  execFileSync(process.execPath,[cli,'deploy','--config','wrangler.json','--secrets-file','secret.json'],{
   cwd:stage,timeout:90000,stdio:'ignore',env:{PATH:process.env.PATH,HOME:stage,WRANGLER_SEND_METRICS:'false',CLOUDFLARE_API_TOKEN:token,CLOUDFLARE_ACCOUNT_ID:config.account_id}
  });
 }finally{rmSync(stage,{force:true,recursive:true})}
}
try{
 if(!token||!zone||!['plan','apply'].includes(action)||action==='apply'&&(!cli||!isAbsolute(cli)||!cli.endsWith('/wrangler/bin/wrangler.js')||!existsSync(cli)||!review))throw Error();
 const mode=process.env.SREBI_RECEIVE_PROFILE||'pilot';
 if(!['screened-v1','pilot'].includes(mode))throw Error();
 const result=await provision({root,primary,sender,zone,api,screened:mode==='screened-v1',apply:action==='apply',review,deploy,cli,receipts:process.env.SREBI_RECEIPT_DAYS==='30'});
 if(result.installed)unlinkSync(join(root,'cloud.json.pending'));
 console.log(JSON.stringify(result,null,2));
}catch{console.error('설정을 완료하지 못했어요. 토큰 권한, 메일 주소, 기존 규칙, 대기 중인 설정 및 Cloudflare 배포 상태를 확인하세요. 기존 리소스는 삭제하지 않습니다.');process.exitCode=1}
