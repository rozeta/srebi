import {resolve,join} from 'node:path';
import {existsSync,readFileSync,writeFileSync,renameSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {openStore} from '../selfhost/store.mjs';
import {domainName,mailApi} from '../core/mail-api.mjs';
import {inspectZone,publishNew} from '../selfhost/cloud/dns-plan.mjs';
import {secureStore} from '../selfhost/security/storage.mjs';
import {init} from '../selfhost/security/vault.mjs';
import {scanner} from '../selfhost/security/screen.mjs';
process.umask(0o077);
const [verb='doctor',value,review]=process.argv.slice(2);
const root=resolve(process.env.POSTROOM_DATA||'postroom-data'),file=join(root,'postroom.sqlite'),owner='local-operator';
async function api(path,body){
 const token=process.env.POSTROOM_DNS_TOKEN;
 if(!token)throw Error('Cloudflare DNS 토큰은 별도 환경 변수로 지정하세요.');
 const res=await fetch('https://api.cloudflare.com/client/v4'+path,{method:body?'POST':'GET',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:body&&JSON.stringify(body),signal:AbortSignal.timeout(12000),redirect:'error'});
 const obj=await res.json();
 if(!res.ok||!obj.success)throw Error('Cloudflare 권한 또는 DNS 응답 오류');
 return obj.result;
}
async function execute(){
 const py=spawnSync('python3',['-I','-B','-c','import sys;sys.exit(0 if sys.version_info>=(3,10) else 1)'],{stdio:'ignore'});
 if(py.status!==0)throw Error('Python 3.10 이상이 필요해요.');
 if(verb==='doctor'){
  const result={node:process.versions.node,python:true,keychain:process.platform==='darwin',deviceKeyFile:!!process.env.POSTROOM_VAULT_KEY_FILE,scanner:!!scanner(),database:existsSync(file),protected:existsSync(join(root,'vault.info')),paired:existsSync(join(root,'browser.pub')),cloud:existsSync(join(root,'cloud.json'))};
  console.log(JSON.stringify(result,null,2));return;
 }
 if(verb==='pair-reset'&&value==='--reset-local-browser'){
  const f=join(root,'browser.pub');renameSync(f,f+'.'+Date.now());console.log('앱을 재시작한 뒤 5분 안에 이 기기에서 다시 연결하세요.');return;
 }
 if(!['init','plan','apply','verify'].includes(verb))throw Error('지원하지 않는 작업입니다.');
 init(root);
 const db=openStore(file);
 try{
  secureStore(root);
  if(verb==='init'){console.log('로컬 보호 저장소가 준비됐어요.');return}
  if(!/^[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9.-]+$/.test(value||''))throw Error('이메일 주소가 필요합니다.');
  const domain=domainName(value.split('@')[1]);
  async function call(path,body){
   const resp=await mailApi(new Request('http://127.0.0.1/api/v1/'+path,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}),{db,owner});
   const data=await resp.json();if(!resp.ok)throw Error(data.error);return data;
  }
  let claim=await call('domains',{domain});
  if(verb==='verify'){
   if(!claim.verified)await call('domains/verify',{domain});
   await call('addresses',{address:value});
   console.log('소유권 및 로컬 주소 확인 완료');return;
  }
  const plan=await inspectZone({domain,root,challenge:claim.token,verified:claim.verified,create:verb==='plan'});
  if(verb==='plan'){console.log(JSON.stringify(plan,null,2));return}
  const count=await publishNew(plan,review,process.env.POSTROOM_ZONE_ID,api);
  console.log('새 TXT 레코드',count);
 }finally{db.close()}
}
execute().catch(e=>{console.error(/^[\uac00-\ud7a3a-zA-Z0-9 ]{1,40}[ 가-힣]/.test(e.message)&&/[가-힣]/.test(e.message)?e.message:'설정 실패. 기존 키, 도메인 및 접근 권한을 확인하세요.');process.exitCode=1});
