// Local operator entry point. No installer hooks, shell, DNS, mail or AI grants.
import {spawn,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolve,isAbsolute,dirname,relative} from 'node:path';
import {randomBytes} from 'node:crypto';
import {existsSync,lstatSync,mkdirSync,writeFileSync,realpathSync} from 'node:fs';
import {request} from 'node:http';
import {setTimeout as sleep} from 'node:timers/promises';
import {vault,linuxKeyPath} from '../selfhost/security/vault.mjs';
import {standardReady} from '../selfhost/backup/google.mjs';
process.umask(0o077);
const cwd=fileURLToPath(new URL('../',import.meta.url));
const root=resolve(cwd,process.env.POSTROOM_DATA||'postroom-data');
const port=Number(process.env.PORT||4317),origin='http://127.0.0.1:'+port;
const args=process.argv.slice(2),dry=args.includes('--check'),json=args.includes('--json');
let step='arguments';
const ensure=(v,reason)=>{if(!v)throw Error(reason||step)};
function guardFile(file){
 const stat=lstatSync(file);
 ensure(stat.isFile()&&stat.nlink===1&&stat.size===32&&!(stat.mode&0o077)&&stat.uid===process.getuid(),'key-permissions');
}
function prepareKey(existing){
 if(process.platform==='win32'||process.platform==='darwin'&&!process.env.POSTROOM_VAULT_KEY_FILE)return;
 const configured=process.env.POSTROOM_VAULT_KEY_FILE;
 const file=configured||linuxKeyPath(root);
 ensure(isAbsolute(file)&&relative(root,file).startsWith('../')&&relative(cwd,file).startsWith('../'),'separate-key');
 if(existsSync(file))guardFile(file);
 else{
  ensure(!existing&&!configured,'existing-key-required');
  if(!dry){
   const dir=dirname(file);
   mkdirSync(dir,{recursive:true,mode:0o700});
   const stat=lstatSync(dir);
   ensure(stat.isDirectory()&&stat.uid===process.getuid()&&!(stat.mode&0o077)&&realpathSync(dir)===dir,'key-directory');
   const bytes=randomBytes(32);
   try{writeFileSync(file,bytes,{flag:'wx',mode:0o600,flush:true})}finally{bytes.fill(0)}
   guardFile(file);
  }
 }
 process.env.POSTROOM_VAULT_KEY_FILE=file;
}
function probe(){
 const challenge=randomBytes(24).toString('hex');
 return new Promise(resolveProbe=>{
  const req=request(origin+'/llms.txt',{method:'HEAD',agent:false,signal:AbortSignal.timeout(2000),headers:{'x-srebi-check':challenge}},r=>{
   r.resume();
   try{
    const proof=r.headers['x-srebi-instance'];
    resolveProbe(r.statusCode===200&&typeof proof==='string'&&vault(root)?.fileId('instance-v1|'+origin+'|'+challenge)===proof?'running':'busy');
   }catch{resolveProbe('busy')}
  });
  req.on('error',e=>resolveProbe(e.code==='ECONNREFUSED'?'free':'busy'));req.end();
 });
}
function run(script,argv){
 return spawnSync(process.execPath,[script,...argv],{cwd,encoding:'utf8',timeout:75000,stdio:['ignore','pipe','pipe']});
}
async function main(){
 ensure(args.every(x=>['--check','--json'].includes(x))&&Number.isInteger(port)&&port>=1024&&port<=65535&&port!==4318);
 ensure(!['POSTROOM_BRIDGE_KEY','POSTROOM_DOMAIN','SREBI_DESKTOP','SREBI_COMPANION'].some(k=>process.env[k]),'custom-mode');
 const [major,minor]=process.versions.node.split('.').map(Number);
 ensure(major>22||major===22&&minor>=13,'node-22.13');
 step='python3-3.10-or-newer';
 const before=run('scripts/setup.mjs',['doctor']);ensure(before.status===0);
 const meta=JSON.parse(before.stdout);
 const existing=meta.protected||meta.database||meta.paired||meta.cloud;
 ensure(!existing||meta.protected,'existing-vault-required');
 if(existsSync(root))ensure(lstatSync(root).isDirectory(),'data-directory');
 if(meta.paired&&port!==4317&&!process.env.POSTROOM_DATA)throw Error('keep-origin');
 step='key';
 // Check for an occupied port before creating any files. No fallbacks.
 if(existing)prepareKey(true);
 let startedPid;
 let state=await probe();
 ensure(state!=='busy','port-in-use-or-other-vault');
 const backup={googleClientAvailable:standardReady(),folderSupported:true,settings:origin+'/#settings',
  requiresOwnerConsent:true,recoveryKit:origin+'/downloads/srebi-recovery.zip'};
 if(dry)return {ok:true,mode:'check',existing,paired:meta.paired,cloud:meta.cloud,port:state,scanner:meta.scanner,backup};
 if(state==='free'){
  step='local-self-test';
  ensure(run('scripts/continuity.mjs',[]).status===0);
  if(!existing)prepareKey(false);
  const env={...process.env,POSTROOM_DATA:root,PORT:String(port)};
  for(const name of ['POSTROOM_DNS_TOKEN','CLOUDFLARE_API_TOKEN','POSTROOM_CLOUDFLARE_TOKEN','POSTROOM_OPEN_BROWSER','GITHUB_TOKEN','GH_TOKEN','OPENAI_API_KEY','ANTHROPIC_API_KEY'])delete env[name];
  step='launch';
  const child=spawn(process.execPath,['selfhost/start.mjs'],{cwd,env,detached:true,windowsHide:true,stdio:'ignore'});
  let failed=false;
  child.once('error',()=>{failed=true});
  child.unref();
  for(let i=0;i<120&&!failed&&child.exitCode===null;i++){
   await sleep(250);
   if(await probe()==='running'){state='started';startedPid=child.pid;break}
  }
  ensure(state==='started','check-key-or-port');
 }
 step='mcp-health';
 const mcp=run('scripts/ai.mjs',['doctor']);
 return {ok:true,mode:state,startedPid,origin,guide:origin+'/#docs',existing,paired:meta.paired,cloud:meta.cloud,scanner:meta.scanner,backup,
  mcpHealthy:mcp.status===0,grantedAccess:false,next:meta.paired?'keep-original-browser':'human-open-within-five-minutes'};
}
try{
 const result=await main();
 if(json||dry)console.log(JSON.stringify(result));
 else{
  console.log('Srebi '+result.mode+' · '+result.guide);
  console.log(result.paired?'등록된 브라우저와 기존 프로필을 유지하세요.':'5분 안에 사용할 브라우저에서 직접 주소를 열어 기기를 등록하세요.');
  console.log('백업 설정 · '+result.backup.settings+' · '+(result.backup.googleClientAvailable?'Google 연결 가능 · 직접 로그인하세요.':'폴더 백업 가능 · Google 일반 모드는 공식 앱이 필요해요.'));
  console.log('독립 복구 도구 · '+result.backup.recoveryKit+' · 복구 코드는 별도로 보관하세요.');
  console.log('MCP '+(result.mcpHealthy?'준비됨':'점검 필요')+' · 메일 접근 권한은 별도 승인입니다.');
  console.log('도메인과 송수신 설정은 설치 가이드에서 확인하세요. 자동 시작 서비스는 등록하지 않았습니다.');
 }
}catch(e){
 const reason=/^[a-z0-9.-]+$/.test(e.message)?e.message:step;
 console.error(JSON.stringify({ok:false,step:reason,guide:'INSTALL.md'}));process.exitCode=1;
}
