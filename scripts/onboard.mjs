// No application bootstrap, keychain, existing store, provider login or DNS.
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
const [major,minor]=process.versions.node.split('.').map(Number);
const cwd=fileURLToPath(new URL('../',import.meta.url));
const tmp=mkdtempSync(resolve(tmpdir(),'srebi-onboard-'));
const env={PATH:process.env.PATH,HOME:tmp,USERPROFILE:tmp,TMPDIR:tmp,TEMP:tmp,TMP:tmp,PYTHONDONTWRITEBYTECODE:'1'};
for(const k of ['SystemRoot','SYSTEMROOT','ComSpec','LANG'])if(process.env[k])env[k]=process.env[k];
try{
 const check=(ok,msg)=>{if(!ok)throw Error(msg)};
 const run=(cmd,args,limit=120000)=>spawnSync(cmd,args,{cwd,env,timeout:limit,stdio:['ignore','pipe','pipe'],encoding:'utf8'});
 check(major>22||major===22&&minor>=13,'Use Node 22.13 or newer.');
 check(run('python3',['-I','-B','-c','import sys, ssl;sys.exit(sys.version_info < (3,10))']).status===0,'Install Python 3.10+ as python3 with SSL.');
 check(run('openssl',['version']).status===0,'Install OpenSSL for the test certificates.');
 console.log('1/4  실행 환경 확인 • Runtime ready');
 const node=(args,reason)=>check(run(process.execPath,args).status===0,reason);
 node(['--test','lib/mail-recovery/recovery.test.mjs'],'Run node --test lib/mail-recovery/recovery.test.mjs for details.');
 console.log('2/4  복구 검증 • Receipt checks passed'+(process.platform==='win32'?' (POSIX Maildir skipped)':' and Maildir tampering blocked'));
 node(['scripts/continuity.mjs'],'Run npm run continuity for details.');
 console.log('3/4  장애 복구 • Interrupted cleanup and duplicate delivery checked');
 node(['scripts/cloud-proof.mjs'],'Run npm run cloud:proof for details.');
 console.log('4/4  모의 수신 • Synthetic cloud delivery and recovery passed');
 console.log('실제 발송과 DNS 변경 없음 • No live mail or DNS changes. See README.md for local setup.');
}catch(e){console.error('중단 • '+e.message);process.exitCode=1}
finally{rmSync(tmp,{recursive:true,force:true})}
