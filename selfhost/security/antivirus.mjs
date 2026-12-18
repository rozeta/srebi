import {spawn} from 'node:child_process';
import {homedir} from 'node:os';
import {isAbsolute,join} from 'node:path';
import {existsSync,statSync,lstatSync} from 'node:fs';
import {attachmentPolicy,filePolicy,documentKind} from '../../public/desk/attachments.js';
import {inspectDocument} from './document.mjs';

const local=join(homedir(),'.local','share','postroom','av');
const localBin=join(local,'bin','clamscan');
function privateInstall(){
 if(process.platform!=='darwin')return false;
 try{
  for(const part of ['','bin','lib','certs','db','bin/clamscan','bin/freshclam','freshclam.conf']){
   const stat=lstatSync(join(local,part));
   if(stat.isSymbolicLink()||stat.uid!==process.getuid()||(stat.mode&0o022))return false;
  }
  return true;
 }catch{return false}
}
export function scanner(){
 const configured=process.env.POSTROOM_CLAMSCAN;
 if(configured)return isAbsolute(configured)&&existsSync(configured)?configured:null;
 if(privateInstall())return localBin;
 if(process.platform==='win32'){const bin=join(process.env.ProgramFiles||'C:/Program Files','ClamAV','clamscan.exe');return existsSync(bin)?bin:null}
 return ['/opt/homebrew/bin/clamscan','/usr/local/bin/clamscan','/usr/bin/clamscan'].find(f=>existsSync(f));
}
function run(bin,args,env,input,timeout){
 return new Promise(resolve=>{
  const child=spawn(bin,args,{env,windowsHide:true,stdio:['pipe','pipe','ignore'],timeout,killSignal:'SIGKILL'});
  let report='';
  child.stdout.setEncoding('utf8').on('data',s=>{if(report.length<4096)report+=s});
  child.on('error',()=>resolve({code:null,report:''}));
  child.on('close',code=>resolve({code,report}));
  child.stdin.on('error',()=>{});child.stdin.end(input);
 });
}
let nextCheck=0;
async function refresh(env){
 // No daemon. Only the signature updater has network work to do. It receives no message data.
 if(Date.now()<nextCheck)return;
 const newest=Math.max(...['daily.cvd','daily.cld'].map(f=>{
  try{return statSync(join(local,'db',f)).mtimeMs}catch{return 0}
 }));
 if(Date.now()-newest<86400000){nextCheck=newest+86400000;return}
 nextCheck=Date.now()+6*3600000;
 const {code}=await run(join(local,'bin/freshclam'),['--config-file='+join(local,'freshclam.conf'),'--quiet'],env,undefined,150000);
 if(code===0)nextCheck=Date.now()+86400000;
}
async function inspect(file,options){
 if(documentKind(file)){
  const r=await inspectDocument(file);
  if(!r.ok)return r.status;
 }
 const bin=scanner();
 if(!bin)return 'unavailable';
 const env={PATH:'/usr/bin:/bin',LC_ALL:'C'};
 const args=['--no-summary','--stdout','--official-db-only=yes','--fail-if-cvd-older-than=7',
  '--max-filesize=20M','--max-scansize=64M','--alert-exceeds-max=yes','--alert-broken-media=yes'];
 if(bin===localBin){
  if(!privateInstall())return 'unavailable';
  env.DYLD_LIBRARY_PATH=['lib','openssl@4','json-c','pcre2'].map(d=>join(local,d)).join(':');
  env.CVD_CERTS_DIR=join(local,'certs');
  args.push('--database='+join(local,'db'),'--cvdcertsdir='+env.CVD_CERTS_DIR);
  if(options?.refresh!==false)await refresh(env);
 }
 const {code,report}=await run(bin,[...args,'-'],env,Buffer.from(file.data,'base64'),60000);
 if(code===1)return 'blocked';
 return code===0&&report.trim()==='stdin: OK'?'clean':'unavailable';
}
// Loading an antivirus database is memory intensive. Limit concurrent scans across the two directions.
let work=Promise.resolve();
export function scan(file,options){
 if(!filePolicy(file))return Promise.resolve('blocked');
 work=work.then(()=>inspect(file,options)).catch(()=>'unavailable');
 return work;
}
export async function checkAttachments(files){
 if(!attachmentPolicy(files))return 'blocked';
 for(const file of files){
  const verdict=await scan(file);
  if(verdict!=='clean')return verdict;
 }
 return 'clean';
}
