import {spawn,execFile} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {promisify} from 'node:util';
import {mkdtemp,rm,copyFile,readFile,writeFile} from 'node:fs/promises';
import {randomBytes,X509Certificate} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import assert from 'node:assert/strict';
import {createIdentity} from '../travel/identity.mjs';
import {hash} from './client.mjs';

const script=name=>fileURLToPath(new URL('../../test/origin-'+name,import.meta.url));
async function startPartner(cwd,phase,env){
 const proc=spawn(process.env.SREBI_PYTHON||'python3',['-I','-B','-X','utf8',script('site.py'),phase],
  {cwd,env:{...env,HOME:cwd},stdio:['pipe','pipe','pipe'],timeout:45000,killSignal:'SIGKILL'});
 const closed=once(proc,'close').catch(()=>[-1]);
 const lines=createInterface({input:proc.stdout})[Symbol.asyncIterator]();
 let error='';
 proc.stderr.on('data',b=>{error=(error+b).slice(-420)});
 proc.stdin.on('error',()=>{});
 async function read(command){
  if(command)proc.stdin.write(command+'\n');
  const {done,value}=await lines.next();
  if(done)throw Error('Local partner stopped: '+error);
  return JSON.parse(value);
 }
 async function stop(){
  if(proc.exitCode===null&&!proc.signalCode)proc.stdin.end('stop\n');
  const [code]=await closed;
  if(code!==0)throw Error('Local partner failed: '+error);
 }
 try{return {info:await read(),read,stop}}catch(e){await stop();throw e}
}

export async function originTrial(){
 const dir=await mkdtemp(join(tmpdir(),'srebi-origin-')),site=join(dir,'site'),device=join(dir,'device');
 const env={PATH:process.env.PATH,...(process.env.SREBI_PYTHON?{SREBI_PYTHON:process.env.SREBI_PYTHON}:{})};
 let partner;
 try{
  createIdentity(site,'home');createIdentity(device,'away');
  // Only public certificates cross the boundary. The travel web server and
  // the normal local SMTP receiver are never started for this experiment.
  await copyFile(join(site,'cert.pem'),join(device,'partner.crt'));
  await copyFile(join(device,'cert.pem'),join(site,'owner.crt'));
  const fingerprint=hash(new X509Certificate(await readFile(join(site,'cert.pem'))).raw);
  await writeFile(join(device,'box.key'),randomBytes(32),{flag:'wx',mode:0o600});
  async function boot(phase){
   partner=await startPartner(site,phase,env);
   assert(['ConnectionRefusedError','TimeoutError'].includes(partner.info.control));
   assert.equal(partner.info.pending,true);
  }
  async function visit(task){
   // execFile resolves only after this one-shot device process has exited.
   const {stdout}=await promisify(execFile)(process.execPath,[script('device.mjs'),task,String(partner.info.port),fingerprint],
    {cwd:device,env:{...env,HOME:device,POSTROOM_VAULT_KEY_FILE:join(device,'box.key')},timeout:18000,maxBuffer:16000});
   const {listeners,...evidence}=JSON.parse(stdout);
   assert.equal(listeners,0);
   return evidence;
  }
  await boot('first');
  await copyFile(join(site,'public.der'),join(device,'partner.der'));
  const interruption=await visit('interrupt');
  assert.equal((await partner.read('pending')).pending,true);
  await partner.stop();partner=null;
  await boot('resume');
  const sent=await visit('first');
  assert.equal((await partner.read('pending')).pending,false);
  // The ordinary correspondent opens the MIME in Maildir and replies by
  // SMTP while the owner process is gone. No tunnel remains open.
  const remote=await partner.read('reply');
  assert.equal(remote.maildir,1);assert.equal(remote.thread,'<mobile-answer@mobile.test>');
  assert.equal((await partner.read('pending')).pending,true);
  const received=await visit('reply');
  assert.equal((await partner.read('pending')).pending,false);
  return {scope:'loopback',externalMailSent:false,requiresPartnerSupport:true,
   legacyWithoutReachableMX:partner.info.control,discovery:'preselected partner.test',
   mobileListeners:0,homeServer:false,intermediary:false,partnerRestart:true,
   ...interruption,...sent,partnerMaildir:remote.maildir,attachment:remote.file,
   repliedWhileDeviceExited:true,...received};
 }finally{
  try{await partner?.stop()}finally{await rm(dir,{recursive:true,force:true})}
 }
}
