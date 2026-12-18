// Disposable app + independent stdlib SMTP mailbox. All peers are loopback,
// all DNS references are fixtures and both private keys die with this trial.
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {randomBytes,randomUUID} from 'node:crypto';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {execFile,spawn} from 'node:child_process';
import {promisify} from 'node:util';
import {once} from 'node:events';
import assert from 'node:assert/strict';
import {init,releaseVault} from '../security/vault.mjs';
import {codecs} from '../security/storage.mjs';
import {recovery} from '../security/recovery.mjs';
import {mailApi} from '../../core/mail-api.mjs';
import {incoming} from '../../public/desk/filter.js';
import {conversation,fingerprint} from '../../public/desk/continuity.js';
import {openStore} from '../store.mjs';
import {python} from '../direct/mail.mjs';
import {smtpOriginals} from './originals.mjs';
import {aligned} from './dkim.mjs';

async function fixture(dir,name,task){
 const script=fileURLToPath(new URL('../../test/'+name,import.meta.url));
 const child=spawn(process.env.SREBI_PYTHON||'python3',['-B','-I','-X','utf8',script],{
  timeout:45000,windowsHide:true,stdio:['pipe','pipe','pipe'],
  env:{PATH:process.env.PATH,HOME:dir,POSTROOM_NODE:process.execPath,POSTROOM_VAULT_KEY_FILE:join(dir,'box.key'),
   POSTROOM_ENFORCE_VAULT:'1',...(process.env.SystemRoot?{SystemRoot:process.env.SystemRoot}:{})}
 });
 let out='',err='';
 child.stdout.setEncoding('utf8').on('data',s=>out+=s);
 child.stderr.setEncoding('utf8').on('data',s=>err+=s);
 child.stdin.on('error',()=>{});child.stdin.end(JSON.stringify(task));
 const [code]=await once(child,'close');
 if(code!==0)throw Error('Local SMTP fixture failed. '+err.slice(-350));
 return JSON.parse(out);
}
async function certificates(dir){
  const cert=join(dir,'cert.pem'),key=join(dir,'key.pem'),config=join(dir,'test.cnf');
  await writeFile(config,'[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=mx.test\n[ext]\nsubjectAltName=DNS:mx.test,DNS:mail.sender.test,DNS:mail.home.sender.test,IP:127.0.0.1\nbasicConstraints=CA:TRUE\n');
  await promisify(execFile)('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-config',config,'-keyout',key,'-out',cert,'-days','1'],{timeout:15000});
  return {cert,key};
}
export async function loopbackPeer(dir,mail){
 assert.equal(mail.action,'deliver');assert.equal(mail.mx,'mx.test');
 return fixture(dir,'loopback.py',{...await certificates(dir),scenario:'standard',mail});
}
export async function standardTrial({home=false,journey}={}){
 const {engine}=await import('../direct/engine.mjs');
 const dir=await mkdtemp(join(tmpdir(),'srebi-standard-')),root=join(dir,'box');
 let db,link;
 try{
  const {cert,key}=await certificates(dir);
  const secret=randomBytes(32);
  await writeFile(join(dir,'box.key'),secret,{mode:0o600});
  init(root,()=>secret);
  db=openStore(join(root,'postroom.sqlite'));
  const storage=codecs(root),copy=recovery(root);
  const domain=home?'home.sender.test':'sender.test',from='owner@'+domain,to='reader@receiver.test',host='mail.'+domain,ip='93.184.216.34';
  let published=ip,stage=home?'drift':'standard';
  const rollover={};
  const txt=new Map();
  const dns={resolveTxt:async name=>txt.get(name)||[],resolve4:async(n,opts)=>{
    const address=n===host?published:'93.184.216.35';
    return [opts?.ttl?{address,ttl:60}:address];
   },resolve6:async()=>[],resolveCname:async()=>[],
   reverse:async()=>[host],resolveMx:async d=>[{exchange:d===domain?host:'mx.test',priority:10}]};
  let remote,error;
  const run=async task=>{
   if(task.action==='render')return python(task);
   assert.equal(task.action,'deliver');assert.equal(task.mx,'mx.test');
   try{
    remote=await fixture(dir,'loopback.py',{cert,key,scenario:stage,mail:task});
    return {state:remote.state,stage:remote.stage,code:remote.code};
   }catch(e){error=e;throw e}
  };
  const direct=engine({db,root,dns,run,smtpOnly:true});
  async function api(action,body){
   const request=new Request('http://127.0.0.1/api/v1/'+action,{method:body?'POST':'GET',
    headers:{'content-type':'application/json'},body:body?JSON.stringify(body):undefined});
   const res=await mailApi(request,{db,owner:'local-operator',direct,storage,confirmLocal:copy.matches,dns:async name=>txt.get(name)||[]});
   const data=await res.json();
   if(!res.ok)throw Error(data.error);
   return data;
  }
  if(home){
   const parent='sender.test';
   txt.set('_postroom-verification.'+parent,[(await api('domains',{domain:parent})).token]);
   await api('domains/verify',{domain:parent});
  }
  txt.set('_postroom-verification.'+domain,[(await api('domains',{domain})).token]);
  await api('domains/verify',{domain});await api('addresses',{address:from});
  const settings={domain,host,ip,...(home?{profile:'home'}:{})};
  const approve=()=>({approved:true,...(home?{confirmIP:settings.ip,dedicated:true,authorized25:true,hours:1}:{})});
  const plan=await api('direct/plan',settings);
  for(const r of plan.rr.filter(r=>r.type==='TXT'))txt.set(r.name,[[r.value]]);
  await api('direct/enable',{...settings,...approve()});
  const id=randomUUID();
  const draft={from,to,id,subject:'일반 메일 시험',body:'기존 이메일로 보냅니다.',attachments:[{name:'hello.txt',data:'SGVsbG8='}]};
  if(journey)link=await journey({dir,db,storage,copy,direct});
  if(link)await link.submit(draft);
  else await api('messages',draft);
  if(home){
   await assert.rejects(api('direct/enable',{...settings,approved:true}));
   const drift=await direct.tick();if(error)throw error;
   assert.equal(drift.stage,'home-change');assert.equal(drift.state,'deferred');
   assert.ok(!remote.commands.includes('mail')&&!remote.wire);
   assert.equal((await api('messages')).sent[0].state,'deferred');
   assert.deepEqual(await direct.active(),[]);
   settings.ip='93.184.216.36';
   const changed=await api('direct/plan',settings);
   assert.deepEqual(changed.rr.slice(1),plan.rr.slice(1));
   assert.ok(changed.updateRequest.includes('prereq yxrrset '+host+'. IN A '+ip));
   await assert.rejects(api('direct/enable',{...settings,...approve()}));
   published=settings.ip;
   await api('direct/enable',{...settings,...approve()});
   for(const scenario of ['no-echo','expired']){
    const attempt=await fixture(dir,'loopback.py',{cert,key,scenario,mail:{action:'deliver',source:published,mx:'mx.test',
     host,homeUntil:scenario==='expired'?1:Date.now()+60000}});
    assert.equal(attempt.stage,scenario==='expired'?'home-expired':'home-unknown');
    assert.ok(!attempt.wire);
   }
   stage='standard';
   Object.assign(rollover,{addressChanged:true,pausedBeforeMail:true,oldDNSRejected:true,
    noEchoStopped:true,expiredStopped:true,stableMX:true,stableSPF:true,dnsChanged:false});
  }
  await direct.tick();if(error)throw error;
  assert.equal(remote.state,'accepted');assert.equal(remote.code,250);
  assert.equal(remote.body,draft.body);assert.deepEqual(remote.files,['hello.txt']);
  assert.equal(await aligned(Buffer.from(remote.wire,'base64'),from,{lookup:dns.resolveTxt}),true);
  if(link)await link.disconnect();
  const response=await fixture(dir,'standard-loop.py',{dir,home,wire:remote.wire});
  assert.equal(response.transactions,5);
  const table=(await db.prepare('SELECT substr(payload,1,4) AS marker FROM incoming').bind().all()).results;
  assert.equal(table.length,4);assert.ok(table.every(x=>x.marker==='pr1.'));
  const state=link?await link.reconnect():await api('messages'),messages=state.inbox.map(incoming);
  assert.equal(state.sent[0].state,'accepted');
  const good=messages.filter(m=>m.folder==='inbox');
  assert.equal(good.length,2);
  assert.ok(good.every(m=>m.transport==='smtp-in'&&m.authentication==='dkim-aligned'));
  assert.ok(good.some(m=>m.body.trim()==='처음 보낸 편지입니다.'&&!m.inReplyTo));
  const reply=good.find(m=>m.replyToLocalId===id);
  assert.deepEqual(reply.body.trim().split(/\r?\n/),['답장을 받았습니다.','.','마지막 줄']);
  assert.equal(conversation([...messages,{...draft,folder:'sent',created:1}],reply).length,2);
  const held=messages.filter(m=>m.folder==='quarantine');
  assert.equal(held.length,2);assert.ok(held.every(m=>m.authentication==='unverified'));
  if(link)await link.ack(messages.map(m=>m.id));
  else{
   for(const mail of messages)copy.put(mail);
   await api('messages/ack',{ids:messages.map(m=>m.id)});
  }
  assert.equal((await api('messages')).inbox.length,0);
  assert.equal(copy.all().length,4);
  const backup=smtpOriginals(db,root,(id,address)=>copy.canExport(id,address,true));
  assert.equal(good.filter(m=>m.originalSaved).length,2);
  assert.equal(held.filter(m=>m.originalSaved).length,0);
  const eml=backup.output({ids:[reply.id],format:'eml'});
  assert.ok(eml.toString('utf8').startsWith('DKIM-Signature: '));
  backup.verify(reply.id);
  assert.equal(copy.compare(reply.id,await fingerprint(reply),null,backup.verify),'verified');
  const maildir=backup.output({ids:good.map(m=>m.id),format:'maildir'});
  assert.ok(maildir.includes(eml));
  assert.throws(()=>backup.output({ids:[held[0].id],format:'eml'}));
  return {...(link?{travel:link.report}:{}),...(home?{rollover}:{}),scope:'loopback',dns:'fixture',externalMailSent:false,remote:'Python stdlib SMTP + OpenSSL',
   sent:remote.code,tls:response.tls,attachment:remote.files[0],reply:reply.body.split('\r')[0],
   newMail:true,linked:true,aligned:good.length,quarantined:held.length,duplicatesRemoved:1,encryptedCopies:4,exportedOriginals:2};
 }finally{await link?.close();db?.close();releaseVault(root);await rm(dir,{recursive:true,force:true})}
}
