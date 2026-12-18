import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync,readdirSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {mailApi} from '../core/mail-api.mjs';
import {openStore} from '../selfhost/store.mjs';
import {engine} from '../selfhost/direct/engine.mjs';
import {keys,python} from '../selfhost/direct/mail.mjs';
import {loopbackPeer} from '../selfhost/receive/standard-trial.mjs';
import {init,releaseVault} from '../selfhost/security/vault.mjs';
import {codecs} from '../selfhost/security/storage.mjs';
import {withAuthorization,originalSPF,manualSPF,saveCredential,spfAvailable,releaseRecord,recoverRecord,currentSPF} from '../selfhost/direct/temporary-spf.mjs';
import worker from '../selfhost/cloud/worker.mjs';
import {offerSPF} from '../public/desk/direct.js';
const owner='local-operator',domain='example.test',address='me@'+domain,ip='93.184.216.34';
async function mailbox(t){
 const root=mkdtempSync(join(tmpdir(),'srebi-manual-'));
 const master=randomBytes(32);init(root,()=>master);
 const db=openStore(join(root,'postroom.sqlite'));
 t.after(()=>{db.close();releaseVault(root);rmSync(root,{recursive:true,force:true})});
 const exec=(q,...a)=>db.prepare(q).bind(...a).run(),first=(q,...a)=>db.prepare(q).bind(...a).first();
 await exec('INSERT INTO domains VALUES(?,?,1)',domain,owner);
 await exec('INSERT INTO mailboxes VALUES(?,?,1)',address,owner);
 return {root,db,exec,first};
}
async function setup(t,deliver,auth){
 const base=auth||await mailbox(t),{db,root}=base;
 let source=ip,spf=originalSPF,now=Date.now(),calls=0;
 const signer=await keys(root,domain,true);
 const dns={resolve4:async n=>n==='isp.test'?[source]:n==='mx.test'?['93.184.216.35']:[],
  reverse:async()=>['isp.test'],resolveMx:async n=>[{exchange:n===domain?'route1.mx.cloudflare.net':'mx.test',priority:1}],
  resolveTxt:async n=>n===domain?[[spf]]:n==='_dmarc.'+domain?[['v=DMARC1; p=none']]:n.startsWith(signer.selector+'.')?[['v=DKIM1; k=rsa; p='+signer.publicData]]:[]};
 if(auth){
  const plain=dns.resolve4;
  dns.resolve4=n=>n.includes('._srebi-spf.')?auth.dns.resolve4(n):plain(n);
  dns.resolve6=auth.dns.resolve6;dns.resolveCname=auth.dns.resolveCname;
  const mx=dns.resolveMx;
  dns.resolveMx=n=>{assert.ok([domain,'receiver.test'].includes(n));return mx(n)};
  spf=manualSPF(domain);
 }
 const direct=engine({db,root,dns,clock:()=>now,spfRequest:auth?.request,
  ipRequest:async (...args)=>{
   assert.deepEqual(args,['www.cloudflare.com','/cdn-cgi/trace']);
   return auth.config.response||{status:200,body:'ip='+(auth.config.mismatch?'93.184.216.36':source)+'\n'};
  },run:async task=>{
  if(task.action==='render')return python(task);
  if(task.action==='probe'){assert.equal(task.mx,'mx.test');return {state:'connected',observed:source}}
  calls++;return deliver(task,root);
 }});
 const api=(path,body)=>mailApi(new Request('http://127.0.0.1/api/v1/'+path,body?{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)}:{}),{db,owner,storage:codecs(root),direct});
 const cfg={address,domain,approved:true,mode:auth?'spf':'dkim',perMessage:true};
 assert.equal((await api('direct/manual-enable',{...cfg,address:'someone@example.test'})).status,403);
 if(!auth)assert.equal((await api('direct/manual-enable',{...cfg,mode:'spf'})).status,409);
 const activation=await api('direct/manual-enable',cfg);
 assert.equal(activation.status,200);
 const saved=await activation.json();
 const state=await (await api('state')).json();
 assert.equal(state.manualSenders.length,1);
 assert.deepEqual(saved,state.manualSenders[0]);
 assert.ok(saved.revision);
 assert.equal(state.transportReady,true);
 const job=()=>({id:randomUUID(),from:address,transport:'smtp',manualRevision:saved.revision,
  manualConfirmed:true,to:'reader@receiver.test',body:'One local letter',subject:'Manual'});
 return {...base,api,cfg,job,direct,calls:()=>calls,setIP:x=>source=x,setSPF:x=>spf=x,advance:ms=>now+=ms};
}
test('First-send SPF is offered only for the primary local human mailbox and never selects a route',()=>{
 const other='other@'+domain;
 const cloud={enabled:true,spfStored:true,spfMailbox:address};
 const state={protected:true,localDirect:true,cloud,domains:[domain],addresses:[other,address],manualSenders:[]};
 const draft={from:address};
 assert.equal(offerSPF(state,draft),true);
 assert.equal(offerSPF(state,{...draft,transport:'smtp'}),true);
 for(const change of [{from:other},{from:''},{aiDraft:true},{imported:true},{transport:'peer'},{transport:'hmtp'}])
  assert.equal(offerSPF(state,{...draft,...change}),false);
 for(const change of [{cloud:null},{cloud:{...cloud,spfStored:false}},{cloud:{...cloud,enabled:false}},
  {addresses:[other]},{domains:[]},{localDirect:false},{protected:false},{travel:true},{smtpOnly:true},
  {bridgeReady:true},{manualSenders:[{address,mode:'dkim'}]},{directDomains:[domain]}])
  assert.equal(offerSPF({...state,...change},draft),false);
 assert.deepEqual(state.manualSenders,[]);
});
test('Manual route signs over real loopback STARTTLS with inbound MX elsewhere and no fixed A',async t=>{
 let smtp;
 const s=await setup(t,async(task,root)=>{
  assert.equal(task.mx,'mx.test');assert.equal(task.host,'['+ip+']');assert.equal(task.from,address);
  smtp=await loopbackPeer(root,task);
  return {state:smtp.state,stage:smtp.stage,code:smtp.code};
 });
 const p=s.job();
 for(const invalid of [{manualConfirmed:false},{manualRevision:randomUUID()},{transport:'hmtp'}])
  assert.equal((await s.api('messages',{...p,...invalid})).status,409);
 assert.equal((await s.api('messages',p)).status,202);
 assert.equal((await s.direct.tick()).state,'accepted');
 assert.equal(smtp.body,p.body);assert.match(Buffer.from(smtp.wire,'base64').toString(),/^DKIM-Signature:/mi);
 assert.equal((await (await s.api('messages',p)).json()).state,'accepted');
 await s.direct.tick();assert.equal(s.calls(),1);
});
test('Explicit DKIM still works after SPF enrollment and never substitutes for an SPF submission',async t=>{
 const envelopes=[];
 const deliver=async task=>{envelopes.push(task.from);return {state:'accepted',stage:'final',code:250}};
 const dkim=await setup(t,deliver);
 dkim.setSPF(manualSPF(domain));
 assert.equal((await dkim.api('messages',dkim.job())).status,202);
 assert.equal((await dkim.direct.tick()).state,'accepted');
 dkim.setSPF(manualSPF(domain).replace('~all','-all'));
 assert.equal((await dkim.api('messages',dkim.job())).status,202);
 assert.equal((await dkim.direct.tick()).stage,'manual-spf');
 const auth=await fixture(t);
 const spf=await setup(t,deliver,auth);
 spf.setSPF(originalSPF);
 assert.equal((await spf.api('messages',spf.job())).status,202);
 assert.equal((await spf.direct.tick()).stage,'manual-spf');
 await spf.direct.tick();
 assert.deepEqual(envelopes,[address]);
 assert.equal(auth.record(),undefined);
});
test('IP is learned for each letter, 4xx never requeues, drift disables route, no delayed submission',async t=>{
 const seen=[];
 const s=await setup(t,async task=>{
  seen.push(task.source);
  return {state:'deferred',stage:seen.length===1?'recipient':'home-change',code:451};
 });
 const send=async()=>{assert.equal((await s.api('messages',s.job())).status,202);return s.direct.tick()};
 assert.equal((await send()).state,'blocked');
 await s.direct.tick();
 s.setIP('93.184.216.36');assert.equal((await send()).state,'blocked');
 assert.deepEqual(seen,[ip,'93.184.216.36']);
 assert.equal((await s.api('messages',s.job())).status,409);
 s.advance(7200000);await s.direct.tick();assert.equal(s.calls(),2);
});
test('Stale approval, unknown source, hard fail SPF, and shutdown block before delivery',async t=>{
 const s=await setup(t,async()=>{throw Error()});
 s.setIP(undefined);await s.api('messages',s.job());assert.equal((await s.direct.tick()).stage,'manual-no-echo');
 s.setIP(ip);s.setSPF('v=spf1 -all');await s.api('messages',s.job());assert.equal((await s.direct.tick()).stage,'manual-spf');
 s.setSPF(originalSPF);await s.api('messages',s.job());s.advance(180000);
 assert.equal((await s.direct.tick()).stage,'manual-expired');
 await s.api('messages',s.job());await s.api('direct/manual-disable',s.cfg);
 await s.direct.tick();assert.equal(s.calls(),0);
});
async function fixture(t){
 const base=await mailbox(t);
 const zone='a'.repeat(32),token=randomBytes(32).toString('hex');
 saveCredential(base.root,{zone,address,token});
 assert.ok(spfAvailable(base.root,address));assert.ok(!spfAvailable(base.root,'other@'+domain));
 const file=readdirSync(base.root).find(f=>f.endsWith('.sealed'));
 assert.ok(!readFileSync(join(base.root,file)).includes(token));
 const config={wild:false,drift:false,failDelete:false,failCreate:false,deleted:0};
 let rr;
 const txt={id:'c'.repeat(32),type:'TXT',content:'"'+manualSPF(domain)+'"',name:domain};
 const request=async(url,o)=>{
  assert.equal(o.redirect,'error');assert.ok(o.headers.Authorization==='Bearer '+token);
  const u=new URL(url);assert.equal(u.host,'api.cloudflare.com');
  assert.ok(u.pathname.startsWith('/client/v4/zones/'+zone+'/dns_records'));
  if(config.denied)return Response.json({success:false},{status:403});
  const ok=result=>Response.json({success:true,result});
  if(o.method==='GET')return ok(u.searchParams.get('name')===domain?[txt]:rr?[rr]:[]);
  if(o.method==='POST'){
   rr={...JSON.parse(o.body),id:'b'.repeat(32)};
   if(config.failCreate)throw Error('timeout');
   return ok(rr);
  }
  assert.equal(o.method,'DELETE');assert.ok(url.endsWith('/'+rr.id));
  if(config.failDelete)throw Error();
  const {id}=rr;rr=undefined;config.deleted++;return ok({id});
 };
 const dns={resolve4:async n=>rr?.name===n?[config.drift?'93.184.216.35':ip]:config.wild?[ip]:[],resolve6:async()=>[],resolveCname:async()=>[]};
 const run=fn=>withAuthorization({...base,source:ip,address,request,dns,clock:Date.now,until:Date.now()+90000},fn);
 return {...base,run,config,request,dns,record:()=>rr,txt};
}
test('The signed queue keeps From stable during SPF delivery and stops on disagreement between observers',async t=>{
 const auth=await fixture(t);
 let envelope,smtp;
 const s=await setup(t,async(task,root)=>{
  envelope=task.from;
  const tag=envelope.split(/[+@]/)[1];
  assert.equal(auth.record().name,tag+'._srebi-spf.'+domain);
  smtp=await loopbackPeer(root,task);
  return {state:smtp.state,stage:smtp.stage,code:smtp.code};
 },auth);
 assert.equal((await s.api('messages',s.job())).status,202);
 assert.equal((await s.direct.tick()).state,'accepted');
 assert.match(envelope,/^me\+srb[a-f0-9]{32}@example\.test$/);
 const wire=Buffer.from(smtp.wire,'base64').toString();
 assert.match(wire,/^From: me@example\.test/mi);assert.match(wire,/^DKIM-Signature:/mi);
 assert.ok(!wire.includes(envelope));assert.equal(auth.record(),undefined);
 auth.config.mismatch=true;
 assert.equal((await s.api('messages',s.job())).status,202);
 assert.equal((await s.direct.tick()).state,'blocked');
 assert.equal(s.calls(),1);assert.equal(auth.config.deleted,1);
 assert.equal((await s.direct.manual(owner)).length,0);
});
test('A refused DNS credential stops individual delivery without an SMTP fallback or retry',async t=>{
 const auth=await fixture(t);
 const s=await setup(t,async()=>({state:'accepted'}),auth);
 auth.config.denied=true;
 assert.equal((await s.api('messages',s.job())).status,202);
 const result=await s.direct.tick();
 assert.equal(result.state,'blocked');
 assert.equal(result.stage,'manual-credential');
 assert.equal((await s.direct.manual(owner)).length,0);
 auth.config.denied=false;s.advance(7200000);await s.direct.tick();
 assert.equal(s.calls(),0);assert.equal(auth.record(),undefined);
});
test('SPF unique envelope, public match, cleanup after accepted and after SMTP failure',async t=>{
 const s=await fixture(t),keys=new Set();
 for(const state of ['accepted','failed']){
  const out=await s.run(async envelope=>{
   assert.match(envelope,/^me\+srb[a-f0-9]{32}@example\.test$/);
   const tag=envelope.split(/[+@]/)[1];keys.add(tag);
   const rr=s.record();
   assert.equal(rr.name,tag+'._srebi-spf.'+domain);assert.equal(rr.content,ip);
   assert.ok(manualSPF(domain).replace('%{l1+}',tag).includes('a:'+rr.name+' '));
   return {state};
  });
  assert.equal(out.state,state);assert.equal(s.record(),undefined);
 }
 assert.equal(keys.size,2);assert.equal(s.config.deleted,2);
 assert.throws(()=>currentSPF([s.txt,s.txt],domain));
});
test('SPF fails closed on wildcard, drift, ambiguous create, cleanup failure and modified record',async t=>{
 const s=await fixture(t);let attempts=0;
 const send=async()=>{attempts++;return {state:'accepted'}};
 s.config.wild=true;await assert.rejects(s.run(send),/wildcard/);
 s.config.wild=false;s.config.drift=true;await assert.rejects(s.run(send),/changed/);
 assert.equal(s.config.deleted,1);assert.equal(attempts,0);
 s.config.drift=false;s.config.failDelete=true;
 const result=await s.run(send);
 assert.equal(result.state,'accepted');assert.ok(result.cleanupFailed);
 await assert.rejects(s.run(send),/cleanup/);assert.equal(attempts,1);
 const r=await s.first('SELECT * FROM manual_spf_cleanup');
 await assert.rejects(releaseRecord({...s,call:async()=>[{...s.record(),comment:'unrelated'}]},r),/collision/);
 const other=await fixture(t);
 other.config.failCreate=true;
 assert.ok((await other.run(send)).cleanupFailed);assert.equal(attempts,1);
 await assert.rejects(other.run(send),/cleanup/);
 assert.equal(await recoverRecord({...s,clock:Date.now}),false);
 s.config.failDelete=false;
 assert.equal(await recoverRecord({...s,clock:()=>Date.now()+600001}),true);
 assert.equal(s.record(),undefined);
 assert.equal(attempts,1);
 assert.equal(await recoverRecord({...other,clock:()=>Date.now()+600001}),true);
 assert.equal(other.record(),undefined);
});
test('Only exact opt-in bounce tag enters the existing primary screening path',async()=>{
 const env={PRIMARY:address,RECEIVE_PROFILE:'screened-v1',TEST_FROM:'test@other.test'};
 const run=async(to,settings)=>{let reason;await worker.email({from:'',to,rawSize:0,setReject:x=>reason=x},settings);return reason};
 const tagged='me+srb'+'a'.repeat(32)+'@example.test';
 assert.match(await run(tagged,env),/designated/);
 const on={...env,SPF_BOUNCES:'v1'};
 assert.match(await run(tagged,on),/size/);
 for(const other of [tagged.replace('me','xx'),tagged.replace('srb','srb0'),tagged.replace('srb','abc')])assert.match(await run(other,on),/designated/);
});

test('Only recipient MX plus independent HTTPS. No echo, redirect, repeated or private observations grant nothing',async t=>{
 const auth=await fixture(t), s=await setup(t,async()=>({state:'accepted'}),auth);
 for(const response of [{status:302,body:'ip='+ip},{status:200,body:'ip='+ip+'\nip='+ip},{status:200,body:'ip=10.0.0.1'},{status:200,body:'bad'}]){
  auth.config.response=response;
  await s.api('messages',s.job());
  assert.equal((await s.direct.tick()).stage,'manual-observer');
 }
 s.setIP(undefined);
 await s.api('messages',s.job());
 assert.equal((await s.direct.tick()).stage,'manual-no-echo');
 assert.equal(s.calls(),0);assert.equal(auth.record(),undefined);
});

import {collector} from '../selfhost/cloud/sync.mjs';
import {vault} from '../selfhost/security/vault.mjs';
import {generateKeyPairSync} from 'node:crypto';
test('A delayed DSN and later failure remain untrusted. Require tagged return, original ID and recipient',async t=>{
 const auth=await fixture(t);let envelope;
 const s=await setup(t,async task=>{envelope=task.from;return {state:'accepted',stage:'final',code:250}},auth);
 const job=s.job();
 assert.equal((await s.api('messages',job)).status,202);assert.equal((await s.direct.tick()).state,'accepted');
 const stored=await s.first('SELECT * FROM manual_reports WHERE id=?',job.id);
 assert.match(stored.match_key,/^[a-f0-9]{64}$/);
 assert.ok(!JSON.stringify(stored).includes('@'));
 const {privateKey:key,publicKey}=generateKeyPairSync('rsa',{modulusLength:3072});
 const cfg={primary:address,profile:'screened-v1',sender:'origin@other.test',bounces:true,key,mac:randomBytes(32)};
 const remote=new Map(),box=vault(s.root);
 let now=Date.now();
 const env={PRIMARY:address,RECEIVE_PROFILE:cfg.profile,SPF_BOUNCES:'v1',TEST_FROM:cfg.sender,INGRESS_MAC:cfg.mac.toString('base64'),
  PUBLIC_KEY:publicKey.export({type:'spki',format:'der'}).toString('base64'),BUFFER:{put:async(k,b)=>remote.set(k,JSON.parse(b))}};
 const c=collector({root:s.root,cfg,box,seal:box.seal,inspect:async m=>assert.ok(!('_report' in m)),capacity:()=>({hold:false}),now:()=>now,
  connect:async()=>({list:async()=>({keys:[...remote.keys()]}),get:async k=>remote.get(k),remove:assert.fail})});
 t.after(()=>c.close());
 const send=async({action='delayed',code='4.2.0',to=job.to,mid=job.id,tag=envelope,extra=''}={})=>{
  const raw=Buffer.from(['From: postmaster@receiver.test','To: <'+tag+'>','Subject: notice '+randomUUID(),
   'MIME-Version: 1.0','Content-Type: multipart/report; report-type=delivery-status; boundary="report"','',
   '--report','Content-Type: text/plain','','Status','--report','Content-Type: message/delivery-status','',
   'Reporting-MTA: dns; mx.receiver.test','','Final-Recipient: rfc822; '+to,'Action: '+action,'Status: '+code+extra,'',
   '--report','Content-Type: text/rfc822-headers','','Message-ID: <'+mid+'@example.test>','','--report--',''].join('\r\n'));
  await worker.email({to:envelope,from:'',raw,rawSize:raw.length,setReject:assert.fail},env);
  now+=300000;await c.poll();assert.equal(c.status.errors,0);
  const history=(await (await s.api('messages')).json()).sent[0];
  assert.equal(history.state,'accepted');assert.equal(history.due,0);
  return history.deliveryNotice;
 };
 for(const item of [{mid:randomUUID()},{to:'wrong@receiver.test'},{tag:address},{extra:'\r\nStatus: 4.9.0'},{action:'failed'}])
  assert.equal(await send(item),null);
 assert.deepEqual(await send(),{action:'delayed',code:'4.2.0'});
 assert.deepEqual(await send({action:'failed',code:'5.1.1'}),{action:'failed',code:'5.1.1'});
 assert.deepEqual(await send(),{action:'failed',code:'5.1.1'});
 s.advance(31*86400000);await s.direct.tick();
 assert.equal((await s.direct.notices(owner)).length,0);assert.equal(s.calls(),1);
});
test('Explicit 451, permanent rejection and lost final response retain distinct history without replay',async t=>{
 for(const [outcome,state] of [['deferred','blocked'],['rejected','rejected'],['uncertain','uncertain']]){
  const s=await setup(t,async()=>({state:outcome,code:outcome==='deferred'?451:outcome==='rejected'?550:0,stage:'final'}));
  const job=s.job();await s.api('messages',job);
  assert.equal((await s.direct.tick()).state,state);
  const row=await s.first('SELECT * FROM outgoing WHERE id=?',job.id);
  assert.equal(row.payload,null);assert.equal(row.due,0);
  if(outcome==='deferred')assert.match(row.detail,/451.*일시 거절.*자동 재전송 없음/);
  s.advance(86400000);await s.direct.tick();assert.equal(s.calls(),1);
 }
});
