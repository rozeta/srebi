import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash,verify,createPublicKey,generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,readdirSync,rmSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {mailApi} from '../core/mail-api.mjs';
import {openStore} from '../selfhost/store.mjs';
import {engine,nextResult,explain} from '../selfhost/direct/engine.mjs';
import {keys,python} from '../selfhost/direct/mail.mjs';
import {target,internet4,inspect,probeIdentity} from '../selfhost/direct/dns.mjs';
import {provider,respond,checkReceipt} from '../selfhost/direct/permission.mjs';

const domain='example.org',host='mail.example.org',ip='93.184.216.34',from='jun@'+domain,to='me@example.com';
const temp=t=>{const d=mkdtempSync(join(tmpdir(),'pr-test-'));t.after(()=>rmSync(d,{recursive:true,force:true}));return d};
const msg=()=>({id:crypto.randomUUID(),from,to,subject:'테스트 ✓',body:'안녕!\n.\n다음 줄',attachments:[{name:'실험.txt',data:'dGVzdA=='}]});
async function setup(t,probeFixture){
  const root=temp(t),db=openStore(':memory:');t.after(()=>db.close());
  const txt=new Map(),seen=[];
  let clock=Date.now(),deliver=()=>({state:'accepted',stage:'final',code:250});
  const dns={resolveTxt:async n=>txt.get(n)||[],resolve4:async n=>[ip],reverse:async()=>[host],
    resolveMx:async d=>[{priority:1,exchange:d===domain?'old.example.org':'mx.'+d}]};
  const run=async task=>{
    if(task.action==='render')return python(task);
    seen.push(task);
    if(task.action==='probe')return probeFixture||{state:'connected',stage:'tls',observed:ip};
    return deliver(task);
  };
  const direct=engine({db,root,dns,clock:()=>clock,run});
  let challenge;
  async function call(path,p,opts={}){
    const res=await mailApi(new Request('http://127.0.0.1/api/v1/'+path,{method:p?'POST':'GET',
      headers:{'content-type':'application/json',authorization:'Bearer secret'},body:p?JSON.stringify(p):undefined}),
      {db,owner:'local',direct,bridgeKey:'secret',mailHost:host,dns:async()=>[challenge],...opts});
    return {status:res.status,...await res.json()};
  }
  assert.equal((await call('direct/plan',{domain,ip})).status,403);
  challenge=(await call('domains',{domain})).token;
  assert.equal((await call('domains/verify',{domain})).verified,true);
  assert.equal((await call('addresses',{address:from})).status,201);
  const p=await call('direct/plan',{domain,ip});
  assert.equal(p.status,200,JSON.stringify(p));
  assert(!JSON.stringify(p).includes('PRIVATE KEY'));
  assert.equal(statSync(join(root,'signing',domain+'.pem')).mode&0o077,0);
  for(const rr of p.rr.filter(x=>x.type==='TXT'))txt.set(rr.name,[[rr.value.slice(0,150),rr.value.slice(150)]]);
  const enable=async()=>{const r=await call('direct/enable',{domain,ip,approved:true});assert.equal(r.enabled,true,JSON.stringify(r))};
  return {db,call,p,root,dns,txt,direct,seen,enable,setDeliver:f=>deliver=f,advance:ms=>clock+=ms};
}
test('DNS gating, no MX overwrite, no silent probe, no unapproved sending or local/private target',async t=>{
  const {call,seen,txt,dns,enable,p}=await setup(t);
  assert.equal((await call('direct/enable',{domain,ip})).status,400);
  assert.equal((await call('direct/plan',{domain,ip,host:'unrelated.net'})).status,400);
  assert.equal((await call('direct/plan',{domain,ip:'169.254.169.254'})).status,400);
  assert.equal((await call('direct/check',{domain,ip})).zone,'');
  assert.equal((await call('direct/plan',{domain,ip})).selector,p.selector);
  txt.set(domain,[['v=spf1 -all'],['v=spf1 ip4:'+ip+' -all']]);
  assert.equal((await call('direct/enable',{domain,ip,approved:true})).status,409);
  txt.set(domain,[]);
  const rep=await call('direct/check',{domain,ip});
  assert.deepEqual(rep.inbound,['old.example.org']);
  assert.match(rep.zone,/spf1/);assert(!rep.zone.includes(' MX '));
  txt.set(domain,[[p.rr[1].value]]);
  dns.reverse=async()=>{throw Object.assign(Error(),{code:'ETIMEOUT'})};
  assert.equal((await call('direct/check',{domain,ip})).checks[1].state,'unknown');
  dns.reverse=async()=>[host];await enable();
  assert.equal(seen.length,0);
  assert.equal((await call('direct/probe',{domain})).status,400);
  assert.equal((await call('direct/probe',{domain,consent:true})).observed,ip);
  assert.equal(seen[0].mx,'mx.gmail.com');
  assert.equal((await call('direct/probe',{domain,consent:true})).status,429);
  assert.equal((await call('direct/check',{domain,ip},{owner:'other'})).status,403);
  const changed=await call('direct/plan',{domain,ip:'8.8.8.8'});
  assert.equal(changed.status,409);
  assert.equal((await call('state')).transportReady,true);
  await call('direct/disable',{domain});
  assert.equal((await call('state')).transportReady,false);
  for(const v of ['127.0.0.1','169.254.169.254','224.1.1.1','100.64.0.1','10.1.2.3','192.168.1.1','::1','0.0.0.0','0x7f000001'])assert(!internet4(v));
  await assert.rejects(target('example.com',{...dns,resolve4:async()=>['127.0.0.1']}));
  await assert.rejects(target('example.com',{...dns,resolveMx:async()=>[{exchange:'',priority:0}]}));
});
test('opt-in connection check before setup sends no mail and creates no route or key',async t=>{
  const db=openStore(':memory:'),root=temp(t);
  t.after(()=>db.close());
  const calls=[];
  const dns={
    resolveMx:async d=>{calls.push(d);return [{priority:1,exchange:'mx.example.org'}]},
    resolve4:async name=>{calls.push(name);return [ip]},
    reverse:async addr=>{calls.push(addr);return ['Line.ISP.Example.']}
  };
  let time=1;
  const direct=engine({db,root,dns,clock:()=>time,run:async task=>{
    assert.equal(task.action,'probe');
    assert(!task.from&&!task.to&&!task.wire);
    return {state:'connected',stage:'tls',observed:ip};
  }});
  const probe=opts=>direct.handle('probe',{domain,...opts},'local');
  await assert.rejects(probe({consent:true,checkPtr:true}),{code:403});
  await db.prepare('INSERT INTO domains VALUES (?,?,?)').bind(domain,'local',1).run();
  await assert.rejects(probe({checkPtr:true}),{code:400});
  await assert.rejects(probe({family:'6',consent:true}),{code:400});
  assert.deepEqual(calls,[]);
  assert.equal((await probe({consent:true})).ptr,undefined);
  assert.deepEqual(calls,['gmail.com','mx.example.org']);
  time+=30001;
  const result=await probe({consent:true,checkPtr:true});
  assert.deepEqual(result.ptr,{state:'confirmed',name:'line.isp.example'});
  assert.deepEqual(calls.slice(2),['gmail.com','mx.example.org',ip,'line.isp.example']);
  assert.deepEqual(readdirSync(root),[]);
  assert.equal(await db.prepare('SELECT * FROM direct_routes').bind().first(),null);
  assert.equal(await db.prepare('SELECT * FROM outgoing').bind().first(),null);
});
test('a probe must verify the forward record even if the PTR names the configured host',async()=>{
  const dns={reverse:async()=>[host],resolve4:async()=>['8.8.8.8']};
  assert.equal((await probeIdentity(ip,{ip,host},dns)).state,'unconfirmed');
  dns.resolve4=async()=>{throw Object.assign(Error(),{code:'ETIMEOUT'})};
  assert.equal((await probeIdentity(ip,{},dns)).state,'unknown');
  dns.reverse=async()=>{throw Object.assign(Error(),{code:'ENODATA'})};
  assert.equal((await probeIdentity(ip,{},dns)).state,'missing');
  dns.reverse=async()=>{throw Object.assign(Error(),{code:'ESERVFAIL'})};
  assert.equal((await probeIdentity(ip,{},dns)).state,'unknown');
});
test('only an observed public address of the requested family can trigger a PTR lookup',async()=>{
  const lookups=[],v6='2606:4700:4700::1111';
  const dns={
    reverse:async a=>{lookups.push(a);return [host]},
    resolve6:async name=>{lookups.push(name);return [v6]}
  };
  for(const seen of [null,'',undefined,'127.0.0.1','10.1.2.3',v6,'::1','invalid'])
    assert.equal((await probeIdentity(seen,{ip},dns)).state,'unobserved');
  assert.equal((await probeIdentity(ip,{ip:'8.8.8.8'},dns)).state,'different-ip');
  assert.deepEqual(lookups,[]);
  const report=await probeIdentity(v6,{family:6,ip:'2606:4700:4700:0:0:0:0:1111'},dns);
  assert.deepEqual(report,{state:'confirmed',name:host});
  assert.deepEqual(lookups,[v6,host]);
});
test('single queue owner, temporary refusal retries, revocation stops queued mail',async t=>{
  const {direct,call,enable,setDeliver,seen,advance}=await setup(t);
  await enable();const m=msg();
  assert.equal((await call('messages',m)).status,202);
  assert.equal((await call('messages',m)).status,200);
  assert.equal((await call('bridge/claim',{})).job,null);
  setDeliver(()=>({state:'deferred',stage:'recipient',code:450,enhanced:'4.2.0'}));
  await Promise.all([direct.tick(),direct.tick()]);assert.equal(seen.length,1);
  const first=(await call('messages')).sent[0];
  assert.equal(first.state,'deferred');assert.match(first.detail,/450/);
  await direct.tick();assert.equal(seen.length,1);
  advance(1800001);setDeliver(()=>({state:'rejected',stage:'recipient',code:550}));
  await direct.tick();assert.equal(seen.length,2);advance(86400000);await direct.tick();assert.equal(seen.length,2);
  await call('messages',msg());await call('direct/disable',{domain});await direct.tick();assert.equal(seen.length,2);
  assert.equal(nextResult({state:'deferred'},4,0,4*86400000-1000).state,'failed');
});
test('changed PTR blocks transmission before opening a socket',async t=>{
  const {dns,call,direct,seen,enable}=await setup(t);
  await enable();await call('messages',msg());dns.reverse=async()=>['other.example.org'];dns.resolve4=async name=>name===host?[ip]:['8.8.8.8'];
  assert.equal((await direct.tick()).state,'blocked');assert.equal(seen.length,0);
});
test('uncertain handoff never automatically retries or leaves a live payload',async t=>{
  const {db,call,direct,seen,enable,setDeliver,advance}=await setup(t);
  await enable();const m=msg();await call('messages',m);setDeliver(()=>{throw Error('cut')});
  assert.equal((await direct.tick()).state,'uncertain');
  advance(86400000);await direct.tick();assert.equal(seen.length,1);
  assert.equal((await db.prepare('SELECT payload FROM outgoing WHERE id=?').bind(m.id).first()).payload,null);
});
// Independent verifier reads the wire rather than the signer's canonicalizer.
function validateDKIM(wire,record){
  const mail=Buffer.from(wire,'base64').toString('ascii');
  const [h,...parts]=mail.split('\r\n\r\n');
  const [sig,...lines]=h.replace(/\r\n[ \t]+/g,' ').split('\r\n');
  const data=Object.fromEntries(sig.slice(sig.indexOf(':')+1).split(';').map(x=>x.trim().split(/=(.*)/s).slice(0,2)));
  assert.equal(data.d,domain);assert.equal(data.a,'rsa-sha256');
  assert.equal(data.bh,createHash('sha256').update(parts.join('\r\n\r\n').replace(/(\r\n)*$/,'\r\n')).digest('base64'));
  const relaxed=line=>line.slice(0,line.indexOf(':')).toLowerCase()+':'+line.slice(line.indexOf(':')+1).trim().replace(/[ \t]+/g,' ');
  const selected=data.h.split(':').map(name=>relaxed(lines.findLast(l=>l.toLowerCase().startsWith(name+':'))));
  const signed=selected.concat(relaxed(sig.replace(/; b=.*/, '; b='))).join('\r\n');
  const pub=createPublicKey({key:Buffer.from(record.split('p=')[1],'base64'),format:'der',type:'spki'});
  assert(verify('RSA-SHA256',Buffer.from(signed),pub,Buffer.from(data.b,'base64')));
  assert(!verify('RSA-SHA256',Buffer.from(signed+'x'),pub,Buffer.from(data.b,'base64')));
}
test('actual loopback SMTP + STARTTLS, Korean MIME, DKIM signature, SMTP states and TLS refusal',async t=>{
  const {call,direct,enable,setDeliver,p,root}=await setup(t);
  const cert=join(root,'cert.pem'),key=join(root,'key.pem');
  execFileSync('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-keyout',key,'-out',cert,'-days','1','-subj','/CN=mx.test','-addext','subjectAltName=DNS:mx.test'],{stdio:'ignore'});
  function loop(mail,scenario){
    const path=fileURLToPath(new URL('./loopback.py',import.meta.url));
    return JSON.parse(execFileSync('python3',['-I',path],{input:JSON.stringify({mail,cert,key,scenario}),timeout:15000,encoding:'utf8'}));
  }
  await enable();
  const m=msg();let output,task;
  setDeliver(o=>{task=o;output=loop(o,'ok');return output});await call('messages',m);
  const r=await direct.tick();assert.equal(r.state,'accepted');
  assert.equal(output.subject,m.subject);assert.equal(output.body.replaceAll('\r',''),m.body);
  assert.deepEqual(output.files,['실험.txt']);assert.equal(output.wire,task.wire);
  validateDKIM(output.wire,p.rr[2].value);
  assert.equal((await call('messages')).sent[0].state,'accepted');
  for(const [scenario,state] of Object.entries({plain:'blocked','invalid-cert':'blocked',drift:'blocked',reject:'rejected',later:'deferred',cut:'uncertain'})){
    const result=loop(task,scenario);assert.equal(result.state,state,scenario);
    if(state==='blocked')assert(!result.commands.includes('mail'));
  }
  assert.equal(loop({...task,action:'probe'},'parentheses').observed,task.source);
  assert.equal(loop({...task,action:'probe'},'ambiguous').observed,null);
  assert.equal(loop({...task,action:'probe'},'bare').observed,task.source);
  assert.equal(loop({...task,action:'probe'},'port').observed,task.source);
  assert.equal(loop({...task,action:'probe',verifiedPtr:'user.isp.test'},'ptr').evidence,'ptr');
  assert.equal(loop({...task,action:'probe',verifiedPtr:'other.isp.test'},'ptr').observed,null);
  for(const [scenario,expected] of [['ambiguous','ambiguous'],['invalid','invalid'],['capability','silent']]){
    const result=loop({...task,homeUntil:Date.now()+60000},scenario);
    assert.equal(result.stage,'home-unknown');assert.equal(result.evidence,expected);
    assert.ok(!result.commands.includes('mail'));
  }
  const silent=loop({...task,action:'probe'},'no-echo');
  assert.equal(silent.evidence,'silent');
  assert.equal(silent.state,'connected');assert.equal(silent.observed,null);
  const stopped=loop({...task,homeUntil:Date.now()+60000},'no-echo');
  assert.equal(stopped.stage,'home-unknown');assert.ok(!stopped.commands.includes('mail'));
  const probe=loop({...task,action:'probe'},'ok');
  assert.equal(probe.state,'connected');assert(!probe.commands.includes('mail'));
});
import {gmailReport} from '../public/desk/receipt.js';
test('local Gmail evidence refuses mismatched domains, ambiguous results, and body-injected headers',()=>{
  const expected={ip,domain,selector:'pr123'};
  const h='From: '+from+'\r\nMessage-Id: <uuid@'+domain+'>\r\nReceived-SPF: pass client-ip='+ip+';\r\n';
  const a='Authentication-Results: mx.google.com;\r\n dkim=pass header.i=@example.org header.s=pr123;\r\n spf=pass smtp.mailfrom='+from+';\r\n dmarc=pass header.from=example.org\r\n';
  const text=h+a+'\r\nHello';
  assert.deepEqual(gmailReport(text,expected),{SPF:'PASS',DKIM:'PASS',DMARC:'PASS','발신 IP':'일치'});
  assert.equal(gmailReport(text,{...expected,selector:'bad'}).DKIM,'일치 여부 미확인');
  assert.equal(gmailReport(text.replace('spf=pass','spf=fail'),expected).SPF,'FAIL');
  assert.throws(()=>gmailReport(h+'\r\n'+a,expected));
  assert.throws(()=>gmailReport(h+a+a+'\r\n',expected));
  assert.throws(()=>gmailReport(text,{...expected,domain:'different.org'}));
});
test('carrier trial binds nonce, DNS signing key, dedicated allocation, expiry and network-side budget',async t=>{
  const {root,p,dns}=await setup(t);
  const k=await keys(root,domain),{privateKey:key,publicKey}=generateKeyPairSync('ed25519');
  const request={domain,host,selector:k.selector};
  const session={line:'A',epoch:1,eligible:true,dedicated:true,ip};
  const flow={source:ip,protocol:'tcp',destinationPort:25};
  let now=Date.now();
  const isp=provider({isp:'provider.example',key,dns,now:()=>now,ttl:3600000,connections:2});
  assert.throws(()=>isp.issue({...session,dedicated:false},request));
  assert(!isp.admit(session,flow));
  const issue=()=>isp.issue(session,request);
  const answer=c=>respond(c,{...request,ip},k,now);
  const c=issue();
  const proof=answer(c);
  await assert.rejects(isp.approve({...session,line:'B'},proof));
  const granted=await isp.approve(session,proof);
  assert(checkReceipt(granted,publicKey,c,now));
  assert(!checkReceipt({...granted,receipt:{...granted.receipt,connections:5}},publicKey,c,now));
  await assert.rejects(isp.approve(session,proof));
  assert(!isp.admit({...session,epoch:2},flow));assert(!isp.admit(session,{...flow,source:'8.8.8.8'}));
  assert(isp.admit(session,flow));
  assert(!isp.admit(session,{...flow,destinationPort:587}));
  assert(isp.admit(session,flow));assert(!isp.admit(session,flow));
  await isp.approve(session,answer(issue()));assert(!isp.admit(session,flow));
  now+=86400001;assert(!isp.admit(session,flow));assert(!checkReceipt(granted,publicKey,c,now));
  const d=issue();now+=600001;assert.throws(()=>answer(d));
  const other=await keys(temp(t),domain,true);
  const forged=answer(issue());forged.signature=Buffer.alloc(256,0).toString('base64');
  await assert.rejects(isp.approve(session,forged));
  const old=dns.resolveTxt;dns.resolveTxt=async()=>[['v=DKIM1; k=rsa; p='+other.publicData]];
  await assert.rejects(isp.approve(session,answer(issue())));dns.resolveTxt=old;
  const current=issue();assert(!checkReceipt(granted,publicKey,current,now));
  dns.reverse=async()=>{isp.revoke(session.line);return [host]};
  await assert.rejects(isp.approve(session,answer(current)));
  assert(!isp.admit(session,flow));
});
test('ISP-assigned PTR can independently resolve back without a custom PTR or a relaxed forward requirement',async t=>{
  const {dns,call}=await setup(t);
  const ptr='fixed.customer.provider.example';
  dns.reverse=async()=>[ptr+'.'];
  const good=await call('direct/check',{domain,ip});
  assert.equal(good.dnsReady,true);assert.equal(good.confirmed,ptr);
  dns.resolve4=async name=>name===ptr?[ip]:['8.8.8.8'];
  assert.equal((await call('direct/check',{domain,ip})).dnsReady,false);
  dns.resolve4=async name=>{if(name===host)return [ip];throw Error('timeout')};
  assert.equal((await call('direct/check',{domain,ip})).checks[1].state,'unknown');
});
test('explicit direct IP refusal stops queued messages without interpreting every 5.7.1 as an IP ban',async t=>{
  const {direct,call,enable,setDeliver,seen}=await setup(t);
  const generic={google:true,state:'rejected',stage:'sender',code:550,enhanced:'5.7.1'};
  assert.match(explain(generic),/알 수 없어요/);
  setDeliver(()=>({...generic,reason:'direct-policy'}));
  await enable();await call('messages',msg());await call('messages',msg());
  assert.equal((await direct.tick()).state,'rejected');
  assert.equal((await call('state')).transportReady,false);
  await direct.tick();assert.equal(seen.length,1);
  const rows=(await call('messages')).sent;
  assert.equal(rows.filter(r=>r.state==='blocked').length,1);
  assert.match(rows.find(r=>r.state==='rejected').detail,/이 IP의 직접 발송/);
});
test('offline ISP proof command works with a verified local installation and outputs no private key',async t=>{
  const root=temp(t),db=openStore(join(root,'postroom.sqlite'));
  const k=await keys(root,domain,true);
  await db.prepare("INSERT INTO domains VALUES(?,'local-operator',0)").bind(domain).run();
  await db.prepare("INSERT INTO direct_routes(domain,host,ip,selector,active) VALUES(?,?,?,?,0)").bind(domain,host,ip,k.selector).run();
  db.close();
  const {privateKey:key}=generateKeyPairSync('ed25519');
  const dns={resolve4:async()=>[ip],reverse:async()=>[host],resolveTxt:async()=>[['v=DKIM1; k=rsa; p='+k.publicData]]};
  const isp=provider({isp:'isp.example',key,dns});
  const session={line:'dedicated',epoch:'first',ip,dedicated:true,eligible:true};
  const c=isp.issue(session,{domain,host,selector:k.selector});
  const {writeFileSync}=await import('node:fs');
  const f=join(root,'challenge.json');writeFileSync(f,JSON.stringify(c));
  const output=execFileSync(process.execPath,[fileURLToPath(new URL('../scripts/line-proof.mjs',import.meta.url)),c.isp,f],{encoding:'utf8',env:{...process.env,POSTROOM_DATA:root}});
  const proof=JSON.parse(output);
  assert.deepEqual(Object.keys(proof),['nonce','signature']);
  assert.equal((await isp.approve(session,proof)).receipt.domain,domain);
});
test('web sandbox needs no real domain, does not expose keys and cannot enable direct mail',async t=>{
  const root=temp(t),db=openStore(':memory:');t.after(()=>db.close());
  const direct=engine({db,root,run:async()=>assert.fail('No outbound network'),dns:{}});
  const invoke=a=>direct.handle('lab',{action:a},'local');
  assert.equal((await invoke('connect')).events[0].result,'stop');
  const r=await invoke('verify');assert(r.valid);assert(!JSON.stringify(r).includes('PRIVATE KEY'));
  assert.equal((await invoke('connect')).used,1);
  assert.equal((await invoke('replay')).events[0].result,'stop');
  assert.equal((await invoke('expire')).valid,false);
  assert.equal((await invoke('connect')).events[0].result,'stop');
  await invoke('verify');assert.equal((await invoke('connect')).used,2);
  assert.equal((await invoke('connect')).events[0].result,'stop');
  assert.equal((await invoke('reset')).used,0);
  assert.deepEqual(await direct.active(),[]);
});

test('A consented line check resolves only the chosen provider. No send and no alternative probe',async t=>{
 const {call,seen,advance}=await setup(t);
 for(const receiver of ['','localhost',null,'bad.example','gmail.com.evil.test']){
  assert.equal((await call('direct/probe',{domain,receiver,consent:true})).status,400);
 }
 for(const receiver of ['naver.com','outlook.com','yahoo.com','gmail.com']){
  const probe=await call('direct/probe',{domain,receiver,consent:true});
  assert.equal(probe.observed,ip);assert.equal(probe.receiver,receiver);
  advance(31000);
 }
 assert.deepEqual(seen.map(x=>x.mx),['mx.naver.com','mx.outlook.com','mx.yahoo.com','mx.gmail.com']);
 assert.ok(seen.every(x=>x.action==='probe'&&!x.wire&&!x.to));
});

test('Silent receivers expose a reason without leaking greetings or authorizing a send',async t=>{
 const {call,seen}=await setup(t,{state:'connected',stage:'tls',observed:null,evidence:'silent',raw:'secret test greeting'});
 const probe=await call('direct/probe',{domain,receiver:'naver.com',consent:true,checkPtr:true});
 assert.equal(probe.evidence,'silent');
 assert.equal(probe.observed,null);
 assert.equal(probe.ptr.state,'unobserved');
 assert(!JSON.stringify(probe).includes('secret test greeting'));
 assert.deepEqual(seen.map(task=>task.action),['probe']);
});
