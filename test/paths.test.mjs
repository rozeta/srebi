import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mailApi} from '../core/mail-api.mjs';
import {openStore} from '../selfhost/store.mjs';
import {engine} from '../selfhost/direct/engine.mjs';
import {config,plan,inspect,target} from '../selfhost/direct/dns.mjs';
import {internet6,normalized,reverse6} from '../selfhost/direct/ip.mjs';
import {gmailReport} from '../public/desk/receipt.js';
import {parseSVCB,negotiate,callH2,transfer} from '../selfhost/hmtp/client.mjs';
import {trial} from '../selfhost/hmtp/trial.mjs';
import {signed,verifyRequest,keyInfo,envelope,sha} from '../selfhost/hmtp/signature.mjs';
const domain='sender.test',from='hello@sender.test',to='reader@receiver.test';
const host='mx.receiver.test',uri='https://'+host+'/hmtp/v1/transfer';
const body=envelope(from,to,Buffer.from('From: '+from+'\r\n\r\nOK\r\n'));

test('three loopback transfers, duplicate suppression, tamper rejection and ordinary SMTP reply in isolated inbox',async()=>{
  const result=await trial();
  assert.equal(result.scope,'loopback');
  assert.equal(result.state,'accepted');
  assert.equal(result.smtp4,'accepted');
  assert.ok(['accepted','unavailable'].includes(result.smtp6));
  assert.equal(result.count,1);assert.equal(result.attempts,2);assert.equal(result.tamper,400);
  assert.equal(result.foreign,403);assert.equal(result.fromMismatch,403);assert.equal(result.idConflict,409);
  const eml=Buffer.from(result.eml,'base64');
  assert.ok(eml.includes('with HMTP id '));
  assert.equal(sha(eml.subarray(eml.indexOf('DKIM-Signature:'))).toString('hex'),result.hash);
  assert.equal(result.reply.state,'received');
  assert.equal(result.reply.subject,'Re: '+result.subject);
  assert.ok(Buffer.from(result.reply.eml,'base64').includes('In-Reply-To: '));
});

test('IPv6 requires public unicast, matching AAAA/PTR and narrow SPF, never switches family',async()=>{
  for(const ip of ['::','::1','::ffff:1.2.3.4','2002:1234::','fd12::1','fe80::1','2001:db8::1','2001::2','3fff::a','ff02::1','2600::a%en0'])
    assert.equal(internet6(ip),false,ip);
  const ip='2606:4700::1111',source='2606:4700:0:0:0:0:0:1111';
  assert.equal(normalized(source),ip);assert.equal(internet6(ip),true);
  const cfg=config(domain,{ip:source}),k={selector:'k',publicData:'Zm9v'};
  const p=plan(cfg,k);
  assert.equal(p.rr[0].type,'AAAA');assert.equal(p.rr[1].value,'v=spf1 ip6:'+ip+' -all');
  assert.equal(reverse6(ip),'1.1.1.1.'+'0.'.repeat(20)+'0.0.7.4.6.0.6.2.ip6.arpa');
  const dns={resolve6:async()=>[source],reverse:async()=>[cfg.host+'.'],resolveTxt:async n=>[[p.rr.find(x=>x.name===n).value]],resolveMx:async()=>[{priority:1,exchange:host}]};
  assert.equal((await inspect(cfg,k,dns)).dnsReady,true);
  assert.deepEqual(await target('receiver.test',dns,6),{mx:host,ip});
  p.rr[1].value='v=spf1 ip6:'+ip+'/64 -all';
  assert.equal((await inspect(cfg,k,dns)).dnsReady,false);
  let v4=0;
  dns.resolve6=async()=>['::1'];dns.resolve4=async()=>{v4++;return ['8.8.8.8']};
  await assert.rejects(target('receiver.test',dns,6),{code:422});assert.equal(v4,0);
  dns.resolveMx=async()=>[{priority:0,exchange:'.'}];
  await assert.rejects(target('receiver.test',dns,6),{code:422});
  const report=gmailReport('From: '+from+'\r\nMessage-ID: <a@sender.test>\r\nAuthentication-Results: mx.google.com; spf=pass smtp.mailfrom='+from+'\r\nReceived-SPF: pass; client-ip='+source+';\r\n\r\n',{domain,ip});
  assert.equal(report['발신 IP'],'일치');
});

test('HMTP parses text and wire SVCB, rejects ambiguous, private and foreign targets',async()=>{
  const pre=';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 3\n';
  const name='_hmtp.receiver.test. 300 IN ';
  const parse=rr=>parseSVCB(pre+name+rr+'\n','receiver.test');
  assert.equal(parse('SVCB 1 mx.receiver.test. alpn="h2,h3" port=443'),host);
  const wire=Buffer.from('0001026d7808726563656976657204746573740000010003026832','hex');
  assert.equal(parse('TYPE64 \\# '+wire.length+' '+wire.toString('hex')),host);
  assert.equal(parseSVCB(pre,'receiver.test'),null);
  assert.throws(()=>parseSVCB(pre.replace('NOERROR','SERVFAIL'),'receiver.test'),{status:503});
  for(const rr of ['0 mx.receiver.test. alpn=h2','1 attacker.test. alpn=h2','1 mx.receiver.test. alpn=h3','1 mx.receiver.test. alpn=h2 port=587','1 mx.receiver.test. mandatory=alpn alpn=h2'])
    assert.throws(()=>parse('SVCB '+rr),{status:422});
  assert.throws(()=>callH2({host,ip:'127.0.0.1'},'/'));
  assert.throws(()=>callH2({host,ip:'::1'},'/'));
  for(const location of ['//attacker.test/path','https://127.0.0.1/path','https://mx.receiver.test:444/path','/api?url=secret']){
    await assert.rejects(negotiate({host},async()=>({status:200,data:{versions:{1:{endpoints:{transfer:{uri:location}}}}}})),{status:422});
  }
});

for(const algorithm of ['ed25519','rsa'])test('HTTP signature with '+algorithm+' binds URI, body, domain key usage and expiry',async()=>{
  const signer=keyInfo(generateKeyPairSync(algorithm,{modulusLength:2048}).privateKey);
  const now=Date.now(),headers=signed(uri,body,domain,signer,now);
  const dns=async name=>{assert.equal(name,signer.selector+'._domainkey.'+domain);return [[signer.record]]};
  assert.equal(await verifyRequest(uri,body,headers,dns,now),domain);
  await assert.rejects(verifyRequest(uri+'2',body,headers,dns,now),{status:401});
  await assert.rejects(verifyRequest(uri,body,headers,dns,now+365000),{status:401});
  await assert.rejects(verifyRequest(uri,body,headers,async()=>[[signer.record.replace('s=hmtp','s=email')]],now),{status:401});
  await assert.rejects(verifyRequest(uri,Buffer.concat([body,Buffer.from(' ')]),headers,dns,now),{status:400});
});

test('a missing or ambiguous recipient result is never reported as accepted',async()=>{
  const signer=keyInfo(generateKeyPairSync('ed25519').privateKey);
  const check=data=>transfer({dest:{host},body,from,to,signer,call:async(_,path)=>path.startsWith('/.well-known')?
    {status:200,data:{versions:{1:{endpoints:{transfer:{uri}}}}}}:data});
  assert.equal((await check({status:200,data:{recipients:[{address:from,result:'accepted'}]}})).state,'uncertain');
  assert.equal((await check({status:200,data:{recipients:[]}})).state,'uncertain');
  assert.equal((await check({status:403})).state,'rejected');
  assert.equal((await check({status:503})).state,'deferred');
});

test('HMTP queue enforces ownership, opt-in, revalidation, stable retries and independent stop',async t=>{
  const root=await mkdtemp(join(tmpdir(),'postroom-api-')),db=openStore(':memory:');
  t.after(async()=>{db.close();await rm(root,{recursive:true,force:true})});
  let time=Date.now(),destination={host,ip:'1.1.1.1'},outcome='deferred';
  const txt=new Map(),sent=[];
  const direct=engine({root,db,clock:()=>time,dns:{resolveTxt:async n=>txt.get(n)||[]},locate:async()=>destination,
    send:async task=>{sent.push(task.body.toString());return {state:outcome,stage:'hmtp-send'}}});
  const api=async(path,p,owner='me')=>{
    const req=new Request('http://127.0.0.1/api/v1/'+path,{method:p?'POST':'GET',headers:{'Content-Type':'application/json'},body:p?JSON.stringify(p):undefined});
    const r=await mailApi(req,{db,owner,direct});return {status:r.status,...await r.json()};
  };
  const add=async(sql,...args)=>db.prepare(sql).bind(...args).run();
  const read=id=>db.prepare('SELECT * FROM outgoing WHERE id=?').bind(id).first();
  const enable=()=>api('direct/http-enable',{domain,approved:true});
  const make=()=>({id:crypto.randomUUID(),from,to,subject:'test',body:'Hello',transport:'hmtp'});
  assert.equal((await api('direct/http-plan',{domain})).status,403);
  assert.equal((await api('direct/advertised',{recipientDomain:'example.org'})).status,400);
  await add('INSERT INTO domains(domain,owner,created) VALUES(?,?,?)',domain,'me',time);
  await add('INSERT INTO mailboxes(address,owner,created) VALUES(?,?,?)',from,'me',time);
  assert.equal((await api('direct/http-plan',{domain},'other')).status,403);
  const plan=await api('direct/http-plan',{domain});
  assert.equal(plan.rr.length,2);assert.equal((await enable()).status,409);
  for(const r of plan.rr)txt.set(r.name,[[r.value]]);
  assert.equal((await api('direct/http-enable',{domain})).status,409);
  assert.equal((await enable()).enabled,true);
  assert.deepEqual((await api('state')).httpDomains,[domain]);
  assert.equal((await api('messages',{...make(),transport:'smtp'})).status,503);
  const job=make();assert.equal((await api('messages',job)).status,202);
  await direct.tick();const first=await read(job.id);
  assert.equal(first.lane,'hmtp');assert.equal(first.state,'deferred');assert.ok(first.http_body);
  assert.equal((await api('messages',job)).status,200);
  time=first.due+1;outcome='accepted';await direct.tick();
  const last=await read(job.id);assert.equal(last.state,'accepted');assert.equal(last.payload,null);assert.equal(last.http_body,null);
  assert.equal(sent.length,2);assert.equal(sent[0],sent[1]);
  destination=null;
  const absent=make();await api('messages',absent);await direct.tick();
  assert.equal((await read(absent.id)).state,'blocked');assert.equal(sent.length,2);
  destination={host,ip:'1.1.1.1'};
  const noKey=make();await api('messages',noKey);txt.clear();await direct.tick();
  assert.equal((await read(noKey.id)).state,'blocked');assert.equal(sent.length,2);
  const pending=make();await api('messages',pending);await api('direct/http-disable',{domain});
  assert.equal((await read(pending.id)).state,'blocked');
  assert.equal((await api('messages',make())).status,409);assert.deepEqual((await api('state')).httpDomains,[]);
});
