import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {createServer} from 'node:net';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {openStore} from '../selfhost/store.mjs';
import {engine} from '../selfhost/direct/engine.mjs';
import {homeApproval,updateRequest,homeChecks,homeSPF} from '../selfhost/direct/home.mjs';
import {addressClass,decodeGateway} from '../selfhost/direct/gateway.mjs';
import {config,plan,inspect} from '../selfhost/direct/dns.mjs';
import {standardTrial} from '../selfhost/receive/standard-trial.mjs';
const domain='home.sender.test',host='mail.'+domain,ip='93.184.216.36',previous='93.184.216.34';
const c={domain,host,ip,profile:'home'};
const key={selector:'fixture',publicData:'abcdef'};
const opts={...c,approved:true,dedicated:true,authorized25:true,confirmIP:ip,hours:1};
const dns={resolveMx:async()=>[{priority:10,exchange:host+'.'}],reverse:async()=>['line.isp.test'],
 resolve4:async(n,options)=>options?.ttl?[{address:ip,ttl:60}]:[ip],resolve6:async()=>[],resolveCname:async()=>[],
 resolveTxt:async name=>plan(c,key).rr.filter(r=>r.type==='TXT'&&r.name===name).map(r=>[r.value])};

test('a changing address holds SMTP before MAIL, rejects stale DNS, then delivers and receives using ordinary SMTP',async()=>{
 const r=await standardTrial({home:true});
 assert.equal(r.sent,250);assert.equal(r.linked,true);assert.equal(r.externalMailSent,false);
 assert.deepEqual(r.rollover,{addressChanged:true,pausedBeforeMail:true,oldDNSRejected:true,
  noEchoStopped:true,expiredStopped:true,stableMX:true,stableSPF:true,dnsChanged:false});
});
test('home profile requires a separate authorized address and bounded time',()=>{
 assert.equal(homeApproval(opts),3600000);
 for(const change of [{authorized25:false},{dedicated:false},{confirmIP:previous},{hours:72},{approved:false}])
  assert.throws(()=>homeApproval({...opts,...change}));
 for(const address of ['10.1.2.3','192.168.1.1','100.64.0.5','127.0.0.1','2606:4700::1111'])
  assert.throws(()=>config(domain,{...c,ip:address}));
 assert.throws(()=>config('sender.test',{profile:'home',ip}));
 assert.throws(()=>config(domain,{...c,host:'other.'+domain}));
 assert.equal(plan(config(domain,{...c,profile:'fixed'}),key).rr[1].value,'v=spf1 ip4:'+ip+' -all');
 assert.equal(plan(c,key).rr[1].value,homeSPF(host));
});
test('validates active address, PTR, strict SPF, dedicated MX, no hidden IPv6 or CNAME',async()=>{
 const good=await inspect(c,key,dns);
 assert.equal(good.dnsReady,true);assert.equal(good.confirmed,'line.isp.test');
 for(const changes of [
  {reverse:async()=>[]},{resolveMx:async()=>[]},{resolveMx:async()=>[{exchange:host},{exchange:'other.test'}]},
  {resolve4:async()=>[previous]},{resolveCname:async()=>['alias.test']},{resolve6:async()=>['2606:4700::1111']},
  {resolve4:async(n,options)=>options?.ttl?[{address:ip,ttl:3600}]:[ip]},
  {resolveTxt:async name=>name===domain?[[homeSPF(host)],['v=spf1 ip4:'+ip+' -all']]:dns.resolveTxt(name)},
  {resolveTxt:async name=>name===domain?[['v=spf1 a:'+host+' +all']]:dns.resolveTxt(name)}
 ]) assert.equal((await inspect(c,key,{...dns,...changes})).dnsReady,false);
 assert.equal((await homeChecks(c,{...dns,resolve6:async()=>{throw Error()}},[host]))[2].state,'unknown');
});
test('gateway read-only parser distinguishes private or shared upstreams and never treats silence as a block',()=>{
 assert.equal(addressClass('100.127.255.254'),'shared');
 assert.equal(addressClass('100.63.0.1'),'public');
 assert.equal(addressClass('192.168.1.1'),'private');
 assert.equal(decodeGateway(Buffer.from([0,128,0,0,0,0,0,0,100,64,2,1])).state,'shared');
 assert.deepEqual(decodeGateway(Buffer.from([0,128,0,0,0,0,0,0,93,184,216,36])),{state:'public',ip});
 for(const x of [[],[0,128],[0,129,0,0,0,0,0,0,93,184,216,36],[0,128,0,1,0,0,0,0,93,184,216,36]])
  assert.equal(decodeGateway(Buffer.from(x)).state,'unknown');
});
test('0.11 settings stay fixed, a new home profile cannot silently take over, DNS helper is preview only',async t=>{
 const dir=mkdtempSync(join(tmpdir(),'srebi-home-')),file=join(dir,'postroom.sqlite');
 const old=new DatabaseSync(file);
 old.exec("CREATE TABLE direct_routes(domain TEXT PRIMARY KEY,host TEXT,ip TEXT,selector TEXT,active INTEGER DEFAULT 0)");
 old.prepare('INSERT INTO direct_routes VALUES(?,?,?,?,1)').run('sender.test','mail.sender.test',ip,'fixture');old.close();
 const db=openStore(file);
 t.after(()=>{db.close();rmSync(dir,{force:true,recursive:true})});
 let time=Date.now();
 const send=engine({db,root:dir,dns,clock:()=>time});
 const owner='local-operator',handle=(action,p)=>send.handle(action,p,owner);
 const claim=d=>db.prepare('INSERT INTO domains VALUES(?,?,?)').bind(d,owner,time).run();
 await claim(domain);
 await assert.rejects(handle('plan',c),{code:403});
 await claim('sender.test');
 assert.equal((await handle('status',{domain:'sender.test'})).profile,'fixed');
 await assert.rejects(handle('gateway',{}),{code:400});
 const records=await handle('plan',c);
 await assert.rejects(handle('plan',{...c,profile:'fixed'}),{code:409});
 const cli=(args)=>spawnSync(process.execPath,['scripts/home-dns.mjs',...args],{encoding:'utf8',env:{PATH:process.env.PATH,POSTROOM_DATA:dir}});
 const preview=cli(['review',domain,previous,ip]);
 assert.equal(preview.status,0);assert.equal(preview.stdout,updateRequest(c,previous));
 assert.notEqual(cli(['apply',domain,previous,ip]).status,0);
 assert.notEqual(cli(['review',domain,previous,previous]).status,0);
 const txt=records.rr.filter(r=>r.type==='TXT');
 const h=engine({db,root:dir,dns:{...dns,resolveTxt:async n=>txt.filter(r=>r.name===n).map(r=>[r.value])},clock:()=>time});
 await h.handle('enable',opts,owner);
 assert.equal((await h.active()).includes(domain),true);
 assert.notEqual(cli(['review',domain,previous,ip]).status,0);
 await assert.rejects(h.handle('plan',{...c,ip:previous},owner),{code:409});
 time+=3600001;
 assert.deepEqual(await h.active(),['sender.test']);
 assert.equal((await h.handle('status',{domain},owner)).enabled,false);
});
test('DNS change request cannot change MX, delete a whole RRset or accept injected commands',()=>{
 assert.throws(()=>updateRequest(c,ip));
 assert.throws(()=>updateRequest(c,previous+'\nsend'));
 assert.throws(()=>updateRequest({...c,host:host+'\nsend'},previous));
 const data=updateRequest(c,previous);
 assert.doesNotMatch(data,/\bMX\b|TXT|NS |PTR|CNAME\s*$/);
 assert.ok(data.includes('prereq yxrrset '+host+'. IN A '+previous));
 assert.ok(data.includes('update delete '+host+'. IN A '+previous));
 assert.ok(data.includes('update add '+host+'. 60 IN A '+ip));
});

// Exercise the installed BIND parser over an ephemeral loopback TCP socket.
// No external resolver, TSIG credential or production server is contacted.
test('nsupdate emits an atomic guarded A-only DNS update on loopback',{skip:spawnSync('nsupdate',['-V']).status!==0},async t=>{
 const server=createServer();
 const result=new Promise((resolve,reject)=>server.once('connection',socket=>{
  let bytes=Buffer.alloc(0);
  socket.on('error',reject);
  socket.on('data',chunk=>{
   bytes=Buffer.concat([bytes,chunk]);
   if(bytes.length<2||bytes.length<bytes.readUInt16BE(0)+2)return;
   const raw=bytes.subarray(2);
   const answer=Buffer.alloc(14);
   answer.writeUInt16BE(12);answer.writeUInt16BE(raw.readUInt16BE(0),2);answer.writeUInt16BE(0xa800,4);
   socket.end(answer);
   resolve(raw);
  });
 }));
 server.listen(0,'127.0.0.1');await once(server,'listening');
 t.after(()=>server.close());
 const child=spawn('nsupdate',['-v'],{timeout:4500,stdio:['pipe','ignore','pipe']});
 const done=once(child,'close');
 let err='';child.stderr.on('data',d=>err+=d);
 child.stdin.end('server 127.0.0.1 '+server.address().port+'\nzone '+domain+'.\n'+updateRequest(c,previous));
 const [code]=await done;
 assert.equal(code,0,err);
 const raw=await result;
 assert.equal((raw.readUInt16BE(2)>>11)&15,5);
 assert.equal(raw.readUInt16BE(4),1);assert.equal(raw.readUInt16BE(6),3);assert.equal(raw.readUInt16BE(8),2);
 const last=ip=>Buffer.from(ip.split('.').map(Number));
 assert.ok(raw.includes(last(previous)));assert.ok(raw.includes(last(ip)));
});
