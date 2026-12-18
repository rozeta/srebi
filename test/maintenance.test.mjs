import test from 'node:test';
import assert from 'node:assert/strict';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {mkdtempSync,rmSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {openStore} from '../selfhost/store.mjs';
import {inspectDNS,maintenance,certificate} from '../selfhost/maintenance.mjs';
import {recordPart,verifyFiles,backupState,maintenancePanel,warning} from '../public/desk/maintenance.js';
const domain='example.org',address='owner@'+domain,signer={selector:'pr01',publicData:'abc'};
function fixture(){
 let calls=0;
 const dns={async resolveTxt(q){
  calls++;
  if(q.startsWith('_dmarc.'))return [['v=DMARC1; p=none']];
  if(q.startsWith('pr01._domainkey.'))return [['v=DKIM1; k=rsa; p=a','bc']];
  return [['v=spf1 include:_spf.mx.cloudflare.net ~all']];
 },async resolveMx(){
  calls++;
  return [1,2,3].map(i=>({exchange:'route'+i+'.mx.cloudflare.net.'}));
 }};
 return {dns,count:()=>calls};
}
test('DNS health reports distinct states without returning raw DNS data',async()=>{
 const {dns}=fixture();
 const check=opts=>inspectDNS({domain,signer,dns,cloud:true,...opts});
 assert.deepEqual(await check(),{mx:'ok',spf:'ok',dkim:'ok',dmarc:'ok'});
 assert.equal((await check({spf:true})).spf,'review');
 assert.equal((await check({signer:null})).dkim,'no-key');
 dns.resolveMx=async()=>[{exchange:'route1.mx.cloudflare.net.attacker.test'}];
 dns.resolveTxt=async q=>{
  if(q===domain)return [['v=spf1 -all'],['v=spf1 +all']];
  if(q.startsWith('_dmarc'))throw Object.assign(Error('sensitive'),{code:'ENODATA'});
  throw Error('sensitive');
 };
 assert.deepEqual(await check(),{mx:'review',spf:'review',dkim:'unknown',dmarc:'missing'});
 dns.resolveTxt=async()=>[['v=DKIM1; p=abc; p=wrong']];
 assert.equal((await check()).dkim,'review');
});
test('Scheduled DNS is off by default, requires ownership, throttles and stops on disable or reissue',async t=>{
 const db=openStore(':memory:');t.after(()=>db.close());
 const {dns,count}=fixture();let now=1700000000000;
 const m=maintenance({db,dns,clock:()=>now,env:{},primary:address,readSigner:async()=>signer});
 const sql=(q,...args)=>db.prepare(q).bind(...args).run();
 await sql("INSERT INTO mailboxes VALUES(?,'local-operator',1)",address);
 const enable={action:'enable',address,approved:true};
 await assert.rejects(m.update(enable));
 await sql("INSERT INTO domains VALUES(?,'local-operator',1)",domain);
 await assert.rejects(m.update({...enable,approved:false}));
 await assert.rejects(m.update({...enable,address:'other@example.org'}));
 await m.tick();assert.equal(count(),0);
 await m.update({...enable,action:'check'});
 await m.update(enable);assert.equal(count(),4);
 await assert.rejects(m.update({...enable,action:'check'}));
 const state=await m.status();
 assert.equal(state.mailboxes[0].enabled,true);
 assert.equal(state.mailboxes[0].report.mx,'ok');
 assert.match(maintenancePanel({maintenance:state,disk:{low:true}},String),/512 MiB 미만/);
 assert.match(warning({maintenance:state,recovery:{limit:100,used:95}}),/90%/);
 now+=86400001;await m.tick();await m.tick();assert.equal(count(),8);
 await m.update({...enable,action:'disable'});
 now+=86400001;await m.tick();assert.equal(count(),8);
 await m.update(enable);assert.equal(count(),12);
 await sql('UPDATE domains SET created=2');
 now+=86400001;await m.tick();assert.equal(count(),12);
 assert.equal((await m.status()).mailboxes[0].enabled,false);
});
test('Local certificate expiry, host mismatch and missing certificate are distinguished',t=>{
 const folder=mkdtempSync(join(tmpdir(),'srebi-cert-'));t.after(()=>rmSync(folder,{recursive:true,force:true}));
 const cert=join(folder,'cert.pem');
 execFileSync('openssl',['req','-new','-x509','-newkey','rsa:2048','-nodes','-days','3','-subj','/CN=mail.example.org','-keyout',join(folder,'key.pem'),'-out',cert],{stdio:'ignore'});
 const env={POSTROOM_SMTP_HOST:'mail.example.org',POSTROOM_SMTP_CERT:cert};
 assert.equal(certificate({}).state,'off');
 assert.equal(certificate(env).state,'soon');
 assert.equal(certificate(env,Date.now()+4*86400000).state,'expired');
 assert.equal(certificate({...env,POSTROOM_SMTP_HOST:'other.example.org'}).state,'invalid');
});
test('Check every encrypted backup part, including duplicates and same-length corruption',async t=>{
 const d=Object.getOwnPropertyDescriptor(globalThis,'localStorage');
 const data=new Map();
 Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{setItem:(k,v)=>data.set(k,v),getItem:k=>data.get(k)}});
 t.after(()=>{if(d)Object.defineProperty(globalThis,'localStorage',d);else delete globalThis.localStorage});
 const a=new Blob(['one']),b=new Blob(['two']);
 await recordPart(a,'test',0,2);
 await assert.rejects(verifyFiles([a]));
 await recordPart(b,'test',1,2);
 await assert.rejects(verifyFiles([a,a]));
 await assert.rejects(verifyFiles([a,new Blob(['tWo'])]));
 assert.equal(backupState().verified,undefined);
 await verifyFiles([b,a]);assert.ok(backupState().verified);
 await recordPart(a,'new',0,1);assert.equal(backupState().verified,undefined);
});
