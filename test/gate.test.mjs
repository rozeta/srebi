import assert from 'node:assert/strict';
import test from 'node:test';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomBytes} from 'node:crypto';
import {init,releaseVault} from '../selfhost/security/vault.mjs';
import {authenticate,DNSLease} from '../selfhost/gate/worker.mjs';
import {devicePublic,gateCall,validGate} from '../selfhost/gate/client.mjs';
import {saveCredential,spfKind,manualSPF,withAuthorization} from '../selfhost/direct/temporary-spf.mjs';

const ip='93.184.216.34',domain='example.test',address='alice@'+domain,host='srebi.alice.workers.dev';
const cfg={kind:'gate',address,host},nonce='a'.repeat(32);
function fixture(t){
 const root=mkdtempSync(join(tmpdir(),'srebi-gate-'));
 const master=randomBytes(32);init(root,()=>master);
 t.after(()=>{releaseVault(root);rmSync(root,{recursive:true,force:true})});
 const env={HOST:host,ZONE:'b'.repeat(32),DOMAIN:domain,DEVICE:devicePublic(root,address,true)};
 const data=new Map();
 const storage={get:k=>data.get(k),delete:k=>data.delete(k),put:(k,v)=>typeof k==='string'?data.set(k,v):Object.entries(k).forEach(([a,b])=>data.set(a,b)),
  setAlarm:n=>data.set('alarm',n),deleteAlarm:()=>data.delete('alarm')};
 let rr;const requests=[];
 const instance=()=>{
  const gate=new DNSLease({storage},env);
  gate.api=async(method,suffix,record)=>{
   if(method==='GET'){
    const params=new URLSearchParams(suffix);
    if(params.get('name')===domain)return [{name:domain,type:'TXT',content:manualSPF(domain)}];
    return rr?[rr]:[];
   }
   if(method==='POST'){
    assert.equal(record.type,'A');assert.equal(record.ttl,60);assert.equal(record.proxied,false);
    assert.match(record.name,/^srb[0-9a-f]{32}\._srebi-spf\.example\.test$/);
    assert.equal(data.get('lease').nonce,record.name.slice(3,35));assert.ok(data.get('alarm'));
    rr={...record,id:'c'.repeat(32)};
    if(data.get('late'))throw Error('lost response');
    return rr;
   }
   assert.equal(method,'DELETE');assert.equal(suffix,'/'+rr.id);
   const {id}=rr;rr=undefined;return {id};
  };
  return gate;
 };
 const gate=instance();
 const transport=async(h,path,method,headers,body)=>{
  const req=()=>new Request('https://'+h+path,{method,headers:{...headers,'CF-Connecting-IP':ip},body});
  requests.push(req);
  const cmd=await authenticate(req(),env);
  const result=await gate.run(()=>gate.handle(cmd));
  return {status:result.status,body:await result.text()};
 };
 saveCredential(root,cfg);
 const call=(op,n=nonce)=>gateCall(root,cfg,op,n,op==='open'?ip:'-',transport);
 const dns={resolve4:async name=>rr?.name===name?[ip]:[],resolve6:async()=>[],resolveCname:async()=>[]};
 return {call,root,data,gate,instance,transport,env,requests,dns,rr:()=>rr};
}
test('gate credentials authorize only an exact signed lease, never an arbitrary record or IP',async t=>{
 const f=fixture(t);
 assert.equal(spfKind(f.root,address),'gate');
 assert.throws(()=>saveCredential(f.root,{...cfg,token:'disallowed'}));
 for(const h of ['localhost','x.y.workers.dev:80','foo.bar.workers.dev.evil.org','a@foo.bar.workers.dev'])assert.equal(validGate(h),false);
 assert.equal(await f.call('check'),ip);assert.equal(f.rr(),undefined);
 const req=f.requests[0];
 await assert.rejects(authenticate(req(),f.env,Date.now()+60000));
 for(const [k,v] of [['x-srebi-signature','bad'],['CF-Connecting-IP','10.1.2.3'],['cf-worker','other.test'],['Origin','https://other.test']]){
  const r=req();r.headers.set(k,v);await assert.rejects(authenticate(r,f.env));
 }
 await assert.rejects(gateCall(f.root,cfg,'open',nonce,'93.184.216.35',f.transport));
 assert.equal(await f.call('open'),ip);
 await assert.rejects(f.call('close','e'.repeat(32)));
 assert.ok(f.rr());await f.call('close');assert.equal(f.rr(),undefined);
 await assert.rejects(f.call('open'));assert.equal(f.rr(),undefined);
});
test('gate recovers after an ambiguous POST and refuses to delete edited records',async t=>{
 const f=fixture(t);
 f.data.set('late',true);await assert.rejects(f.call('open'));
 const r=f.data.get('lease');r.expires=Date.now()-1;
 const note=f.rr().comment;f.rr().comment='unrelated';
 await assert.rejects(f.instance().release(r,Date.now()));assert.ok(f.rr());
 f.rr().comment=note;
 await f.instance().alarm();assert.equal(f.rr(),undefined);assert.equal(f.data.has('lease'),false);
});
test('restricted SPF path signs a request and releases exactly once on success or failure',async t=>{
 const f=fixture(t),options={...f,first:async()=>null,source:ip,clock:Date.now,address,until:Date.now()+90000};
 for(const state of ['accepted','failed']){
  const out=await withAuthorization(options,async envelope=>{
   assert.equal(f.rr().name,envelope.split(/[+@]/)[1]+'._srebi-spf.'+domain);return {state};
  });
  assert.deepEqual(out,{state});assert.equal(f.rr(),undefined);
 }
 assert.equal(f.requests.length,4);
});
test('concurrent requests cannot open a second gate lease',async t=>{
 const f=fixture(t);
 const results=await Promise.allSettled([f.call('open'),f.call('open','d'.repeat(32))]);
 assert.equal(results.filter(r=>r.status==='fulfilled').length,1);
 assert.equal(f.data.get('recent').length,1);
});
