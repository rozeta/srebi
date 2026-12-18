import {createRequire} from 'node:module';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import assert from 'node:assert/strict';
import {devicePublic,gateCall} from '../selfhost/gate/client.mjs';
import {init,releaseVault} from '../selfhost/security/vault.mjs';
import {manualSPF} from '../selfhost/direct/temporary-spf.mjs';
// Operator test only. Miniflare, when already available, must come from a trusted local installation.
const {Miniflare,convertV4MiniflareOptions=options=>options}=createRequire(import.meta.url)(process.argv[2]||'miniflare');
const root=mkdtempSync(join(tmpdir(),'srebi-workerd-'));
const k=randomBytes(32);
init(root,()=>k);
const address='me@example.test',domain='example.test',host='gate.owner.workers.dev',ip='93.184.216.34',zone='a'.repeat(32);
let record,calls=[],redirect=false;
const mf=new Miniflare(convertV4MiniflareOptions({
 host:'127.0.0.1',port:0,cf:false,workers:[{name:'gate',modules:true,script:readFileSync('selfhost/gate/worker.mjs','utf8'),
 compatibilityDate:'2025-11-01',
 bindings:{ZONE:zone,DOMAIN:domain,HOST:host,DEVICE:devicePublic(root,address,true),DNS_TOKEN:'fake'},
 durableObjects:{LEASE:{className:'DNSLease',useSQLite:true}},
 outboundService:async req=>{
  const url=new URL(req.url);
  assert.equal(url.origin,'https://api.cloudflare.com');
  assert.equal(req.headers.get('authorization'),'Bearer fake');
  assert.ok(url.pathname.startsWith('/client/v4/zones/'+zone+'/dns_records'));
  calls.push(req.method);
  if(redirect)return Response.redirect('https://elsewhere.test/',302);
  let data;
  if(req.method==='GET'){
   data=url.searchParams.get('name')===domain?[{type:'TXT',name:domain,content:'"'+manualSPF(domain)+'"'}]:record?[record]:[];
  }else if(req.method==='POST'){
   assert.ok(!record);
   record=data={...await req.json(),id:'c'.repeat(32)};
  }else{
   assert.equal(req.method,'DELETE');assert.ok(url.pathname.endsWith('/'+record.id));
   data={id:record.id};record=null;
  }
  return Response.json({success:true,result:data});
 }
}]}));
try{
 const transport=async(host,path,method,headers,body)=>{
  const res=await mf.dispatchFetch('https://'+host+path,{method,headers:{...headers,'CF-Connecting-IP':ip},body});
  console.log('emulator',body.split('|')[3],res.status);
  return {status:res.status,body:await res.text()};
 };
 const nonce='d'.repeat(32),cfg={address,host,kind:'gate'};
 for(const op of ['check','open','close']){
  assert.equal(await gateCall(root,cfg,op,nonce,op==='open'?ip:'-',transport),ip);
  assert.equal(!!record,op==='open');
 }
 await assert.rejects(gateCall(root,cfg,'open',nonce,ip,transport));
 assert.equal(calls.filter(c=>c==='POST').length,1);assert.equal(calls.filter(c=>c==='DELETE').length,1);
 redirect=true;
 const before=calls.length;
 await assert.rejects(gateCall(root,cfg,'check','b'.repeat(32),'-',transport));
 assert.equal(calls.length,before+1);
 console.log('local workerd signed roundtrip, replay rejected, synthetic DNS',calls);
}finally{await mf.dispose();releaseVault(root);rmSync(root,{recursive:true,force:true})}
