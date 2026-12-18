// An authorization is scoped by the envelope's random suffix AND the observed IPv4.
// DNS TTL limits positive caching, not record lifetime. Journal before the write.
import {rmSync} from 'node:fs';
import {randomBytes,createHash} from 'node:crypto';
import {basename,join} from 'node:path';
import {setTimeout as wait} from 'node:timers/promises';
import {atomic,vault,secret,protect} from '../security/vault.mjs';
import {addressOf} from '../../core/mail-api.mjs';
import {internet4} from './ip.mjs';
import {resolver} from './dns.mjs';
import {gateCall,validGate,devicePublic,https4} from '../gate/client.mjs';

export const originalSPF='v=spf1 include:_spf.mx.cloudflare.net ~all';
export const manualSPF=d=>'v=spf1 include:_spf.mx.cloudflare.net a:%{l1+}._srebi-spf.'+d+' ~all';
const check=(ok,code='spf')=>{if(!ok)throw Error(code)};
const hex=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x);
const random=()=>randomBytes(16).toString('hex');
const path=(root,address)=>join(root,'dns-'+createHash('sha256').update(address).digest('hex')+'.sealed');
function validate(cfg,expected){
 const {address,token,zone}=cfg;
 check(address===expected&&addressOf(address)===address);
 if(cfg.kind==='gate')check(validGate(cfg.host)&&Object.keys(cfg).sort().join(',')==='address,host,kind');
 else check(cfg.kind===undefined&&hex(zone)&&typeof token==='string'&&/^[a-zA-Z0-9_-]{20,250}$/.test(token));
 const [user,domain]=address.split('@');
 check(!user.includes('+')&&user.length<=28&&domain.length<=200&&address.length+36<=254);
}
export function saveCredential(root,cfg){
 validate(cfg,cfg.address);
 if(cfg.kind==='gate')devicePublic(root,cfg.address);
 const file=path(root,cfg.address),body=JSON.stringify(cfg);
 check(vault(root));
 atomic(file,protect(root,file,Buffer.from(body)),bytes=>check(vault(root).open('file:'+basename(file),bytes.toString()).toString()===body));
}
export function removeCredential(root,address){
 check(addressOf(address)===address);
 rmSync(path(root,address),{force:true});
}
function credential(root,address){
 check(vault(root));
 const cfg=JSON.parse(secret(root,path(root,address)));
 validate(cfg,address);
 return cfg;
}
export function spfAvailable(root,address){
 return !!spfKind(root,address);
}
export function spfKind(root,address){
 try{
  const cfg=credential(root,address);
  if(cfg.kind==='gate'){devicePublic(root,address);return 'gate'}
  return 'zone';
 }catch{return ''}
}
// Corroboration only. HTTPS can leave through a different address than SMTP.
// Never use this as a substitute for an authenticated SMTP observation.
export async function observeSPF(root,address,transport=https4){
 const cfg=credential(root,address);
 if(cfg.kind==='gate')return gateCall(root,cfg,'check',undefined,'-',transport);
 const r=await transport('www.cloudflare.com','/cdn-cgi/trace');
 check(r.status===200&&typeof r.body==='string'&&r.body.length<=4096);
 const entries=r.body.split(/\r?\n/).filter(line=>line.startsWith('ip='));
 check(entries.length===1&&internet4(entries[0].slice(3)));
 return entries[0].slice(3);
}
export function dnsAPI(cfg,request=fetch){
 validate(cfg,cfg.address);
 check(!cfg.kind);
 return async(method,suffix='',payload)=>{
  check(/^(?:\?[^\s]*|\/[a-f0-9]{32})?$/.test(suffix));
  const url='https://api.cloudflare.com/client/v4/zones/'+cfg.zone+'/dns_records'+suffix;
  const response=await request(url,{method,redirect:'error',signal:AbortSignal.timeout(10000),
   headers:{Authorization:'Bearer '+cfg.token,'Content-Type':'application/json'},
   ...(payload?{body:JSON.stringify(payload)}:{})});
  check(response.ok,'dns-'+response.status);
  const data=await response.json();
  check(data.success===true&&data.result&&!(data.result_info?.total_pages>1),'dns-result');
  return data.result;
 };
}
const query=(key,value)=>'?per_page=100&'+key+'='+encodeURIComponent(value);
const tag=r=>'Srebi SPF '+r.marker;
const match=(a,r)=>hex(a.id)&&a.name===r.name&&a.type==='A'&&a.content===r.ip&&a.proxied===false&&a.ttl===60&&a.comment===tag(r);
export async function releaseRecord({call,exec},r){
 check(hex(r.marker)&&internet4(r.ip)&&/^srb[a-f0-9]{32}$/.test(r.name.split('.')[0])&&r.name.slice(35)==='._srebi-spf.'+r.domain);
 const found=await call('GET',query('name',r.name));
 check(Array.isArray(found)&&found.length<=1,'collision');
 if(r.id)check(found.length===1&&found[0].id===r.id,'not-visible');
 if(found.length){
  check(match(found[0],r),'collision');
  const result=await call('DELETE','/'+found[0].id);
  check(result.id===found[0].id,'delete');
 }
 await exec('DELETE FROM manual_spf_cleanup WHERE name=? AND marker=?',r.name,r.marker);
}
// Recovery is limited to the exact records this installation created. No
// SMTP work, root policy edits or callbacks to an address taken from a mail.
export async function recoverRecord({root,first,exec,clock,request}){
 const pending=await first('SELECT * FROM manual_spf_cleanup WHERE created<? ORDER BY created LIMIT 1',clock()-600000);
 if(!pending)return false;
 const {address,domain}=pending;
 check(address.split('@')[1]===domain);
 const call=dnsAPI(credential(root,address),request);
 await releaseRecord({call,exec},pending);
 return true;
}
async function lookup(dns,kind,name){
 try{return await dns[kind](name)}catch(e){if(['ENOTFOUND','ENODATA'].includes(e.code))return [];throw e}
}
export async function checkNamespace(call,dns,domain){
 const suffix='_srebi-spf.'+domain;
 const existing=await call('GET',query('name.endswith','.'+suffix));
 const base=await call('GET',query('name',suffix));
 check(Array.isArray(existing)&&!existing.length&&Array.isArray(base)&&!base.length,'namespace');
 await checkWildcard(dns,domain);
}
export async function checkWildcard(dns,domain){
 const suffix='_srebi-spf.'+domain;
 // A separate random name avoids negatively caching the real one.
 const probe='srb'+random()+'.'+suffix;
 for(const kind of ['resolve4','resolve6','resolveCname'])
  check(!(await lookup(dns,kind,probe)).length,'wildcard');
}
export function currentSPF(records,domain){
 const items=records.filter(r=>r.name===domain&&r.type==='TXT').map(r=>({...r,value:r.content.replace(/^"([^"]*)"$/,'$1')}))
  .filter(r=>/^v=spf1(?:\s|$)/i.test(r.value));
 check(items.length===1&&hex(items[0].id)&&[originalSPF,manualSPF(domain)].includes(items[0].value),'policy');
 return items[0];
}
async function published(dns,name,source,clock,until,send){
 if(dns===resolver)await wait(1800);
 for(let i=0;i<6&&clock()<until;i++){
  const ips=await lookup(dns,'resolve4',name);
  if(ips.length){
   check(ips.length===1&&ips[0]===source&&!(await lookup(dns,'resolve6',name)).length&&!(await lookup(dns,'resolveCname',name)).length,'changed');
   check(clock()<until);
   return send();
  }
  await wait(1200);
 }
 throw Error('unpublished');
}
export async function withAuthorization({root,first,exec,dns,clock,source,address,until,request,transport=https4},send){
 const [user,domain]=address.split('@'),cfg=credential(root,address);
 check(internet4(source)&&clock()<until);
 check(!await first('SELECT 1 FROM manual_spf_cleanup WHERE domain=?',domain),'cleanup');
 if(cfg.kind==='gate'){
  await checkWildcard(dns,domain);
  const nonce=random(),key='srb'+nonce,name=key+'._srebi-spf.'+domain;
  check(clock()<until);
  let outcome;
  try{
   await gateCall(root,cfg,'open',nonce,source,transport);
   outcome=await published(dns,name,source,clock,until,()=>send(user+'+'+key+'@'+domain));
  }finally{
   // The remote durable journal also survives an app or network failure.
   try{await gateCall(root,cfg,'close',nonce,'-',transport)}
   catch{return {...(outcome||{state:'blocked',stage:'manual-spf'}),cleanupFailed:true}}
  }
  return outcome;
 }
 const call=dnsAPI(cfg,request);
 check(currentSPF(await call('GET',query('name',domain)),domain).value===manualSPF(domain),'policy');
 await checkNamespace(call,dns,domain);
 const key='srb'+random(),name=key+'._srebi-spf.'+domain;
 const r={name,domain,address,ip:source,marker:random()};
 check(clock()<until);
 await exec('INSERT INTO manual_spf_cleanup(name,domain,address,ip,marker,created) VALUES(?,?,?,?,?,?)',name,domain,address,source,r.marker,clock());
 let outcome,created=false;
 try{
  const record=await call('POST','',{type:'A',name,content:source,ttl:60,proxied:false,comment:tag(r)});
  check(match(record,r),'created');
  r.id=record.id;created=true;
  outcome=await published(dns,name,source,clock,until,()=>send(user+'+'+key+'@'+domain));
  check(outcome,'unpublished');
 }finally{
  // A timed out POST can commit late. Keep its marker until explicit recovery.
  if(!created)return {state:'blocked',stage:'manual-spf',cleanupFailed:true};
  try{await releaseRecord({call,exec},r)}
  catch{return {...(outcome||{state:'blocked',stage:'manual-spf'}),cleanupFailed:true}}
 }
 return outcome;
}
