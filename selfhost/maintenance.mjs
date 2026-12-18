// Read-only DNS diagnostics. No mail transactions, DNS writes or renewal.
import {X509Certificate} from 'node:crypto';
import {lstatSync,readFileSync} from 'node:fs';
import {addressOf,domainName} from '../core/mail-api.mjs';
import {keys} from './direct/mail.mjs';
import {resolver,norm} from './direct/dns.mjs';
import {manualSPF} from './direct/temporary-spf.mjs';
const day=86400000;
export function certificate(env=process.env,now=Date.now()){
 const file=env.POSTROOM_SMTP_CERT,host=env.POSTROOM_SMTP_HOST;
 if(!file&&!host)return {state:'off'};
 try{
  if(!file||!host||!lstatSync(file).isFile()||lstatSync(file).size>262144)throw Error();
  const cert=new X509Certificate(readFileSync(file));
  const days=Math.floor((Date.parse(cert.validTo)-now)/day);
  if(now<Date.parse(cert.validFrom)||!cert.checkHost(domainName(host))||!Number.isFinite(days))throw Error();
  return {state:days<0?'expired':days<30?'soon':'ok',days};
 }catch{return {state:'invalid'}}
}
const tag=(txt,key)=>txt.split(';').map(s=>s.trim()).filter(s=>s.split('=')[0].trim().toLowerCase()===key).map(s=>s.slice(s.indexOf('=')+1).trim());
async function lookup(fetch,valid){
 try{
  const r=await fetch();
  return r.length===0?'missing':valid(r)?'ok':'review';
 }catch(e){return ['ENODATA','ENOTFOUND'].includes(e.code)?'missing':'unknown'}
}
export async function inspectDNS({domain,cloud,spf,signer,dns=resolver}){
 domain=domainName(domain);
 const txt=async name=>(await dns.resolveTxt(name)).map(r=>r.join('').trim());
 const [mx,policy,dkim,dmarc]=await Promise.all([
  lookup(()=>dns.resolveMx(domain),rows=>rows.every(r=>norm(r.exchange)&&(!cloud||/^route[123]\.mx\.cloudflare\.net$/.test(norm(r.exchange))))&&
   (!cloud||new Set(rows.map(r=>norm(r.exchange))).size===3)),
  lookup(async()=>(await txt(domain)).filter(s=>/^v=spf1(?:\s|$)/i.test(s)),r=>r.length===1&&
    (spf?r[0]===manualSPF(domain):!/(?:^|\s)\+?all(?:\s|$)/i.test(r[0])&&(!cloud||/(?:^|\s)\+?include:_spf\.mx\.cloudflare\.net(?:\s|$)/i.test(r[0])))),
  signer?lookup(()=>txt(signer.selector+'._domainkey.'+domain),r=>{
   if(r.length!==1||!/^v=DKIM1\s*;/i.test(r[0]))return false;
   const p=tag(r[0],'p'),k=tag(r[0],'k');
   return p.length===1&&p[0].replace(/\s/g,'')===signer.publicData&&(!k.length||k.length===1&&/^rsa$/i.test(k[0]));
  }):'no-key',
  lookup(async()=>(await txt('_dmarc.'+domain)).filter(s=>/^v=DMARC1\s*;/i.test(s)),r=>{
   const p=tag(r[0],'p');
   return r.length===1&&p.length===1&&/^(none|quarantine|reject)$/i.test(p[0]);
  })
 ]);
 return {mx,spf:policy,dkim,dmarc};
}
export function maintenance({db,root,primary,dns=resolver,clock=Date.now,env=process.env,readSigner=keys}){
 const sql=(q,...args)=>db.prepare(q).bind(...args);
 const accounts=async()=> (await sql("SELECT m.address,d.domain, m.created||':'||d.created AS identity,s.mode FROM mailboxes m "+
  "JOIN domains d ON d.owner=m.owner AND d.domain=substr(m.address,instr(m.address,'@')+1) "+
  "LEFT JOIN manual_senders s ON s.address=m.address AND s.owner=m.owner WHERE m.owner='local-operator' ORDER BY m.address").all()).results;
 const get=a=>sql('SELECT * FROM maintenance WHERE address=? AND identity=?',a.address,a.identity).firstSync();
 const busy=new Set();
 async function status(){
  const mailboxes=(await accounts()).map(a=>{
   const row=get(a);
   return {address:a.address,enabled:!!row?.enabled,checked:row?.checked||0,report:row?JSON.parse(row.report):null};
  });
  const cleanup=sql('SELECT count(*) AS n FROM manual_spf_cleanup WHERE created<?',clock()-900000).firstSync().n;
  return {mailboxes,certificate:certificate(env,clock()),cleanup};
 }
 async function run(input,scheduled=false){
  const {action,address,approved}=input||{};
  if(!['enable','check','disable'].includes(action)||approved!==true||typeof address!=='string'||addressOf(address)!==address)throw Error('approval');
  if(action==='disable'){
   await sql('UPDATE maintenance SET enabled=0 WHERE address=?',address).run();
   return;
  }
  const a=(await accounts()).find(x=>x.address===address);
  if(!a||busy.has(address))throw Error('mailbox');
  const last=get(a),now=clock();
  if(scheduled&&(!last?.enabled||now-last.checked<day))return;
  if(last&&now-last.checked<60000){
   if(action==='enable')await sql('UPDATE maintenance SET enabled=1 WHERE address=? AND identity=?',address,a.identity).run();
   else throw Error('cooldown');
   return;
  }
  busy.add(address);
  try{
   // Reserve the interval before contacting a resolver, including on timeout.
   const result=await sql('INSERT OR REPLACE INTO maintenance(address,identity,enabled,checked,report) VALUES(?,?,?,?,?)',
    address,a.identity,Number(action==='enable'||!!last?.enabled),now,'null').run();
   if(!result.meta.changes)throw Error();
   const signer=await readSigner(root,a.domain).catch(()=>null);
   const report=await inspectDNS({domain:a.domain,cloud:primary?.split('@')[1]===a.domain,spf:a.mode==='spf',signer,dns});
   await sql('UPDATE maintenance SET report=? WHERE address=? AND identity=? AND checked=?',JSON.stringify(report),address,a.identity,now).run();
  }finally{busy.delete(address)}
 }
 async function tick(){
  for(const a of await accounts()){
   const last=get(a);
   if(last?.enabled&&clock()-last.checked>=day)await run({action:'check',address:a.address,approved:true},true);
  }
 }
 return {status,tick,update:input=>run(input)};
}
