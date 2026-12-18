// Deliberately standalone. No email binding, arbitrary record API or mail content.
// Run under a separate operator. Never put the DNS credential in a client.
const ensure=value=>{if(!value)throw Error('denied')};
const hex=s=>typeof s==='string'&&/^[0-9a-f]{32}$/.test(s);
const reply=(result,status=200)=>Response.json(result,{status,headers:{'Cache-Control':'no-store'}});
const unavailable=()=>reply({error:'unavailable'},503);
function public4(ip){
 if(typeof ip!=='string'||!/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(ip))return false;
 const parts=ip.split('.').map(Number),[a,b,c]=parts;
 return parts.every(n=>n<256)&&a>0&&a<224&&![10,127].includes(a)&&
  !(a===100&&b>=64&&b<=127||a===169&&b===254||a===172&&b>=16&&b<=31||
    a===192&&(b===168||b===0&&[0,2].includes(c)||b===88&&c===99)||
    a===198&&(b===18||b===19||b===51&&c===100)||a===203&&b===0&&c===113);
}
const from64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const random=()=>crypto.randomUUID().replaceAll('-','');
export async function authenticate(req,env,now=Date.now()){
 const u=new URL(req.url),ip=req.headers.get('CF-Connecting-IP');
 ensure(req.method==='POST'&&u.protocol==='https:'&&u.host===env.HOST&&u.pathname==='/v1'&&!u.search);
 ensure(!req.headers.has('origin')&&!req.headers.has('cf-worker')&&!req.headers.has('cf-connecting-ipv6'));
 ensure(req.headers.get('content-type')==='text/plain'&&/^[1-9]\d{1,2}$/.test(req.headers.get('content-length')||''));
 ensure(public4(ip)&&hex(env.ZONE)&&/^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/.test(env.DOMAIN)&&env.DOMAIN.length<=200);
 const raw=await req.text(),sig=req.headers.get('x-srebi-signature');
 const [version,host,domain,op,nonce,stamp,expected,...rest]=raw.split('|');
 ensure(version==='srebi-1'&&host===env.HOST&&domain===env.DOMAIN&&!rest.length&&hex(nonce));
 ensure(['check','open','close'].includes(op)&&/^\d{13}$/.test(stamp)&&Math.abs(now-Number(stamp))<45000);
 ensure(op==='open'?expected===ip:expected==='-');
 ensure(typeof sig==='string'&&sig.length===88);
 const key=await crypto.subtle.importKey('spki',from64(env.DEVICE),'Ed25519',false,['verify']);
 ensure(await crypto.subtle.verify('Ed25519',key,from64(sig),new TextEncoder().encode(raw)));
 return {op,nonce,ip,ts:Number(stamp)};
}
export default {
 async fetch(req,env){
  let cmd;
  try{cmd=await authenticate(req,env)}catch{return reply({error:'denied'},403)}
  try{
   const gate=env.LEASE.get(env.LEASE.idFromName('single-zone'));
   return await gate.fetch('https://internal/v1',{method:'POST',body:JSON.stringify(cmd)});
  }catch{return unavailable()}
 }
};
// A single object serializes opens, replays, releases and expiry. The durable
// intent + alarm precede even the first possible side effect at the provider.
export class DNSLease {
 constructor(ctx,env){this.db=ctx.storage;this.env=env;this.tail=Promise.resolve()}
 run(fn){const job=this.tail.then(fn);this.tail=job.catch(()=>{});return job}
 async api(method,suffix='',body){
  const {ZONE,DNS_TOKEN}=this.env;
  ensure(hex(ZONE)&&DNS_TOKEN&&(['GET','POST','DELETE'].includes(method)));
  const res=await fetch('https://api.cloudflare.com/client/v4/zones/'+ZONE+'/dns_records'+suffix,
   {method,redirect:'manual',headers:{Authorization:'Bearer '+DNS_TOKEN,'Content-Type':'application/json'},
    signal:AbortSignal.timeout(8000),...(body?{body:JSON.stringify(body)}:{})});
  ensure(res.ok);
  const data=await res.json();
  ensure(data.success===true&&data.result&&!(data.result_info?.total_pages>1));
  return data.result;
 }
 name(nonce){ensure(hex(nonce));return 'srb'+nonce+'._srebi-spf.'+this.env.DOMAIN}
 record(r){return {type:'A',name:this.name(r.nonce),content:r.ip,ttl:60,proxied:false,comment:'Srebi lease '+r.marker}}
 matches(v,r){return hex(v.id)&&(!r.id||v.id===r.id)&&Object.entries(this.record(r)).every(([k,value])=>v[k]===value)}
 async policy(){
  const d=this.env.DOMAIN;
  const records=await this.api('GET','?per_page=100&name='+d);
  const policies=records.filter(x=>x.type==='TXT'&&x.name===d).map(x=>x.content.replace(/^"([^"]*)"$/,'$1')).filter(x=>/^v=spf1(?:\s|$)/i.test(x));
  ensure(policies.length===1&&policies[0]==='v=spf1 include:_spf.mx.cloudflare.net a:%{l1+}._srebi-spf.'+d+' ~all');
  for(const key of ['name.endswith=.', 'name=']){
   const entries=await this.api('GET','?per_page=100&'+key+'_srebi-spf.'+d);
   ensure(Array.isArray(entries)&&!entries.length);
  }
 }
 async release(r,now){
  ensure(r.zone===this.env.ZONE&&r.domain===this.env.DOMAIN&&hex(r.marker)&&public4(r.ip));
  const rows=await this.api('GET','?name='+this.name(r.nonce));
  ensure(Array.isArray(rows)&&rows.length<=1);
  if(rows.length){
   ensure(this.matches(rows[0],r));
   const removed=await this.api('DELETE','/'+rows[0].id);
   ensure(removed.id===rows[0].id);
  }else ensure(now>=r.expires); // A delayed create must not escape the journal.
  await this.db.delete('lease');
  await this.db.deleteAlarm();
 }
 async handle({op,nonce,ip,ts},now=Date.now()){
  ensure(hex(nonce)&&public4(ip)&&Number.isSafeInteger(ts)&&Math.abs(ts-now)<45000);
  const current=await this.db.get('lease');
  const ok=()=>reply({ok:true,op,ip,nonce,domain:this.env.DOMAIN});
  if(op==='close'){
   if(current){ensure(current.nonce===nonce);await this.release(current,now)}
   return ok();
  }
  if(current)return reply({error:'pending'},409);
  if(op==='check'){await this.policy();return ok()}
  ensure(op==='open');
  const recent=((await this.db.get('recent'))||[]).filter(item=>item.at>now-86400000);
  ensure(!recent.some(item=>item.nonce===nonce)&&recent.length<50&&recent.filter(x=>x.at>now-60000).length<5);
  await this.policy();
  const r={nonce,ip,zone:this.env.ZONE,domain:this.env.DOMAIN,marker:random(),expires:now+300000};
  await this.db.setAlarm(r.expires);
  await this.db.put({lease:r,recent:[...recent,{at:now,nonce}]});
  const created=await this.api('POST','',this.record(r));
  ensure(this.matches(created,r));
  await this.db.put('lease',{...r,id:created.id});
  return ok();
 }
 async fetch(req){
  try{const cmd=await req.json();return await this.run(()=>this.handle(cmd))}catch{return unavailable()}
 }
 alarm(){
  return this.run(async()=>{
   const r=await this.db.get('lease');
   if(!r)return;
   const now=Date.now();
   if(now<r.expires)return this.db.setAlarm(r.expires);
   await this.db.setAlarm(now+300000);
   try{await this.release(r,now)}
   catch{console.warn('Srebi DNS cleanup pending. Check permission and record identity.')}
  });
 }
}
