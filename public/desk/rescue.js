// SREBI001 portable format. No imports, network calls or persistent state.
// This exact decoder also runs in the standalone recovery kit.
const utf=new TextEncoder(),decode=new TextDecoder('utf-8',{fatal:true});
const magic=utf.encode('SREBI001'),limit=46_000_000;
const check=ok=>{if(!ok)throw Error('백업 파일과 복구 코드를 확인하세요.')};
const idOK=s=>typeof s==='string'&&/^[a-z0-9_-]{1,128}$/i.test(s);
const baseFields=['id','created','folder','from','to','subject','body','messageId','replyTo','inReplyTo','deliveredTo'];
function project(m){
 const row=Object.fromEntries(baseFields.filter(k=>m[k]!=null).map(k=>[k,m[k]]));
 check(idOK(row.id)&&Number.isSafeInteger(row.created)&&Math.abs(row.created)<=8640000000000000&&
  ['inbox','sent','draft','quarantine'].includes(row.folder)&&typeof row.body==='string'&&row.body.length<=200000);
 for(const [k,v] of Object.entries(row))if(!['created','body'].includes(k))check(typeof v==='string'&&v.length<=1600&&!/[\r\n\0]/.test(v));
 let total=0;
 if(m.attachments!=null){
  check(Array.isArray(m.attachments)&&m.attachments.length<=10);
  row.attachments=m.attachments.map(({name,data})=>{
   check(typeof name==='string'&&name.length<=160&&typeof data==='string'&&data.length<=26666668&&data.length%4===0&&/^[a-zA-Z0-9+/]*={0,2}$/.test(data));
   const bytes=data.length*3/4-(data.endsWith('==')?2:data.endsWith('=')?1:0);
   check(bytes<=20000000&&(total+=bytes)<=25000000);
   return {name,data};
  });
 }
 return row;
}
export function preferences(p){
 if(p===null)return null;
 const v={};
 for(const k of ['read','starred','archived','snoozed','blocked']){
  const group=p[k];check(Array.isArray(group)&&group.length<=(k==='blocked'?500:10000));
  for(const a of group){
   if(k==='blocked')check(typeof a==='string'&&a.length<=253&&/^[a-z0-9.-]+$/.test(a)&&a.includes('.'));
   else if(k==='snoozed')check(Array.isArray(a)&&a.length===2&&idOK(a[0])&&Number.isSafeInteger(a[1])&&a[1]>=0&&a[1]<=8640000000000000);
   else check(idOK(a));
  }
  v[k]=group;
 }
 if([5,10,20,30].includes(p.delay))v.delay=p.delay;
 return v;
}
function u32(n){
 const out=new Uint8Array(4);new DataView(out.buffer).setUint32(0,n);return out;
}
async function archiveKey(code,header){
 const hex=code.trim().replace(/[\s-]/g,'');
 check(/^[a-f0-9]{64}$/i.test(hex));
 const seed=Uint8Array.from(hex.match(/../g),x=>parseInt(x,16));
 const material=await crypto.subtle.importKey('raw',seed,'HKDF',false,['deriveKey']);
 seed.fill(0);
 return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:header.slice(8),info:magic},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
function frame(header,i,size){
 const iv=new Uint8Array(12);iv.set(u32(i),8);
 return {name:'AES-GCM',iv,additionalData:new Uint8Array([...header,...u32(i),...u32(size)]),tagLength:128};
}
export async function* encodeBackup(code,letters,prefs=null,created=Date.now()){
 const header=new Uint8Array([...magic,...crypto.getRandomValues(new Uint8Array(32))]);
 const key=await archiveKey(code,header);
 let i=0,attachments=0;
 async function* write(payload){
  const raw=utf.encode(JSON.stringify(payload)),size=raw.length+16;
  check(size<=limit);
  const data=await crypto.subtle.encrypt(frame(header,i++,size),key,raw);
  yield u32(size);yield new Uint8Array(data);
 }
 yield header;
 yield* write({kind:'settings',created,prefs:preferences(prefs)});
 const seen=new Set();
 for(const row of letters){
  const m=project(row);check(!seen.has(m.id)&&seen.size<10000);seen.add(m.id);
  attachments+=m.attachments?.length||0;
  yield* write({kind:'letter',m});
 }
 yield* write({kind:'end',count:seen.size,attachments});
}
// A consumer must not publish provisional results before the authenticated
// end marker. A second pass can process one letter at a time.
export async function readBackup(blob,code,onLetter=()=>{}){
 let pos=0,i=0,attachments=0;
 async function take(n){
  check(pos+n<=blob.size);
  const part=new Uint8Array(await blob.slice(pos,pos+n).arrayBuffer());pos+=n;check(part.length===n);return part;
 }
 const header=await take(40);
 check(magic.every((x,j)=>header[j]===x));
 const key=await archiveKey(code,header);
 async function read(){
  const size=new DataView((await take(4)).buffer).getUint32(0);
  check(size>=16&&size<=limit);
  const raw=await crypto.subtle.decrypt(frame(header,i++,size),key,await take(size));
  return JSON.parse(decode.decode(raw));
 }
 const first=await read(),seen=new Set();
 check(first.kind==='settings'&&Number.isSafeInteger(first.created));
 const prefs=preferences(first.prefs);
 for(;;){
  const row=await read();
  if(row.kind==='end'){
   check(pos===blob.size&&row.count===seen.size&&row.attachments===attachments);
   return {created:first.created,count:seen.size,attachments,prefs};
  }
  check(row.kind==='letter'&&seen.size<10000);
  const m=project(row.m);check(!seen.has(m.id));seen.add(m.id);
  attachments+=m.attachments?.length||0;
  await onLetter(m,seen.size);
 }
}
function base64(s){
 const b=utf.encode(s);
 if(b.toBase64)return b.toBase64();
 let out='';for(let i=0;i<b.length;i+=8192)out+=String.fromCharCode(...b.subarray(i,i+8192));
 return btoa(out);
}
function folded(s){return s.replace(/.{1,76}/g,'$&\r\n').trimEnd()}
function words(s){
 let line='',out=[];
 for(const c of s){
  if(utf.encode(line+c).length>42){out.push(line);line=''}
  line+=c;
 }
 if(line)out.push(line);
 return out.map(x=>'=?UTF-8?B?'+base64(x)+'?=').join('\r\n ');
}
function addr(s){
 return /^[a-z0-9+._-]{1,64}@[a-z0-9.-]{1,253}$/i.test(s)?s:words(s||'unknown')+' <unknown@invalid.invalid>';
}
// Reconstructed text MIME only. Never assert authentication or original headers.
export function toEML(m){
 const boundary='srebi-'+crypto.randomUUID(),lines=[
  'From: '+addr(m.from),'To: '+addr(m.to),'Date: '+new Date(m.created).toUTCString(),
  'Subject: '+words(m.subject||''),'X-Srebi-Recovered: unverified','MIME-Version: 1.0',
  'Content-Type: multipart/mixed; boundary="'+boundary+'"','','--'+boundary,
  'Content-Type: text/plain; charset=utf-8','Content-Transfer-Encoding: base64','',folded(base64(m.body))
 ];
 for(const {name,data} of m.attachments||[]){
  const safe=name.replace(/[\x00-\x1f\x7f/\\:\u202a-\u202e\u2066-\u2069]/g,'_').replace(/^\.+/,'_')||'file';
  const encoded=Array.from(utf.encode(safe),b=>'%'+b.toString(16).padStart(2,'0')).join('').match(/.{1,60}/g);
  lines.push('--'+boundary,'Content-Type: application/octet-stream','Content-Transfer-Encoding: base64',
   'Content-Disposition: attachment;',
   encoded.map((s,j)=>' filename*'+j+'*='+(j?'':"UTF-8''")+s).join(';\r\n '),'',folded(data));
 }
 lines.push('--'+boundary+'--','');
 return lines.join('\r\n');
}
