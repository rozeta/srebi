// A deliberately narrow RFC 6376 profile. No message-provided auth results,
// network key URLs, partial bodies or organizational-domain guessing.
import {createHash,createPublicKey,verify} from 'node:crypto';
import {Resolver} from 'node:dns/promises';

const dns=new Resolver({timeout:1800,tries:1});
const label=/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;
const compact=s=>s.replace(/[ \t\r\n]/g,'');
const valid=x=>{if(!x)throw Error('Unsupported signature')};
function tags(s){
 const out=Object.create(null);
 valid(s.length<=16384&&!/[^\x20-\x7e\t\r\n]/.test(s));
 const fields=s.replace(/\r\n/g,'').trim().replace(/;$/,'').split(';');
 for(const f of fields){
  const pair=/^\s*([a-zA-Z][a-zA-Z0-9_]*)\s*=(.*)$/.exec(f);
  valid(pair&&!(pair[1] in out));
  out[pair[1]]=pair[2].trim();
 }
 return out;
}
function bytes(s){
 const b=compact(s);
 valid(b.length<=2048&&/^[A-Za-z0-9+/]+={0,2}$/.test(b));
 const decoded=Buffer.from(b,'base64');
 valid(decoded.toString('base64')===b);
 return decoded;
}
function canonHeader(s,mode){
 if(mode==='simple')return s;
 const pos=s.indexOf(':');
 return s.slice(0,pos).toLowerCase()+':'+s.slice(pos+1).replace(/\r\n/g,'').replace(/[ \t]+/g,' ').replace(/^ | $/g,'');
}
// SMTP already enforces CRLF and line limits. Preserve all other octets,
// including 8-bit UTF-8. Process in chunks without a large array of lines.
export function bodyHash(body,mode){
 const h=createHash('sha256');
 let start=0,empty=0,nonempty=false,chunk='';
 while(start<body.length){
  const end=body.indexOf('\r\n',start);
  valid(end>=start&&end-start<=998);
  let line=body.toString('latin1',start,end);
  if(mode==='relaxed')line=line.replace(/[ \t]+/g,' ').replace(/ $/,'');
  if(line){
   while(empty>0){
    const n=Math.min(empty,4096);chunk+='\r\n'.repeat(n);empty-=n;
    if(chunk.length>65536){h.update(chunk,'latin1');chunk=''}
   }
   chunk+=line+'\r\n';nonempty=true;
   if(chunk.length>65536){h.update(chunk,'latin1');chunk=''}
  }else empty++;
  start=end+2;
 }
 h.update(chunk,'latin1');
 if(!nonempty&&mode==='simple')h.update('\r\n');
 return h.digest('base64');
}
function signatureInput(headers,field,fields,mode){
 const names=fields.split(':').map(s=>s.trim().toLowerCase());
 valid(names.length<=100&&names.every(s=>/^[!-9;-~]+$/.test(s))&&names.includes('from'));
 const map=new Map();
 for(const header of headers){
  if(header===field)continue;
  const key=header.slice(0,header.indexOf(':')).toLowerCase();
  if(!map.has(key))map.set(key,[]);
  map.get(key).push(header);
 }
 valid(map.get('from')?.length===1);
 for(const key of ['from','reply-to','subject','message-id','in-reply-to','to','cc','sender','date']){
  if(map.has(key))valid(map.get(key).length===1&&names.includes(key));
 }
 for(const key of ['content-type','content-transfer-encoding','mime-version'])valid(!map.has(key)||map.get(key).length===1);
 const input=[];
 for(const key of names){
  const raw=map.get(key)?.pop();
  if(raw)input.push(canonHeader(raw,mode));
 }
 const pos=field.indexOf(':')+1;
 const blank=field.slice(0,pos)+field.slice(pos).replace(/(^|;)([\t \r\n]*b[\t \r\n]*=)[^;]*/,'$1$2');
 input.push(canonHeader(blank,mode));
 return Buffer.from(input.join('\r\n'),'latin1');
}
function publicKey(rows){
 valid(rows.length===1);
 const key=tags(rows[0].join(''));
 valid(key.v===undefined||(key.v==='DKIM1'&&Object.keys(key)[0]==='v'));
 valid(key.k===undefined||key.k==='rsa');
 const has=(s,v)=>s.split(':').some(x=>x.trim()===v);
 valid(key.h===undefined||has(key.h,'sha256'));
 valid(key.s===undefined||has(key.s,'email')||has(key.s,'*'));
 valid(key.t===undefined||!has(key.t,'y'));
 const der=bytes(key.p);
 const pub=createPublicKey({key:der,type:'spki',format:'der'});
 valid(pub.asymmetricKeyType==='rsa'&&pub.asymmetricKeyDetails.modulusLength>=1024&&pub.asymmetricKeyDetails.modulusLength<=4096);
 valid(pub.export({type:'spki',format:'der'}).equals(der));
 return pub;
}
export async function aligned(wire,fromMailbox,{lookup=name=>dns.resolveTxt(name+'.'),now=Math.floor(Date.now()/1000)}={}){
 const split=wire.indexOf('\r\n\r\n');
 if(split<0||split>65536||typeof fromMailbox!=='string'||!/^[^@\s]+@[^@\s]+$/.test(fromMailbox))return false;
 const domain=fromMailbox.split('@')[1].toLowerCase();
 if(!domain.includes('.')||!domain.split('.').every(s=>label.test(s))||/\.(?:local|localhost|home|internal|arpa|onion|invalid)$/.test(domain))return false;
 const headers=wire.toString('latin1',0,split).split(/\r\n(?![ \t])/);
 const hashes=new Map();
 let tried=0;
 for(const field of headers.filter(x=>/^dkim-signature:/i.test(x)).slice(0,6)){
  try{
   const t=tags(field.slice(field.indexOf(':')+1));
   valid(Object.keys(t)[0]==='v'&&t.v==='1'&&t.a==='rsa-sha256'&&t.d.toLowerCase()===domain&&!('l' in t));
   valid(!('i' in t)||/^([^@\s]*)@[^@\s]+$/.test(t.i)&&t.i.split('@')[1].toLowerCase()===domain);
   valid(!('q' in t)||t.q.split(':').some(s=>s.trim()==='dns/txt'));
   if('t' in t)valid(/^\d{1,12}$/.test(t.t)&&+t.t<=now+600);
   if('x' in t)valid(/^\d{1,12}$/.test(t.x)&&+t.x>now&&(!t.t||+t.x>+t.t));
   const modes=(t.c??'simple/simple').split('/');
   const [head,body='simple']=modes;
   valid(modes.length<=2&&modes.every(s=>['simple','relaxed'].includes(s)));
   const name=t.s+'._domainkey.'+domain;
   valid(name.length<=253&&t.s.split('.').every(s=>label.test(s)));
   const sig=bytes(t.b),data=signatureInput(headers,field,t.h,head);
   if(!hashes.has(body))hashes.set(body,bodyHash(wire.subarray(split+4),body));
   valid(hashes.get(body)===compact(t.bh));
   if(++tried>3)break;
   const key=publicKey(await lookup(name));
   if(verify('RSA-SHA256',data,key,sig))return true;
  }catch{/* Unsupported, mismatched, revoked or unavailable. Never trust on failure. */}
 }
 return false;
}
