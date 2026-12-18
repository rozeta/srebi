import {createHash} from 'node:crypto';
import {statfsSync,existsSync,mkdirSync,readFileSync,readdirSync,lstatSync,unlinkSync} from 'node:fs';
import {join} from 'node:path';
import {isDeepStrictEqual} from 'node:util';
import {atomic,vault} from './vault.mjs';
import {contentProof} from '../../public/desk/continuity.js';
import {valid} from '../../public/desk/vault.js';
const sum=x=>createHash('sha256').update(x).digest('hex');
export function space(root){
 const s=statfsSync(root);
 const mb=Math.floor(s.bavail*s.bsize/1048576);
 return {low:mb<512,hold:mb<64};
}
export function recovery(root,check=space){
 const dir=join(root,'recovery'),v=vault(root);
 if(!v)throw Error('local key required');
 mkdirSync(dir,{recursive:true,mode:0o700});
 if(!lstatSync(dir).isDirectory())throw Error('invalid recovery destination');
 const files=()=>readdirSync(dir).filter(n=>/^[a-f0-9]{64}\.pr$/.test(n));
 const path=join(root,'recovery-limits.pr'),limitScope='postroom:recovery:limit';
 const MiB=1048576;
 function limit(){
  if(!existsSync(path))return 128*MiB;
  const n=Number(v.open(limitScope,readFileSync(path,'utf8')).toString());
  if(!Number.isSafeInteger(n)||n<MiB||n>1000000*MiB)throw Error('invalid limit');
  return n;
 }
 const stat=f=>{
  const s=lstatSync(f);
  if(!s.isFile()||s.nlink!==1)throw Error('invalid recovery entry');
  return s.size;
 };
 const blobPath=id=>{
  if(!/^[0-9a-f]{64}$/.test(id))throw Error('invalid ref');
  return join(dir,id+'.bin');
 };
 function openBlob(id,buf){
  const raw=v.open('attachment:'+id,'pr1.'+buf.toString('base64'));
  if(raw.length>20000000||v.fileId(raw)!==id)throw Error('invalid attachment');
  return raw;
 }
 function blob(id){
  const path=blobPath(id);
  if(stat(path)>20000028)throw Error('bad length');
  return openBlob(id,readFileSync(path));
 }
 function header(name){
  const f=join(dir,name);
  if(stat(f)>46000000)throw Error('invalid recovery data');
  const payload=JSON.parse(v.open('recovery:'+name,readFileSync(f,'utf8')));
  const entry=payload.format==='postroom-recovery-2'?payload:{letter:payload,refs:[]};
  if(sum(entry.letter.id)+'.pr'!==name||!Array.isArray(entry.refs))throw Error('invalid recovery record');
  return entry;
 }
 function read(name){
  const {letter,refs}=header(name);
  for(const [i,id] of refs.entries())letter.attachments[i].data=blob(id).toString('base64');
  if(!valid(letter))throw Error('invalid recovery record');
  return letter;
 }
 function usage(){
  let used=0,count=0,files=0;
  for(const name of readdirSync(dir)){
   if(!/^[a-f0-9]{64}\.(?:pr|bin)$/.test(name))continue;
   used+=stat(join(dir,name));if(name.endsWith('.pr'))count++;else files++;
  }
  return {used,count,files,limit:limit()};
 }
 function setLimit(bytes){
  if(!Number.isSafeInteger(bytes)||bytes<MiB||bytes>1000000*MiB||bytes%MiB!==0||bytes<usage().used)throw Error('invalid limit');
  atomic(path,v.seal(limitScope,String(bytes)),b=>{if(Number(v.open(limitScope,b.toString()).toString())!==bytes)throw Error()});
  return usage();
 }
 function put(m){
  if(!valid(m))throw Error('invalid mail');
  const name=sum(m.id)+'.pr',file=join(dir,name),exists=existsSync(file);
  const old=exists?header(name):null;
  if(old?.letter.folder==='sent'&&m.folder==='draft')return;
  const refs=[],data=new Map(),letter={...m};
  if(m.attachments){
   letter.attachments=m.attachments.map(a=>{
    const raw=Buffer.from(a.data,'base64');
    if(raw.toString('base64')!==a.data)throw Error('noncanonical file');
    const id=v.fileId(raw);refs.push(id);data.set(id,raw);
    return {...a,data:null};
   });
  }
  let added=0;
  const create=[];
  for(const [id,raw] of data){
   if(existsSync(blobPath(id))){
    if(!blob(id).equals(raw))throw Error('attachment mismatch');
   }else{added+=raw.length+28;create.push(id)}
  }
  if(!added&&old&&isDeepStrictEqual(old.letter,letter)&&isDeepStrictEqual(old.refs,refs))return;
  if(check(root).hold)throw Error('insufficient disk space');
  const stale=new Set((old?.refs||[]).filter(id=>!data.has(id)));
  // Only retire old chunks after every other authenticated manifest has been checked.
  if(stale.size)for(const other of files()){
   if(other!==name)for(const id of header(other).refs)stale.delete(id);
   if(!stale.size)break;
  }
  const scope='recovery:'+name,json=JSON.stringify({format:'postroom-recovery-2',letter,refs});
  const encrypted=v.seal(scope,json),u=usage();
  let total=u.used+added+encrypted.length-(exists?stat(file):0);
  for(const id of stale)total-=stat(blobPath(id));
  if((!exists&&u.count>=10000)||total>u.limit&&total>u.used)throw Error('recovery capacity');
  for(const id of create){
   const raw=data.get(id);
   const binary=Buffer.from(v.seal('attachment:'+id,raw).slice(4),'base64');
   atomic(blobPath(id),binary,disk=>{if(!openBlob(id,disk).equals(raw))throw Error('file verification failed')});
  }
  atomic(file,encrypted,onDisk=>{
   if(v.open(scope,onDisk.toString()).toString()!==json)throw Error('write verification failed');
  });
  for(const id of stale)unlinkSync(blobPath(id));
 }
 function matches(expected){
  try{
   const saved=read(sum(expected.id)+'.pr');
   if(!['inbox','quarantine'].includes(saved.folder))return false;
   const fields=['id','to','from','created','subject','body','attachments','messageId','replyTo','inReplyTo','deliveredTo','authentication','transport','peerPin'];
   if(expected.publicSender)fields.push('publicSender');
   if(expected.authentication==='dkim-aligned')fields.push('fromMailbox','ambiguous','replyMismatch');
   return fields.every(k=>isDeepStrictEqual(expected[k],saved[k]));
  }catch{return false}
 }
 function verifiedReceipt(id,to,proof){
  try{
   const letter=read(sum(id)+'.pr');
   return letter.id===id&&letter.to===to&&['inbox','quarantine'].includes(letter.folder)&&
    !letter.imported&&!letter.restored&&letter.transport==='email-routing'&&(typeof proof==='string'&&proof===v.fileId(contentProof(letter)));
  }catch{return false}
 }
 function compare(id,digest,verifyOriginal,verifySMTP){
  const saved=read(sum(id)+'.pr');
  if(saved.id!==id||!['inbox','quarantine'].includes(saved.folder)||sum(contentProof(saved))!==digest)return 'mismatch';
  if(saved.originalSaved){
   const verify=saved.transport==='smtp-in'?verifySMTP:verifyOriginal;
   if(!verify)return 'unknown';
   try{verify(id)}catch{return 'damaged'}
   return 'verified';
  }
  return 'match';
 }
 function canExport(id,addr,direct=false){
  const m=read(sum(id)+'.pr');
  return m.id===id&&m.to===addr&&m.folder==='inbox'&&m.originalSaved===true&&
   !m.imported&&!m.restored&&!m.flags?.length&&(direct===true?m.authentication==='dkim-aligned'&&m.transport==='smtp-in':m.authentication==='cloudflare-dmarc'&&m.transport==='email-routing');
 }
 function* entries(){for(const name of files())yield read(name)}
 return {put,matches,verifiedReceipt,compare,canExport,usage,setLimit,entries,all:()=>[...entries()]};
}
