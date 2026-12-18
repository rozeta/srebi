import {constants} from 'node:fs';
import {open,lstat,realpath} from 'node:fs/promises';
import {join,resolve} from 'node:path';
import {createHash} from 'node:crypto';

const same=(a,b)=>['ino','dev','size','mtimeNs','ctimeNs','nlink'].every(k=>a[k]===b[k]);
const dir=async path=>{
 const s=await lstat(path,{bigint:true});
 if(!s.isDirectory()||s.uid!==BigInt(process.getuid())||(s.mode&0o022n))throw Error('untrusted directory');
 return s;
};
// A deliberately small POSIX Maildir reader. Use in a trusted private tree.
// The digest comes from the source at import time, never from this file.
export function maildir(root,{maxBytes=36_000_000}={}){
 const base=resolve(root);
 if(!Number.isSafeInteger(maxBytes)||maxBytes<1||!constants.O_NOFOLLOW||!constants.O_NONBLOCK||!process.getuid)throw Error('requires POSIX');
 return async function verify({id,proof}){
  if(typeof id!=='string'||!/^((?:new|cur)\/)[a-zA-Z0-9][a-zA-Z0-9._=,+-]{0,235}(:2,[A-Za-z]{0,20})?$/.test(id)||
    typeof proof!=='string'||!/^[a-f0-9]{64}$/.test(proof))return false;
  const path=join(base,id),parent=join(base,id.split('/')[0]);
  let file,buf;
  try{
   const rootBefore=await dir(base),before=await dir(parent);
   if(await realpath(parent)!==join(await realpath(base),id.split('/')[0]))return false;
   const stat=await lstat(path,{bigint:true});
   if(!stat.isFile()||stat.uid!==BigInt(process.getuid())||(stat.mode&0o022n)||stat.nlink!==1n||stat.size<1n||stat.size>BigInt(maxBytes))return false;
   file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
   if(!same(stat,await file.stat({bigint:true})))return false;
   const hash=createHash('sha256');
   buf=Buffer.alloc(65536);
   let count=0;
   while(count<=maxBytes){
    const {bytesRead}=await file.read(buf,0,buf.length,null);
    if(!bytesRead)break;
    count+=bytesRead;hash.update(buf.subarray(0,bytesRead));
   }
   return BigInt(count)===stat.size&&hash.digest('hex')===proof&&same(stat,await file.stat({bigint:true}))&&
    same(stat,await lstat(path,{bigint:true}))&&same(before,await dir(parent))&&same(rootBefore,await dir(base));
  }catch{return false}finally{buf?.fill(0);await file?.close()}
 };
}
