// A separate, portable copy for disaster recovery. No passwords in argv or env.
import {randomBytes,scryptSync,createPrivateKey} from 'node:crypto';
import {writeFileSync,readFileSync,existsSync,mkdirSync,statSync} from 'node:fs';
import {resolve,join,relative} from 'node:path';
import {fileURLToPath} from 'node:url';
import {box,keyfiles,secret,protect,init} from '../selfhost/security/vault.mjs';
const derive=(password,salt)=>{
 if(password.length<14||password.length>256||salt.length!==16)throw Error('암호 길이를 확인해 주세요.');
 return box(scryptSync(password,salt,32,{N:131072,r:8,p:1,maxmem:192*1024*1024}));
};
export function archive(root,password){
 const salt=randomBytes(16),items=keyfiles(root).map(f=>({file:relative(root,f),key:secret(root,f).toString()}));
 if(!items.length)throw Error('백업할 키가 없어요.');
 const data=derive(password,salt).seal('keys-1',JSON.stringify(items));
 return {format:'postroom-keys-1',salt:salt.toString('base64'),data};
}
export function recover(bundle,password){
 if(bundle.format!=='postroom-keys-1')throw Error('키 백업 형식 오류');
 const rows=JSON.parse(derive(password,Buffer.from(bundle.salt,'base64')).open('keys-1',bundle.data));
 const seen=new Set();
 for(const {file,key} of rows){
  if(seen.has(file)||! /^(?:(?:signing|http-keys)\/[a-z0-9][a-z0-9.-]{1,252}|reply-pilot\/device)\.pem$/.test(file))throw Error('키 이름 오류');
  seen.add(file);createPrivateKey(key);
 }
 return rows;
}
export async function hidden(label){
 const input=process.stdin;if(!input.isTTY)throw Error('대화형 터미널을 사용하세요.');
 process.stderr.write(label);input.setRawMode(true);input.setEncoding('utf8');input.resume();
 try{
  return await new Promise((ok,no)=>{
   let s='';function done(){input.off('data',listener)}
   function listener(chunk){for(const ch of chunk){
    if(ch==='\r'||ch==='\n'){done();ok(s);return}
    if(ch==='\x03'||ch==='\x04'){done();no(Error('취소'));return}
    if(ch==='\x7f')s=s.slice(0,-1);else if(ch>=' ')s+=ch;
   }}
   input.on('data',listener);
  });
 }finally{input.setRawMode(false);input.pause();process.stderr.write('\n')}
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{
  const [mode,file,target]=process.argv.slice(2);
  if(!file||!['export','restore','verify'].includes(mode))throw Error();
  const pw=await hidden('백업 암호 (14자 이상) ');
  if(mode==='export'){
   if(pw!==await hidden('백업 암호 확인 '))throw Error();
   const root=resolve(process.env.POSTROOM_DATA||'postroom-data');
   const b=archive(root,pw);recover(b,pw);
   writeFileSync(file,JSON.stringify(b),{flag:'wx',mode:0o600});
  }
  if(statSync(file).size>8000000)throw Error();
  const rows=recover(JSON.parse(readFileSync(file)),pw);
  if(mode==='restore'){
   if(!target||existsSync(target))throw Error();
   mkdirSync(target,{mode:0o700});init(target);
   for(const row of rows){
    const out=join(target,row.file);
    mkdirSync(join(out,'..'),{recursive:true,mode:0o700});
    writeFileSync(out,protect(target,out,row.key),{flag:'wx',mode:0o600});
    createPrivateKey(secret(target,out));
   }
  }
  console.log('검증한 개인키',rows.length);
 }catch{console.error('암호와 파일 경로를 확인하세요. 복원하려면 새 폴더를 지정하세요.');process.exitCode=1}
}
