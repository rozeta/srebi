import {resolve} from 'node:path';
import {writeFileSync,readFileSync} from 'node:fs';
import {recovery} from '../selfhost/security/recovery.mjs';
import {backup,restore} from '../public/desk/vault.js';
import {hidden} from './key-backup.mjs';
try{
 const rows=recovery(resolve(process.env.POSTROOM_DATA||'postroom-data')).entries();
 if(process.argv[2]==='--count'){let n=0;for(const m of rows)n++;console.log('복호화 및 형식 검증 완료',n)}
 else{
  if(!process.argv[2])throw Error();
  const pw=await hidden('복구 파일 암호 (12자 이상) ');
  if(pw!==await hidden('암호 확인 '))throw Error();
  let batch=[],n=0,i=0;
  async function save(part){
   const out=process.argv[2]+'.'+(i+1)+'.encrypted.json';
   writeFileSync(out,JSON.stringify(await backup(part,pw)),{mode:0o600,flag:'wx'});
   const reread=await restore(JSON.parse(readFileSync(out)),pw);
   if(JSON.stringify(reread)!==JSON.stringify(part))throw Error();
   console.log('검증한 메일 수',reread.length);i++;
  }
  for(const row of rows){
   const size=Buffer.byteLength(JSON.stringify(row))+1;
   if(batch.length&&n+size>42000000){await save(batch);batch=[];n=0}
   batch.push(row);n+=size;
  }
  if(batch.length)await save(batch);
  if(!i)throw Error();
 }
}catch{console.error('복구용 파일을 만들지 못했어요. 보호 키와 경로를 확인하세요.');process.exitCode=1}
