import {openAsBlob,readFileSync,lstatSync,writeFileSync,mkdirSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
process.umask(0o077);
let createdDir;
try{
 const [archive,keyPath,output,extra]=process.argv.slice(2);
 if(!archive||!keyPath||extra)throw Error();
 const keyInfo=lstatSync(keyPath);
 if(!keyInfo.isFile()||keyInfo.size>256||keyInfo.nlink!==1||(process.getuid&&(keyInfo.uid!==process.getuid()||keyInfo.mode&0o077)))throw Error();
 if(!lstatSync(archive).isFile())throw Error();
 const code=readFileSync(keyPath,'utf8'),blob=await openAsBlob(archive);
 const report=await readBackup(blob,code);
 if(output){
  const root=resolve(output);
  mkdirSync(root,{mode:0o700});createdDir=root;
  const put=(name,body)=>{
   const path=join(root,name),bytes=Buffer.from(body);
   writeFileSync(path,bytes,{flag:'wx',mode:0o600,flush:true});
   if(!readFileSync(path).equals(bytes))throw Error();
  };
  await readBackup(blob,code,(mail,n)=>{
   const stem=String(n).padStart(5,'0')+'-'+mail.folder;
   put(stem+'.eml',toEML(mail));put(stem+'.json',JSON.stringify(mail));
  });
  put('settings.json',JSON.stringify(report,null,2));
  createdDir=null;
 }
 console.log(JSON.stringify({verified:true,count:report.count,attachments:report.attachments,settings:!!report.prefs,exported:!!output}));
}catch{
 if(createdDir)rmSync(createdDir,{recursive:true,force:true});
 console.error('복구 실패. 백업, 소유자 전용 코드 파일과 새 출력 경로를 확인하세요.');
 process.exitCode=1;
}
