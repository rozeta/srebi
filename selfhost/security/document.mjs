import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {filePolicy,documentKind} from '../../public/desk/attachments.js';

const parser=fileURLToPath(new URL('./document.py',import.meta.url));
const failure=status=>({ok:false,status});
let running=0;

// No filenames, mail headers, credentials or environment configuration sent
// to the parser. Never invoke a desktop reader, run a macro or evaluate a cell.
export async function inspectDocument(file,read=false){
 const kind=documentKind(file);
 if(!kind||!filePolicy(file))return failure('blocked');
 if(running>=2)return failure('unavailable');
 running++;
 try{
  return await new Promise((resolve,reject)=>{
   const child=spawn(process.env.SREBI_PYTHON||'python3',['-I','-X','utf8','-S','-B',parser,kind,read?'read':'check'],{
    env:{PATH:process.env.PATH,LC_ALL:'C'},windowsHide:true,stdio:['pipe','pipe','ignore'],timeout:6500,killSignal:'SIGKILL'
   });
   let data='';
   child.on('error',reject);
   child.stdout.setEncoding('utf8').on('data',chunk=>{
    data+=chunk;if(data.length>655360)child.kill('SIGKILL');
   });
   child.on('close',code=>{
    if(code!==0)return resolve(failure(code===65?'blocked':'unavailable'));
    try{
     const value=JSON.parse(data);
     if(value?.ok!==true||typeof value.text!=='string'||value.text.length>200000||typeof value.truncated!=='boolean')throw Error();
     resolve({ok:true,text:value.text,truncated:value.truncated});
    }catch{resolve(failure('unavailable'))}
   });
   child.stdin.on('error',()=>{});
   child.stdin.end(Buffer.from(file.data,'base64'));
  });
 }catch{return failure('unavailable')}
 finally{running--}
}
