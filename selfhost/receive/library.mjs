import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const script=fileURLToPath(new URL('./library.py',import.meta.url));
let busy=false;
export async function inspectLibrary(data){
 if(busy||typeof data!=='string'||data.length>33554432||!data)throw Error('invalid library');
 const raw=Buffer.from(data,'base64');
 if(raw.toString('base64')!==data)throw Error('encoding');
 busy=true;
 try{
  return await new Promise((resolve,reject)=>{
   const child=spawn(process.env.SREBI_PYTHON||'python3',['-I','-X','utf8','-B',script],{
    stdio:['pipe','pipe','ignore'],windowsHide:true,timeout:16000,killSignal:'SIGKILL',
    env:{PATH:process.env.PATH,PYTHONUTF8:'1'}});
   let result='',size=0;
   child.stdout.setEncoding('utf8').on('data',chunk=>{
    size+=chunk.length;
    if(size>8500000)child.kill('SIGKILL');else result+=chunk;
   });
   child.stdin.on('error',()=>{});
   child.on('error',reject);
   child.on('close',code=>{
    try{
     if(code!==0||size>8500000)throw Error();
     resolve(JSON.parse(result));
    }catch{reject(Error('unable to read archive'))}
   });
   child.stdin.end(raw);
  });
 }finally{busy=false;raw.fill(0)}
}
