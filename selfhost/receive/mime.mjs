import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
export function parse(wire,local,reports=false){
 return new Promise((ok,no)=>{
  const child=spawn(process.env.SREBI_PYTHON||'python3',['-I','-X','utf8','-B',fileURLToPath(new URL('./decode.py',import.meta.url)),local,'--routing',...(reports===true?['--reports']:[])],{timeout:22000,env:{PATH:process.env.PATH,PYTHONUTF8:'1'},windowsHide:true,stdio:['pipe','pipe','ignore']});
  let data='';
  child.stdout.setEncoding('utf8').on('data',s=>{data+=s;if(data.length>36000000)child.kill()});
  child.on('error',no);child.stdin.on('error',()=>{});child.stdin.end(wire);
  child.on('close',code=>{try{if(code!==0)throw Object.assign(Error('invalid MIME'),{code});ok(JSON.parse(data))}catch(e){no(e)}});
 });
}
