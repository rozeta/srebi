// Private operator backend entry. No TCP listener. No router writes.
// Only challenge requests and proofs are supplied by a subscriber over stdin.
import {readFileSync,lstatSync} from 'node:fs';
import {join,isAbsolute} from 'node:path';
import {authority} from '../selfhost/line/authority.mjs';
process.umask(0o077);
function check(path,dir=false){
  if(!path||!isAbsolute(path))throw Error('An absolute operator-controlled path is required.');
  const st=lstatSync(path);
  if(st.uid!==process.getuid()||(st.mode&0o077)!==0||!(dir?st.isDirectory():st.isFile()&&st.size<=8192))
    throw Error('Use private operator-owned files and directory.');
}
async function input(){
  const parts=[];let size=0;
  for await(const chunk of process.stdin){size+=chunk.length;if(size>8192)throw Error('Input too large');parts.push(chunk)}
  return JSON.parse(Buffer.concat(parts).toString('utf8'));
}
async function main(){
  const root=process.env.POSTROOM_AUTHORITY,binding=process.env.POSTROOM_BINDING;
  check(root,true);
  const read=path=>{check(path);return JSON.parse(readFileSync(path,'utf8'))};
  const settings=read(join(root,'operator.json'));
  const lookup=()=>read(binding);
  const a=authority({file:join(root,'authority.sqlite'),isp:settings.isp,filter:settings.filter,seconds:settings.seconds,lookup});
  try{
    const action=process.argv[2];let result;
    if(action==='issue')result=a.issue(await input());
    else if(action==='redeem')result=await a.redeem(await input());
    else if(action==='policy')result=a.policy();
    else if(action==='revoke')result=a.revoke();
    else if(action==='radius'&&settings.dedicatedPolicySession===true){
      const attrs=a.radius(lookup().sessionSecondsLeft);
      result={attributesBase64:attrs?.toString('base64')??null,applied:false};
    }else throw Error('Expected issue, redeem, policy, revoke or dedicated-session radius');
    process.stdout.write(JSON.stringify(result)+'\n');
  }finally{a.close()}
}
main().catch(e=>{console.error(e.code===409?e.message:'Operator configuration or authorization failed. Keep default policy.');process.exitCode=1});
