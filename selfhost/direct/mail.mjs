import {protect,secret} from '../security/vault.mjs';
import {spawn} from 'node:child_process';
import {createHash, createPrivateKey, createPublicKey, generateKeyPair, sign} from 'node:crypto';
import {promisify} from 'node:util';
import {mkdir, readFile, writeFile, link, unlink} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {domainName} from '../../core/mail-api.mjs';

const script=fileURLToPath(new URL('./smtp.py',import.meta.url));
export const bad=(message,code=400)=>{throw Object.assign(Error(message),{code})};
export function python(task) {
  return new Promise((ok,fail)=>{
    const cp=spawn(process.env.SREBI_PYTHON||'python3',['-I','-B','-X','utf8',script],{windowsHide:true,stdio:['pipe','pipe','ignore'],env:{PATH:process.env.PATH,PYTHONUTF8:'1',...(process.env.SREBI_CA_FILE?{SSL_CERT_FILE:process.env.SREBI_CA_FILE}:{})},timeout:180000});
    let result='';
    cp.on('error',fail);
    cp.stdout.setEncoding('utf8').on('data',s=>{result+=s;if(result.length>49000000)cp.kill()});
    cp.on('close',code=>{
      if(code!==0)return fail(Error('Python helper unavailable'));
      try{ok(JSON.parse(result))}catch(err){fail(err)}
    });
    cp.stdin.on('error',()=>{});
    cp.stdin.end(JSON.stringify(task));
  });
}
export async function keys(root,name,create=false) {
  const domain=domainName(name),dir=join(root,'signing'),path=join(dir,domain+'.pem');
  await mkdir(dir,{recursive:true,mode:0o700});
  let contents;
  try{contents=secret(root,path)}catch(err){
    if(err.code!=='ENOENT'||!create)throw err;
    const {privateKey}=await promisify(generateKeyPair)('rsa',{modulusLength:2048});
    const tmp=path+'.'+crypto.randomUUID();
    await writeFile(tmp,protect(root,path,privateKey.export({type:'pkcs8',format:'pem'})),{flag:'wx',mode:0o600});
    try{await link(tmp,path)}catch(e){if(e.code!=='EEXIST')throw e}finally{await unlink(tmp)}
    contents=secret(root,path);
  }
  const key=createPrivateKey(contents);
  if(key.asymmetricKeyType!=='rsa'||key.asymmetricKeyDetails.modulusLength!==2048)bad('서명키를 확인하세요.',409);
  const pub=createPublicKey(key).export({type:'spki',format:'der'});
  const selector='pr'+createHash('sha256').update(pub).digest('hex').slice(0,12);
  return {key,selector,publicData:pub.toString('base64')};
}
function header(s) {
  const n=s.indexOf(':');
  return s.slice(0,n).toLowerCase().trim()+':'+s.slice(n+1).replace(/\r\n/g,'').replace(/[ \t]+/g,' ').trim();
}
// Restricted to Postroom's own ASCII MIME renderer. Never sign arbitrary user-supplied headers.
export function canonical(raw,domain,selector) {
  if(raw.some(b=>b>127))throw Error('Expected 7-bit MIME');
  const mime=raw.toString('ascii'),split=mime.indexOf('\r\n\r\n');
  if(split<0||/(?:^|[^\r])\n|\r(?!\n)/.test(mime))throw Error('Bad MIME');
  const headers=mime.slice(0,split).split(/\r\n(?![ \t])/).map(header);
  const names=headers.map(s=>s.slice(0,s.indexOf(':')));
  if(!names.includes('from')||new Set(names).size!==names.length||names.includes('dkim-signature'))throw Error('Invalid headers');
  const body=mime.slice(split+4).replace(/(?:\r\n)*$/,'\r\n');
  const bh=createHash('sha256').update(body,'ascii').digest('base64');
  const fields=['v=1','a=rsa-sha256','c=relaxed/simple','d='+domain,'s='+selector,'h='+names.join(':'),'bh='+bh,'b='];
  const unsigned='DKIM-Signature: '+fields.join(';\r\n\t');
  return {unsigned,bytes:Buffer.from([...headers,header(unsigned)].join('\r\n'),'ascii')};
}
export function seal(raw,domain,{key,selector}) {
  const {unsigned,bytes}=canonical(raw,domain,selector);
  const sig=sign('RSA-SHA256',bytes,key);
  return Buffer.concat([Buffer.from(unsigned+sig.toString('base64').match(/.{1,64}/g).join('\r\n\t')+'\r\n','ascii'),raw]);
}
