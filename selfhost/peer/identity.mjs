// One private identity per verified mailbox. Public cards contain no network targets.
import {createHash,randomBytes,createPrivateKey,X509Certificate} from 'node:crypto';
import {existsSync,mkdirSync,lstatSync,mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {execFile} from 'node:child_process';
import {vault,protect,secret,atomic} from '../security/vault.mjs';
import {addressOf} from '../../core/mail-api.mjs';

export const sha=value=>createHash('sha256').update(value).digest('hex');
export function need(ok,message='직접 교환 정보를 확인하세요.',code=400){
 if(!ok)throw Object.assign(Error(message),{code});
}
const cn=address=>'srebi-'+sha(address).slice(0,40)+'.invalid';
export function inspectCard(card){
 need(typeof card==='string'&&card.length<=4800);
 const [version,remote,data,...more]=card.split(':');
 need(version==='srebi1'&&!more.length&&remote===addressOf(remote)&&remote.length<=254&&/^[A-Za-z0-9_-]+$/.test(data));
 const cert=new X509Certificate(Buffer.from(data,'base64url'));
 need(cert.raw.toString('base64url')===data&&cert.subject==='CN='+cn(remote)&&cert.issuer===cert.subject);
 need(cert.publicKey.asymmetricKeyType==='rsa'&&cert.publicKey.asymmetricKeyDetails.modulusLength===2048&&cert.verify(cert.publicKey));
 need(Date.parse(cert.validFrom)<=Date.now()&&Date.parse(cert.validTo)>Date.now(),'상대의 카드 유효 기간을 확인하세요.',409);
 return {remote,cert:cert.toString(),pin:sha(cert.raw),expires:Date.parse(cert.validTo)};
}
const making=new Map();
export async function identity(root,local,create=false){
 need(vault(root)&&addressOf(local)===local&&local.length<=254);
 const dir=join(root,'http-keys'),base=join(dir,'peer-'+sha(local)),pem=base+'.pem',crt=base+'.crt';
 if(making.has(pem))return making.get(pem);
 const task=(async()=>{
  if(create&&!existsSync(pem)&&!existsSync(crt)){
   mkdirSync(dir,{recursive:true,mode:0o700});
   need(lstatSync(dir).isDirectory());
   const work=mkdtempSync(join(dir,'issue-')),path=join(work,'request.enc');
   const password=randomBytes(32).toString('hex');
   try{
    // Only encrypted temporary material on disk. Do not put a passphrase on argv.
    const cert=await new Promise((ok,fail)=>{
     const cp=execFile('openssl',['req','-newkey','rsa:2048','-passout','stdin','-keyout',path,
       '-x509','-sha256','-days','730','-subj','/CN='+cn(local),'-outform','DER'],
       {windowsHide:true,timeout:20000,encoding:'buffer',maxBuffer:65536,env:{PATH:process.env.PATH,SystemRoot:process.env.SystemRoot}},
       (err,stdout)=>err?fail(Object.assign(Error('OpenSSL로 기기 인증서를 만들 수 없어요.'),{code:503})):ok(stdout));
     cp.stdin.on('error',()=>{});cp.stdin.end(password+'\n');
    });
    const key=createPrivateKey({key:readFileSync(path),passphrase:password});
    need(new X509Certificate(cert).checkPrivateKey(key));
    const plain=key.export({type:'pkcs8',format:'der'});
    try{
     const secretKey=createPrivateKey({key:plain,type:'pkcs8',format:'der'});
     atomic(pem,protect(root,pem,secretKey.export({type:'pkcs8',format:'pem'})));
     atomic(crt,cert);
    }finally{plain.fill(0)}
   }finally{rmSync(work,{recursive:true,force:true})}
  }
  need(existsSync(pem)&&existsSync(crt)&&lstatSync(crt).isFile(),'내 카드 또는 기기 키가 없어요. 원래 기기 설정을 확인하세요.',409);
  const data=readFileSync(crt);
  const card='srebi1:'+local+':'+data.toString('base64url');
  const parsed=inspectCard(card);
  const key=secret(root,pem);
  need(new X509Certificate(data).checkPrivateKey(createPrivateKey(key)),'카드와 키가 달라요.',409);
  return {local,card,key,...parsed};
 })();
 making.set(pem,task);
 try{return await task}finally{making.delete(pem)}
}
