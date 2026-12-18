import {request as https} from 'node:https';
import {resolve4} from 'node:dns/promises';
import {createHash,createPrivateKey,createPublicKey,generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import {join} from 'node:path';
import {mkdirSync,writeFileSync} from 'node:fs';
import {protect,secret,vault} from '../security/vault.mjs';
import {internet4} from '../direct/ip.mjs';

const ensure=v=>{if(!v)throw Error('gate')};
export const validGate=host=>typeof host==='string'&&/^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.[a-z0-9][a-z0-9-]{0,61}[a-z0-9]\.workers\.dev$/.test(host);
function deviceKey(root,address,create=false){
 ensure(vault(root));
 const path=join(root,'signing','gate-'+createHash('sha256').update(address).digest('hex')+'.ed25519');
 if(create){
  mkdirSync(join(root,'signing'),{recursive:true,mode:0o700});
  const {privateKey}=generateKeyPairSync('ed25519');
  const bytes=privateKey.export({type:'pkcs8',format:'pem'});
  try{writeFileSync(path,protect(root,path,Buffer.from(bytes)),{flag:'wx',mode:0o600,flush:true})}
  catch(e){if(e.code!=='EEXIST')throw e}
 }
 const key=createPrivateKey(secret(root,path));
 ensure(key.asymmetricKeyType==='ed25519');
 return key;
}
export function devicePublic(root,address,create=false){
 return createPublicKey(deviceKey(root,address,create)).export({type:'spki',format:'der'}).toString('base64');
}
// IPv4 only. Pin the vetted public address and use the original name for TLS.
// No proxy, cookies, forwarded mail headers, redirects or local targets.
export async function https4(host,path,method='GET',headers={},body=''){
 ensure(validGate(host)||host==='www.cloudflare.com');
 const ip=(await resolve4(host)).find(internet4);
 ensure(ip);
 return new Promise((resolve,reject)=>{
  const fail=()=>reject(Error('observation unavailable'));
  const req=https({hostname:ip,servername:host,port:443,path,method,agent:false,rejectUnauthorized:true,
   minVersion:'TLSv1.2',headers:{...headers,host},signal:AbortSignal.timeout(15000)},res=>{
    const buf=[];
    let size=0;
    res.on('data',b=>{size+=b.length;if(size>4096){req.destroy();fail()}else buf.push(b)});
    res.on('end',()=>resolve({status:res.statusCode,body:Buffer.concat(buf).toString()}));
    res.on('error',fail);res.on('aborted',fail);
   });
  req.on('error',fail);req.end(body);
 });
}
export async function gateCall(root,config,op,nonce=randomBytes(16).toString('hex'),ip='-',transport=https4){
 const {address,host}=config,domain=address.split('@')[1];
 ensure(validGate(host)&&['check','open','close'].includes(op)&&/^[a-f0-9]{32}$/.test(nonce));
 const payload=['srebi-1',host,domain,op,nonce,Date.now(),ip].join('|');
 const proof=sign(null,Buffer.from(payload),deviceKey(root,address)).toString('base64');
 const out=await transport(host,'/v1','POST',{'content-type':'text/plain','content-length':String(Buffer.byteLength(payload)),'x-srebi-signature':proof},payload);
 if(out.status===403)throw Error('gate-denied');
 if(out.status===409)throw Error('gate-pending');
 ensure(out.status===200);
 const verified=JSON.parse(out.body);
 ensure(verified.ok===true&&verified.op===op&&verified.nonce===nonce&&verified.domain===domain&&internet4(verified.ip));
 if(op==='open')ensure(ip===verified.ip);
 return verified.ip;
}
