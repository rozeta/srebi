import {createPublicKey,verify} from 'node:crypto';
import {readFileSync,existsSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
export function pairing(dir,origin,clock=Date.now,pin=undefined){
 if(pin!==undefined&&(typeof pin!=='string'||pin.length!==124))throw Error('등록한 브라우저가 필요합니다.');
 const file=pin===undefined?join(dir,'browser.pub'):null;
 const used=new Map(),opened=clock();
 let enrolled=pin??(existsSync(file)?readFileSync(file,'utf8'):null);
 return function check(method,path,h,body){
  try{
   if(h['sec-fetch-site']!=='same-origin'||(method!=='GET'&&h.origin!==origin))return false;
   const nonce=h['x-postroom-nonce'],proof=h['x-postroom-proof'],input=h['x-postroom-key'];
   const now=clock();
   if(typeof nonce!=='string'||!/^\d{13}\.[0-9a-f-]{36}$/.test(nonce)||Number(nonce.split('.')[0])<opened||Math.abs(now-Number(nonce.split('.')[0]))>60000)return false;
   for(const [n,t] of used)if(t<now-125000)used.delete(n);
   if(used.has(nonce)||used.size>=600||input?.length!==124||proof?.length!==88)return false;
   if(enrolled?enrolled!==input:method!=='GET'||path!=='/api/v1/state'||now-opened>300000)return false;
   const key=createPublicKey({key:Buffer.from(input,'base64'),format:'der',type:'spki'});
   if(key.asymmetricKeyType!=='ec'||key.asymmetricKeyDetails.namedCurve!=='prime256v1')return false;
   const bytes=Buffer.from([origin,method,path,nonce,body.toString('utf8')].join('\n'));
   if(!verify('sha256',bytes,{key,dsaEncoding:'ieee-p1363'},Buffer.from(proof,'base64')))return false;
   if(!enrolled){writeFileSync(file,input,{flag:'wx',mode:0o600});enrolled=input}
   used.set(nonce,now);return true;
  }catch{return false}
 };
}
