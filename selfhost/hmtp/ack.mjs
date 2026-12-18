// Private Postroom extension. The receiving operator's Ed25519 public key must
// be pinned out of band. Never take the verification key from the reply.
import {sign,verify,createPublicKey} from 'node:crypto';
import {sha,guard} from './signature.mjs';
export const capability='postroom-receipt-v1';
export function parsePin(value){
 guard(typeof value==='string'&&/^[A-Za-z0-9_-]{43}$/.test(value),'invalid-receipt-key',422);
 const key=createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:value},format:'jwk'});
 guard(key.export({format:'jwk'}).x===value,'invalid-receipt-key',422);return key;
}
function data({host,body,reply,challenge,time}){
 const r=reply.recipients?.[0],env=JSON.parse(body.toString('utf8')).envelope;
 guard(/^[a-zA-Z0-9_-]{22}$/.test(challenge)&&/^[a-zA-Z0-9_-]{22}$/.test(reply.queueId));
 guard(reply.recipients.length===1&&r.result==='accepted'&&r.address===env.to[0].address);
 return Buffer.from(JSON.stringify([capability,host,env.id,sha(body).toString('base64url'),r.address,r.result,reply.queueId,challenge,time]));
}
export function acknowledge(key,request,time=Date.now()){
 guard(key.asymmetricKeyType==='ed25519');
 return {time,signature:sign(null,data({...request,time}),key).toString('base64url')};
}
export function verified(key,request,clock=Date.now()){
 try{
  const {time,signature}=request.reply.receipt;
  if(!Number.isSafeInteger(time)||Math.abs(clock-time)>120000||!/^[A-Za-z0-9_-]{86}$/.test(signature))return false;
  const sig=Buffer.from(signature,'base64url');
  return key.asymmetricKeyType==='ed25519'&&signature===sig.toString('base64url')&&verify(null,data({...request,time}),key,sig);
 }catch{return false}
}
