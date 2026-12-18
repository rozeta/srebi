// A single explicitly participating correspondent. No redirects, remote SMTP,
// relay or guessing endpoints. The conformance runner accepts loopback only.
import https from 'node:https';
import {checkServerIdentity} from 'node:tls';
import {createHash,X509Certificate} from 'node:crypto';

export const hash=data=>createHash('sha256').update(data).digest('hex');
const base='/mail-origin/v1/';
const tag=wire=>'"'+hash(wire)+'"';
function requireOK(ok,reason){if(!ok)throw Error(reason)}
export function endpoint({name,host,port,key,cert,ca,advertised}){
 const pinned=new X509Certificate(ca);
 requireOK(advertised==='origin-v1 '+hash(pinned.raw),'unsupported origin');
 requireOK(host==='127.0.0.1'&&Number.isInteger(port)&&port>0&&port<=65535,'trial must stay on loopback');
 return (method,path,headers={},body=Buffer.alloc(0))=>new Promise((ok,no)=>{
  const req=https.request({method,path:base+path,host,port,agent:false,
   servername:name,cert,key,ca,minVersion:'TLSv1.3',rejectUnauthorized:true,
   headers:{...headers,'Content-Length':body.length,Connection:'close'},
   checkServerIdentity(_,presented){
    return checkServerIdentity(name,presented)||(!pinned.raw.equals(presented.raw)?Error('site key changed'):undefined);
   }
  },async res=>{
   try{
    const limit=method==='GET'?36000000:0;
    const length=Number(res.headers['content-length']);
    requireOK(Number.isSafeInteger(length)&&length>=0&&length<=limit,'invalid length');
    const chunks=[];let received=0;
    for await(const part of res){
     received+=part.length;requireOK(received<=length,'oversize');chunks.push(part);
    }
    requireOK(received===length&&res.complete,'partial response');
    ok({code:res.statusCode,etag:res.headers.etag,type:res.headers['content-type'],body:Buffer.concat(chunks)});
   }catch(err){res.destroy();no(err)}
  });
  const timeout=setTimeout(()=>req.destroy(Error('origin timeout')),15000);
  req.on('close',()=>clearTimeout(timeout));
  req.on('error',no);req.end(body);
 });
}

export function client(call){
 async function receive(store){
  const reply=await call('GET','next');
  if(reply.code===204)return null;
  const wire=reply.body;
  requireOK(reply.code===200&&reply.type==='message/rfc822'&&wire.length>0&&wire.length<=36000000&&
   reply.etag===tag(wire),'invalid origin response');
  const id=hash(wire);
  // The application returns the content identifier only after verifying its
  // durable copy. A crash here leaves the source available for another pull.
  requireOK(await store(id,wire)===id,'storage not committed');
  const ack=await call('PUT','stored',{'If-Match':reply.etag});
  requireOK(ack.code===204,'storage receipt unconfirmed');
  return id;
 }
 async function deliver(wire,messageID){
  requireOK(Buffer.isBuffer(wire)&&wire.length>0&&wire.length<=36000000,'invalid size');
  requireOK(/^<[a-zA-Z0-9._+-]{1,120}@[a-zA-Z0-9.-]{1,120}>$/.test(messageID),'invalid message id');
  const answer=await call('PUT','delivery/'+hash(messageID),{'Content-Type':'message/rfc822'},wire);
  if(answer.code===409)throw Error('changed submission');
  requireOK([200,201].includes(answer.code)&&answer.etag===tag(wire),'delivery unconfirmed');
  return {accepted:true,duplicate:answer.code===200};
 }
 return {receive,deliver};
}
