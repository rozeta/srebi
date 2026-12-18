import {acknowledge,capability} from './ack.mjs';
// Isolated receiver for a controlled pilot: one local Maildir, known sending
// domains, no onward relay, no attachment URL fetching, no web-app credentials.
import {createSecureServer} from 'node:http2';
import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
import {mkdirSync,openSync,writeFileSync,fsyncSync,closeSync,renameSync,unlinkSync} from 'node:fs';
import {domainName} from '../../core/mail-api.mjs';
import {guard,sha,verifyRequest,newId} from './signature.mjs';
const transferPath='/hmtp/v1/transfer',max=49000000,limit=36000000;
const address=/^[a-z0-9][a-z0-9._+-]{0,63}@[a-z0-9.-]+$/i;
function reply(stream,status,json){
  if(stream.destroyed||stream.closed)return;
  stream.respond({':status':status,'content-type':status===200?'application/json':'application/problem+json','cache-control':'no-store'});
  stream.end(JSON.stringify(json));
}
function problem(why,status){
  return {type:'urn:ietf:params:hmtp:error:'+why,title:why,status,smtpStatus:status>=500||status===429?'4.3.0':'5.7.0'};
}
export function receiver({host,local,permitted,root,key,cert,resolveTxt,receiptKey}){
  if(receiptKey)guard(receiptKey.asymmetricKeyType==='ed25519'&&receiptKey.type==='private');
  host=domainName(host);
  guard(address.test(local)&&host.endsWith('.'+domainName(local.split('@')[1])));
  const allowed=new Set(permitted.map(domainName));
  guard(allowed.size>0);
  for(const d of ['tmp','new','cur'])mkdirSync(join(root,d),{recursive:true,mode:0o700});
  const db=new DatabaseSync(join(root,'.hmtp-dedup.sqlite'));
  db.exec('PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS ledger(scope TEXT PRIMARY KEY, digest TEXT NOT NULL, answer TEXT)');
  const find=db.prepare('SELECT digest,answer FROM ledger WHERE scope=?');
  const reserve=db.prepare('INSERT INTO ledger(scope,digest) VALUES(?,?)');
  const commit=db.prepare('UPDATE ledger SET answer=? WHERE scope=?');
  function store({id,domain,hash,wire,remote}){
    const scope=sha(domain+'\0'+id).toString('hex'),existing=find.get(scope);
    if(existing){
      guard(existing.digest===hash,'id-conflict',409);
      guard(existing.answer,'storage-pending',503);
      return JSON.parse(existing.answer);
    }
    const queueId=newId();
    const answer={queueId,recipients:[{address:local,result:'accepted'}]};
    const src=remote.includes(':')?'IPv6:'+remote:remote;
    const received='Received: from '+domain+' (['+src+'])\r\n\tby '+host+' with HMTP id '+queueId+';\r\n\t'+new Date().toUTCString().replace('GMT','+0000')+'\r\n';
    const name=Date.now()+'.'+queueId+'.'+host;
    const tmp=join(root,'tmp',name);
    reserve.run(scope,hash);
    let moved=false;
    try{
      const fd=openSync(tmp,'wx',0o600);
      try{writeFileSync(fd,Buffer.concat([Buffer.from(received),wire]));fsyncSync(fd)}finally{closeSync(fd)}
      renameSync(tmp,join(root,'new',name));moved=true;
      const dir=openSync(join(root,'new'),'r');try{fsyncSync(dir)}finally{closeSync(dir)}
      commit.run(JSON.stringify(answer),scope);
    }catch{
      if(!moved){
        try{unlinkSync(tmp)}catch{}
        db.prepare('DELETE FROM ledger WHERE scope=? AND answer IS NULL').run(scope);
      }
      guard(false,'storage-failure',503);
    }
    return answer;
  }
  async function accept(body,headers,remote,time){
    const domain=await verifyRequest('https://'+host+transferPath,body,headers,name=>{
      const signer=name.split('._domainkey.')[1];
      guard(allowed.has(signer),'forbidden',403);
      return resolveTxt(name);
    },time);
    guard(allowed.has(domain),'forbidden',403);
    const doc=JSON.parse(body.toString('utf8'));
    const env=doc.envelope,content=doc.message;
    guard(Array.isArray(doc.capabilities??[])&&!(doc.capabilities??[]).length,'unsupported-capability');
    guard(typeof env?.id==='string'&&/^[a-zA-Z0-9_-]{22,64}$/.test(env.id));
    guard(typeof env.from==='string'&&address.test(env.from)&&env.from.split('@')[1]===domain,'sender-not-aligned',403);
    guard(Array.isArray(env.to)&&env.to.length===1&&typeof env.to[0]?.address==='string');
    guard(env.to[0].address===local,'domain-not-served',403);
    guard(content&&Object.keys(content).length===1&&typeof content.data==='string'&&content.data.length<=48000000);
    const wire=Buffer.from(content.data,'base64');
    guard(wire.length<=limit&&wire.toString('base64')===content.data);
    const end=wire.indexOf('\r\n\r\n');
    guard(end>0&&end<65536&&!wire.includes(0));
    const raw=wire.toString('latin1');
    guard(!/(^|[^\r])\n|\r(?!\n)/.test(raw));
    const fields=raw.slice(0,end).replace(/\r\n[ \t]+/g,' ').split('\r\n');
    guard(fields.every(v=>/^[!-9;-~]+:/.test(v)),'invalid-header');
    const from=fields.filter(v=>/^from:/i.test(v));
    guard(from.length===1&&from[0].slice(5).trim()===env.from,'sender-not-aligned',403);
    guard(fields.filter(v=>/^received:/i.test(v)).length<32,'loop-detected');
    return store({id:env.id,domain,hash:sha(body).toString('hex'),wire,remote});
  }
  const server=createSecureServer({key,cert,minVersion:'TLSv1.3',allowHTTP1:false,settings:{maxConcurrentStreams:4,maxHeaderListSize:8192}});
  server.maxConnections=12;
  server.on('sessionError',()=>{});
  server.on('session',s=>{s.setTimeout(15000,()=>s.destroy())});
  let active=0;
  server.on('stream',async(stream,h)=>{
    stream.on('error',()=>{});
    const time=Date.now(),remote=stream.session.socket.remoteAddress||'127.0.0.1';
    if(++active>8){active--;return reply(stream,429,problem('rate-limited',429))}
    try{
      guard(h[':authority']===host&&h[':scheme']==='https','incorrect-target',421);
      if(h[':method']==='GET'&&h[':path']==='/.well-known/hmtp'){
        return reply(stream,200,{versions:{'1':{endpoints:{transfer:{uri:transferPath}}}},limits:{maxMessageSize:limit,maxRequestSize:max,maxIdLength:64},capabilities:receiptKey?{[capability]:true}:{}});
      }
      guard(h[':method']==='POST'&&h[':path']===transferPath,'not-found',404);
      const chunks=[];let bytes=0;
      for await(const chunk of stream){
        bytes+=chunk.length;
        guard(bytes<=max,'request-too-large',413);chunks.push(chunk);
      }
      const challenge=h['postroom-challenge'];
      if(challenge!==undefined)guard(receiptKey&&/^[A-Za-z0-9_-]{22}$/.test(challenge),'unsupported-capability');
      const body=Buffer.concat(chunks);
      const answer=await accept(body,h,remote,time);
      if(challenge)answer.receipt=acknowledge(receiptKey,{host,body,reply:answer,challenge});
      reply(stream,200,answer);
    }catch(e){
      const status=e.status||400;
      try{reply(stream,status,problem(e.why||'invalid-request',status))}catch{}
    }finally{active--}
  });
  server.once('close',()=>db.close());
  return server;
}
