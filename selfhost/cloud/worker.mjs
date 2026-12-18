// This Worker only consumes email. The mail decryption key never leaves the receiving device.
const toBase64=bytes=>{
  const b=new Uint8Array(bytes);
  let s='';
  for(let n=0;n<b.length;n+=8192)s+=String.fromCharCode(...b.subarray(n,n+8192));
  return btoa(s);
};
// A single bounded binary value. Each key is freshly generated for one letter.
// Authenticate the routing metadata and wrapped key, then seal ordered chunks
// with unique counters. No MIME or ciphertext base64 expansion in KV.
const wireLimit=25*1024*1024-1024,chunkSize=1048576;
async function largePacket(message,env,addr,id,ts){
 const length=message.rawSize,n=Math.ceil(length/chunkSize);
 const bytes=new Uint8Array(432+length+n*16);
 bytes.set([80,82,48,51]);
 const view=new DataView(bytes.buffer);
 view.setBigUint64(4,BigInt(ts));view.setUint32(12,length);
 const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
 const pub=await crypto.subtle.importKey('spki',decode(env.PUBLIC_KEY),{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
 const raw=crypto.getRandomValues(new Uint8Array(32));
 const key=await crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt']);
 const wrapped=await crypto.subtle.encrypt('RSA-OAEP',pub,raw);raw.fill(0);
 if(wrapped.byteLength!==384)throw Error('Invalid key');
 bytes.set(new Uint8Array(wrapped),16);
 const mac=await crypto.subtle.importKey('raw',decode(env.INGRESS_MAC),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const aad=new TextEncoder().encode(['postroom-v3',id,addr,ts,length,toBase64(wrapped)].join('|'));
 bytes.set(new Uint8Array(await crypto.subtle.sign('HMAC',mac,aad)),400);
 const reader=(message.raw.getReader?message.raw:new Response(message.raw).body).getReader();
 const block=new Uint8Array(chunkSize);
 let used=0,cursor=432,index=0,total=0;
 async function flush(){
  const iv=new Uint8Array(12);new DataView(iv.buffer).setUint32(8,index++);
  const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},key,block.subarray(0,used));
  bytes.set(new Uint8Array(encrypted),cursor);cursor+=encrypted.byteLength;used=0;
 }
 try{
  for(;;){
   const {done,value}=await reader.read();if(done)break;
   total+=value.byteLength;if(total>length)throw Error('Overlong stream');
   for(let i=0;i<value.byteLength;){
    const take=Math.min(value.byteLength-i,chunkSize-used);
    block.set(value.subarray(i,i+take),used);i+=take;used+=take;
    if(used===chunkSize)await flush();
   }
  }
  if(used)await flush();
  if(total!==length||cursor!==bytes.length)throw Error('Short stream');
  return bytes.buffer;
 }finally{block.fill(0);reader.releaseLock()}
}
// A longer-lived, authenticated *attempt* record. Write it first: failure
// between the two puts must not be mistaken for proof of SMTP acceptance.
async function store(env,name,ts,value){
 if(env.RECEIPT_DAYS==='30'){
  const mac=await crypto.subtle.importKey('raw',Uint8Array.from(atob(env.INGRESS_MAC),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const ref='r1.'+ts+'.'+name;
  const bytes=await crypto.subtle.sign('HMAC',mac,new TextEncoder().encode('srebi-observe-v1|'+env.PRIMARY+'|'+ref));
  const tag=Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
  // The collector can validate the key listing without fetching marker values.
  await env.BUFFER.put(ref+'.'+tag,'1',{expirationTtl:2592000});
 }
 await env.BUFFER.put(name,value,{expirationTtl:name.startsWith('m-')?2592000:604800});
}
export default {
  async email(message,env){
    const incoming=message.to.toLowerCase();
    const parts=incoming.match(/^([^+@]+)\+srb[0-9a-f]{32}@([^@]+)$/);
    const bounce=env.SPF_BOUNCES==='v1'&&env.RECEIVE_PROFILE==='screened-v1'&&parts&&parts[1]+'@'+parts[2]===env.PRIMARY;
    const addr=bounce?env.PRIMARY:incoming;
    const primary=addr===env.PRIMARY;
    const general=primary&&env.RECEIVE_PROFILE==='screened-v1';
    if((!primary && addr!==env.RECIPIENT) || (!general&&message.from.toLowerCase()!==env.TEST_FROM)){
      message.setReject('This pilot accepts only the designated test correspondence.');
      return;
    }
    if(!Number.isSafeInteger(message.rawSize)||message.rawSize<1||message.rawSize>wireLimit){
      message.setReject('Message size is unsupported.');
      return;
    }
    const id=(general?'m-':'')+crypto.randomUUID();
    const name=primary&&!general?'p-'+id:id;
    if(message.rawSize>65536){
      const ts=Date.now(),value=await largePacket(message,env,addr,id,ts);
      await store(env,name,ts,value);
      return;
    }
    const raw=await new Response(message.raw).arrayBuffer();
    if(raw.byteLength!==message.rawSize)throw Error('Invalid length');
    const ts=Date.now();
    const encode=s=>new TextEncoder().encode(s);
    const aad=encode(['postroom-v2',id,addr,ts].join('|'));
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const pub=Uint8Array.from(atob(env.PUBLIC_KEY),c=>c.charCodeAt(0));
    const key=await crypto.subtle.importKey('spki',pub,{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
    const secret=crypto.getRandomValues(new Uint8Array(32));
    const dataKey=await crypto.subtle.importKey('raw',secret,'AES-GCM',false,['encrypt']);
    let wrapped,encrypted;
    try{
      wrapped=await crypto.subtle.encrypt('RSA-OAEP',key,secret);
      encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},dataKey,raw);
    }finally{secret.fill(0);new Uint8Array(raw).fill(0)}
    const packet={v:2,ts,iv:toBase64(iv),wrapped:toBase64(wrapped),data:toBase64(encrypted)};
    // Authenticate provenance separately. Anybody can encrypt to a public key.
    const mac=await crypto.subtle.importKey('raw',Uint8Array.from(atob(env.INGRESS_MAC),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    packet.tag=toBase64(await crypto.subtle.sign('HMAC',mac,encode([id,addr,ts,packet.iv,packet.wrapped,packet.data].join('|'))));
    await store(env,name,ts,JSON.stringify(packet));
  }
};
