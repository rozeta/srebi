// Proof of possession is bound to a method, resource and body. No cookie shared
// with other localhost ports and no readable API token in browser storage.
let handle;
function base64(bytes){return btoa(String.fromCharCode(...new Uint8Array(bytes)))}
async function device(){
 const db=await new Promise((ok,no)=>{
  const r=indexedDB.open('postroom-pairing',1);
  r.onupgradeneeded=()=>r.result.createObjectStore('device');
  r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error);
 });
 try{
  const key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']);
  return await new Promise((ok,no)=>{
   const tx=db.transaction('device','readwrite'),s=tx.objectStore('device'),r=s.get('active');
   r.onsuccess=()=>{if(!r.result)s.add(key,'active')};
   tx.oncomplete=()=>ok(r.result||key);tx.onabort=()=>no(tx.error);
  });
 }finally{db.close()}
}
export async function proof(method,path,body){
 if(location.hostname!=='127.0.0.1'&&location.hostname!=='localhost')return {};
 const key=await(handle??=device()),nonce=Date.now()+'.'+crypto.randomUUID();
 const bytes=new TextEncoder().encode([location.origin,method,path,nonce,body??''].join('\n'));
 const sign=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key.privateKey,bytes);
 return {'X-Postroom-Key':base64(await crypto.subtle.exportKey('spki',key.publicKey)),
 'X-Postroom-Nonce':nonce,'X-Postroom-Proof':base64(sign)};
}
