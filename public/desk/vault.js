import {marksFrom,markData,applyChanges} from './workspace.js';
import {normalizeDomain} from './block.js';
import {validFiles,rememberFile,fileInfo,filePolicy,bytesOf} from './attachments.js';
// Device mode uses a non-exportable WebCrypto key in this browser. Password mode
// removes that key from the store and requires a secret on each new session.
const utf8=new TextEncoder(),text=new TextDecoder('utf-8',{fatal:true});
const bytes=n=>crypto.getRandomValues(new Uint8Array(n));
function binary(buf){
 const b=buf instanceof Uint8Array?buf:new Uint8Array(buf);if(b.toBase64)return b.toBase64();let str='';
 for(let i=0;i<b.length;i+=8192)str+=String.fromCharCode(...b.subarray(i,i+8192));
 return btoa(str);
}
function unbinary(s,max){
 if(typeof s!=='string'||s.length>max||s.length%4||!/^[A-Za-z0-9+/]+={0,2}$/.test(s))throw Error('암호문을 확인해 주세요.');
 return Uint8Array.from(atob(s),x=>x.charCodeAt(0));
}
async function derive(password,salt){
 if(typeof password!=='string'||password.length<12||password.length>256)throw Error('암호는 12~256자로 입력해 주세요.');
 const key=await crypto.subtle.importKey('raw',utf8.encode(password),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',iterations:600000,salt},key,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function encrypt(key,scope,val){
 const iv=bytes(12),data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:utf8.encode(scope)},key,utf8.encode(JSON.stringify(val)));
 return {iv:binary(iv),cipher:binary(data)};
}
async function decrypt(key,scope,row){
 const iv=unbinary(row.iv,16);
 if(iv.length!==12)throw Error('암호문을 확인해 주세요.');
 return JSON.parse(text.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:utf8.encode(scope)},key,unbinary(row.cipher,64000000))));
}
export async function backup(mail,password){
 const salt=bytes(16);
 const archive={format:'postroom-v2',salt:binary(salt),...await encrypt(await derive(password,salt),'postroom-v2',mail)};
 if(archive.cipher.length>63000000)throw Error('한 번에 백업할 수 있는 크기를 초과했어요.');
 return archive;
}
export async function restore(data,password){
 if(data?.format!=='postroom-v2')throw Error('암호화된 Srebi 백업이 필요해요.');
 const salt=unbinary(data.salt,24);
 if(salt.length!==16)throw Error('백업 파일 형식을 확인해 주세요.');
 const mail=await decrypt(await derive(password,salt),'postroom-v2',data);
 if(!Array.isArray(mail)||mail.length>50000||!mail.every(valid))throw Error('백업 데이터가 올바르지 않아요.');
 return mail;
}
export function valid(m){
 return !!m&&typeof m==='object'&&typeof m.id==='string'&&/^[a-zA-Z0-9_-]{1,128}$/.test(m.id)&&
 ['inbox','sent','draft','quarantine'].includes(m.folder)&&Number.isSafeInteger(m.created)&&typeof m.body==='string'&&m.body.length<=200000&&
 (!m.flags||Array.isArray(m.flags)&&m.flags.length<=32&&m.flags.every(f=>typeof f==='string'&&f.length<=160))&&
 ['subject','from','to','replyTo','inReplyTo','messageId','deliveredTo','authentication','transport','state','detail'].every(k=>m[k]==null||typeof m[k]==='string'&&m[k].length<=1600&&!/[\r\n\x00]/.test(m[k]))&&
 (!m.attachments||validFiles(m.attachments));
}
function transaction(db,mode,run){
 return new Promise((ok,no)=>{
  const separate=db.objectStoreNames.contains('protection');
  const t=db.transaction(separate?['mail','protection']:['mail'],mode,mode==='readwrite'?{durability:'strict'}:{});
  let result;const done=v=>result=v;
  t.oncomplete=()=>ok(result);t.onabort=()=>no(Error('저장소가 변경됐어요. 새로고침 후 다시 시도해 주세요.'));
  try{run(t.objectStore('mail'),t.objectStore(separate?'protection':'mail'),done,t)}catch(e){t.abort();no(e)}
 });
}
export async function openMailbox(id,progress=()=>{}){
 progress("기존 브라우저 메일함 연결 중");
 const db=await new Promise((ok,no)=>{
  const req=indexedDB.open('postroom-'+id);
  req.onupgradeneeded=()=>{
   for(const name of ['mail','protection'])if(!req.result.objectStoreNames.contains(name))req.result.createObjectStore(name,{keyPath:'id'});
  };
  req.onblocked=()=>no(Error('열려 있는 다른 Srebi 탭을 닫고 다시 시도해 주세요.'));
  req.onerror=()=>no(req.error);req.onsuccess=()=>ok(req.result);
 });
 db.onversionchange=()=>db.close();
 progress('암호화 상태 확인 중');
 const marker=db.objectStoreNames.contains('protection')?'vault':'!postroom-vault-v2';
 const range=IDBKeyRange.lowerBound('-'); // !file-* and the fallback vault marker sort before mail IDs.
 const snapshot=()=>transaction(db,'readonly',(m,p,done)=>{const a=m.getAll(range),b=p.get(marker);b.onsuccess=()=>done({rows:a.result,meta:b.result})});
 let {meta}=await snapshot(),key=meta?.key,indexKey,usage={used:0,saved:0,files:0,limit:meta?.limit||0};
 const scope=(stamp,name)=>JSON.stringify(['postroom-mail-2',id,stamp,name]);
 const importIndex=seed=>crypto.subtle.importKey('raw',unbinary(seed,44),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const idFor=async(k,raw)=>'!file-'+binary(await crypto.subtle.sign('HMAC',k,raw));
 async function encode(k,s,index,m,blobs){
  if(!valid(m))throw Error('메일 형식과 첨부 용량을 확인해 주세요.');
  const refs=[],letter={...m};
  if(m.attachments){
   letter.attachments=[];
   for(const file of m.attachments){
    const raw=bytesOf(file.data),ref=await idFor(index,raw);
    if(binary(raw)!==file.data)throw Error('올바른 첨부 데이터가 아니에요.');
    if(!blobs.has(ref)){
     const iv=bytes(12),aad=utf8.encode(scope(s,ref));
     const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad},k,raw);
     blobs.set(ref,{id:ref,iv,cipher});
    }
    refs.push({ref,size:raw.length,allowed:filePolicy(file)});
    letter.attachments.push({...file,data:null});
   }
  }
  return {id:m.id,v:3,refs:refs.map(({ref,size})=>({ref,size})),...await encrypt(k,scope(s,m.id),{letter,refs})};
 }
 async function load(k,s,index,info,blobs){
  const row=blobs?.get(info.ref)||await transaction(db,'readonly',(store,p,done)=>{
   const q=store.get(info.ref);q.onsuccess=()=>done(q.result);
  });
  if(!row||row.cipher.byteLength!==info.size+16)throw Error('첨부 사본을 확인할 수 없어요.');
  const raw=await crypto.subtle.decrypt({name:'AES-GCM',iv:row.iv,additionalData:utf8.encode(scope(s,info.ref))},k,row.cipher);
  if(await idFor(index,raw)!==info.ref)throw Error('첨부 대조에 실패했어요.');
  return binary(raw);
 }
 async function read(k,s,index,row,lazy=false,blobs){
  const payload=await decrypt(k,scope(s,row.id),row);
  if(row.v!==3){
   if(payload.id!==row.id)throw Error('저장된 편지와 번호가 일치하지 않아요.');
   return payload;
  }
  const {letter,refs}=payload;
  if(letter.id!==row.id||refs.length!==(letter.attachments?.length||0)||
    JSON.stringify(refs.map(({ref,size})=>({ref,size})))!==JSON.stringify(row.refs))throw Error('첨부 목록이 일치하지 않아요.');
  for(const [i,info] of refs.entries()){
   const a=letter.attachments[i];
   if(lazy)rememberFile(a,{...info,stamp:s});
   else a.data=await load(k,s,index,info,blobs);
  }
  return letter;
 }
 async function materialize(file){
  const info=fileInfo(file);
  if(!info)return file;
  if(!key||info.stamp!==meta.stamp)throw Error('메일함을 다시 열어 주세요.');
  const data=await load(key,meta.stamp,indexKey,info);
  if(!key||info.stamp!==meta.stamp)throw Error('메일함이 잠겼어요.');
  return {...file,data};
 }
 async function expand(m){
  return m.attachments?{...m,attachments:await Promise.all(m.attachments.map(materialize))}:m;
 }
 function measure(rows,limit){
  const refs=new Set();let used=0,saved=0;
  for(const row of rows){
   used+=row.cipher?.length||0;
   for(const {ref,size} of row.refs||[]){
    if(refs.has(ref))saved+=size;
    else {refs.add(ref);used+=size+28}
   }
  }
  return {refs,stats:{used,saved,limit,files:refs.size}};
 }
 async function write(rows,blobs,newMeta,previous,ignore=false,limit){
  let failure;
  try{
   const current=await transaction(db,'readwrite',(mail,p,done,t)=>{
    const all=mail.getAll(range),q=p.get(marker);
    q.onsuccess=()=>{
     const stored=q.result;
     if(stored?.stamp!==meta?.stamp||previous&&(stored?.marks?.cipher!==newMeta.priorMarks||JSON.stringify(all.result)!==JSON.stringify(previous))){t.abort();return}
     const next={...(newMeta||stored),limit:limit??stored?.limit??0};
     delete next.priorMarks;
     const before=measure(all.result,next.limit),map=new Map(all.result.map(r=>[r.id,r]));
     for(const row of rows)if(!ignore||!map.has(row.id))map.set(row.id,row);
     const after=measure(map.values(),next.limit);
     if(next.limit&&after.stats.used>next.limit&&(limit!==undefined||after.stats.used>before.stats.used)){
      failure=Error('메일함 한도를 초과해요. 저장 공간 설정에서 한도를 늘려 주세요.');t.abort();return;
     }
     if(newMeta||limit!==undefined)p.put(next);
     for(const row of rows)if(map.get(row.id)===row)mail.put(row);
     for(const [ref,value] of blobs)if(after.refs.has(ref))mail.put(value);
     for(const ref of before.refs)if(!after.refs.has(ref))mail.delete(ref);
     done({stats:after.stats,meta:next});
    };
   });
   usage=current.stats;return current.meta;
  }catch(e){throw failure||e}
 }
 async function rebuild(next,nextKey){
  const old=await snapshot(),rows=[],blobs=new Map();
  if(old.meta?.stamp!==meta?.stamp||meta&&!key)throw Error('다시 열어 주세요.');
  const seed=binary(bytes(32)),index=await importIndex(seed);
  next.seed=await encrypt(nextKey,scope(next.stamp,'!seed'),seed);
  if(old.meta?.marks){
   next.priorMarks=old.meta.marks.cipher;
   next.marks=await encrypt(nextKey,scope(next.stamp,'!marks'),await decrypt(key,scope(meta.stamp,'!marks'),old.meta.marks));
  }
  for(const oldRow of old.rows){
   const m=meta?await read(key,meta.stamp,indexKey,oldRow):oldRow;
   const row=await encode(nextKey,next.stamp,index,m,blobs);
   if(JSON.stringify(await read(nextKey,next.stamp,index,row,false,blobs))!==JSON.stringify(m))throw Error('암호화 검증 실패');
   rows.push(row);
  }
  meta=await write(rows,blobs,next,old.rows);key=nextKey;indexKey=index;
 }
 async function rotate(password){
  const next={id:marker,stamp:crypto.randomUUID()};
  let nextKey;
  if(password!==undefined){
   const salt=bytes(16);next.salt=binary(salt);nextKey=await derive(password,salt);
  }else{
   nextKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
   next.key=nextKey;
  }
  next.check=await encrypt(nextKey,scope(next.stamp,'!check'),id);
  await rebuild(next,nextKey);
 }
 async function prepare(){
  if(meta.seed)indexKey=await importIndex(await decrypt(key,scope(meta.stamp,'!seed'),meta.seed));
  else{
   const next={...meta,stamp:crypto.randomUUID()};
   next.check=await encrypt(key,scope(next.stamp,'!check'),id);
   await rebuild(next,key);
  }
 }
 if(!meta){progress('기존 메일 암호화 및 전후 대조 중');await rotate()}
 else if(key)await prepare();
 async function unlock(pass){
  const trial=await derive(pass,unbinary(meta.salt,24));
  if(await decrypt(trial,scope(meta.stamp,'!check'),meta.check)!==id)throw Error();
  key=trial;
  try{await prepare()}catch(e){key=null;throw e}
 }
 async function save(ms,ignore){
  if(!key)throw Error('메일함이 잠겼어요.');
  const k=key,s=meta.stamp,index=indexKey,rows=[],blobs=new Map();
  for(const m of ms)rows.push(await encode(k,s,index,await expand(m),blobs));
  if(k!==key||s!==meta.stamp)throw Error('메일함이 변경됐어요.');
  await write(rows,blobs,null,null,ignore);
 }
 // Per-browser view preferences stay separate from the letter and its receipt.
 // A concurrent tab may change another flag while WebCrypto is in flight.
 async function marks(field,message,value){
  const k=key,stamp=meta.stamp;
  if(field==='blocked'&&(!message||normalizeDomain(message)!==message||typeof value!=='boolean'))throw Error('잘못된 표시예요.');
  for(let attempt=0;attempt<4;attempt++){
   const saved=await transaction(db,'readonly',(_,p,done)=>{
    const q=p.get(marker);q.onsuccess=()=>done(q.result);
   });
   if(!k||k!==key||saved.stamp!==stamp)throw Error('메일함을 다시 열어 주세요.');
   const aad=scope(stamp,'!marks');
   const data=saved.marks?await decrypt(k,aad,saved.marks):{};
   const state=marksFrom(data);
   if(k!==key)throw Error('메일함이 잠겼어요.');
   if(field===undefined)return state;
   let undo=[];
   if(field==='blocked'){
    if(state.blocked.has(message)===value)return state;
    if(value&&state.blocked.size>=500)throw Error('차단 목록은 최대 500개까지 저장할 수 있어요.');
    if(value)state.blocked.add(message);else state.blocked.delete(message);
   }else{
    undo=applyChanges(state,field==='batch'?message:[{field,id:message,value}]);
    if(!undo.length)return field==='batch'?{state,undo}:state;
   }
   const sealed=await encrypt(k,aad,markData(state));
   const ok=await transaction(db,'readwrite',(_,p,done)=>{
    const q=p.get(marker);
    q.onsuccess=()=>{
     const row=q.result;
     if(k!==key||row.stamp!==stamp||row.marks?.cipher!==saved.marks?.cipher)return;
     p.put({...row,marks:sealed});done(true);
    };
   });
   if(ok)return field==='batch'?{state,undo}:state;
  }
  throw Error('메일 표시가 변경됐어요. 다시 시도해 주세요.');
 }
 return {id,rotate,unlock,marks,materialize,expand,get usage(){return usage},get locked(){return !key},get password(){return !!meta.salt},
  close(){key=null;indexKey=null;db.close()},
  async setLimit(limit){
   if(!key||!Number.isSafeInteger(limit)||limit<0||limit>1000000*1048576)throw Error('메일함 용량을 확인하세요.');
   await write([],new Map(),null,null,false,limit);
  },
  put:m=>save([m],false),merge:ms=>save(ms,true),
  async all(lazy=false){
   const {rows,meta:stored}=await snapshot();
   if(!key||stored.stamp!==meta.stamp)throw Error('메일함을 다시 열어 주세요.');
   usage=measure(rows,stored.limit||0).stats;
   const result=[];for(const row of rows)result.push(await read(key,meta.stamp,indexKey,row,lazy));return result;
  }};
}
// A browser can queue an IndexedDB open indefinitely behind an older window.
// New delivery must not depend on closing it. Never discard or clear the old DB.
export async function resilientMailbox(id,progress,onImported){
 const marker='postroom-resume-'+id;
 let state=localStorage.getItem(marker);
 if(!state&&typeof indexedDB.databases==='function'){
  const names=await indexedDB.databases().catch(()=>[]);
  if(names.some(d=>d.name==='postroom-delivery-'+id))state='waiting';
 }
 const pending=state==='done'?null:openMailbox(id,state?undefined:progress);
 if(!state){
  let timer;
  try{
   const primary=await Promise.race([pending,new Promise(done=>{timer=setTimeout(()=>done(null),3500)})]);
   if(primary)return primary;
  }finally{clearTimeout(timer)}
  state='waiting';
  localStorage.setItem(marker,state);
 }
 pending?.catch(()=>{});
 const live=await openMailbox('delivery-'+id,progress);
 Object.defineProperty(live,'account',{value:id});
 if(state==='done')return live;
 live.previous='waiting';
 let previous;
 let running=false;
 live.mergePrevious=async function(password){
  if(!previous||live.locked||running)return;
  running=true;
  try{
   if(previous.locked){
    if(!password){live.previous='locked';onImported();return}
    await previous.unlock(password);
   }
   const old=await previous.all();
   await live.merge(old);
   const have=new Set((await live.all()).map(m=>m.id));
   if(!old.every(m=>have.has(m.id)))throw Error('메일 이전을 재시도하세요.');
   localStorage.setItem(marker,'done');
   previous.close();previous=null;live.previous='done';
   onImported();
  }finally{running=false}
 };
 pending.then(async legacy=>{previous=legacy;await live.mergePrevious()}).catch(()=>{live.previous='error';onImported()});
 return live;
}
