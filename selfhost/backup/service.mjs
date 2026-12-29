import {join,isAbsolute,dirname,basename} from 'node:path';
import {existsSync,realpathSync,lstatSync,readFileSync,writeFileSync,openAsBlob,mkdtempSync,rmSync,unlinkSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {protect,secret,atomic,vault} from '../security/vault.mjs';
import {recovery,space} from '../security/recovery.mjs';
import {encodeBackup,readBackup,preferences} from '../../public/desk/rescue.js';
import {digest,matches,destination,folder,separate,latestGoogle} from './targets.mjs';
import {homedir} from 'node:os';
import {mkdirSync} from 'node:fs';
import {temporaryDrive,configFile,standardReady,authorizeStandard,installStandard,disconnect} from './google.mjs';
import {open} from 'node:fs/promises';
import {DatabaseSync} from 'node:sqlite';
const day=86400000,uid=()=>randomBytes(16).toString('hex');
function privateCode(path,root,targets){
 if(!isAbsolute(path))throw Error('path');
 const dir=realpathSync(dirname(path));
 separate(dir,realpathSync(root));
 for(const t of targets)if(t.dir)separate(dir,t.dir);
 const s=lstatSync(dir);
 if(process.getuid&&(s.uid!==process.getuid()||s.mode&0o077))throw Error('private');
 if(!/^[a-zA-Z0-9_-]+\.srebi-key$/.test(basename(path)))throw Error('path');
 return join(dir,basename(path));
}
export function backups(root,{clock=Date.now,transport=destination,home=homedir(),authorize=authorizeStandard,install=installStandard,temporary=temporaryDrive}={}){
 const file=join(root,'backup.sealed'),marks=join(root,'preferences.sealed'),lock=join(root,'.backup-lock');
 const load=()=>existsSync(file)?JSON.parse(secret(root,file)):null;
 const save=s=>{
  if(!vault(root))throw Error('vault');
  atomic(file,protect(root,file,JSON.stringify(s)));
 };
 // An OS-backed lock releases on exit, including a crash during upload.
 function acquire(){
  if(existsSync(lock)&&(!lstatSync(lock).isFile()||lstatSync(lock).nlink!==1))throw Error('lock');
  const db=new DatabaseSync(lock);
  try{db.exec('PRAGMA busy_timeout=0; BEGIN IMMEDIATE');return db}
  catch{db.close();throw Error('busy')}
 }
 function busy(){
  try{acquire().close();return false}catch{return true}
 }
 async function exclusive(fn){
  if(!vault(root))throw Error('vault');
  const db=acquire();
  try{return await fn()}finally{db.close()}
 }
 let linking=false;
 function privateDir(name){
  const dir=join(home,name);
  if(!existsSync(dir))mkdirSync(dir,{mode:0o700});
  const d=lstatSync(dir);
  if(!d.isDirectory()||process.getuid&&(d.uid!==process.getuid()||d.mode&0o077))throw Error('private');
  return dir;
 }
 function status(){
  try{
   const s=load();
   const info={standardReady:standardReady(),linked:existsSync(configFile(root,'standard')),personal:existsSync(configFile(root)),linking};
   if(!s)return {configured:false,...info};
   return {configured:true,...info,enabled:s.enabled,waitingForMail:!!s.waitingForMail,autoKey:s.autoKey,busy:busy(),preferences:existsSync(marks),
    targets:s.targets.map(t=>{
     const last=t.items.at(-1);
     return {kind:t.kind,paused:!!t.paused,last:last?.created,count:last?.count,attachments:last?.attachments,bytes:last?.bytes,
      settings:!!last?.settings,versions:t.items.length,failed:!!t.failed,cleanup:!!t.cleanup};
    })};
  }catch{return {configured:false,damaged:true}}
 }
 function configure({path,drive=false,codeFile,standard=false,automatic=false},state){
   const current=load(),target=standard?{kind:'standard'}:drive?{kind:'drive'}:folder(path);
   if(target.kind==='folder')separate(realpathSync(root),target.dir);
   else if(!state&&!existsSync(configFile(root,target.kind)))throw Error('access');
   const s=current||{code:randomBytes(32).toString('hex').match(/.{8}/g).join('-'),targets:[]};
   if(state&&s.standardAccount&&s.standardAccount!==state.email)throw Error('account');
   if(!current&&automatic){
    const dir=privateDir('Srebi-Recovery-Key');
    s.autoKey='recovery-'+uid().slice(0,12)+'.srebi-key';
    codeFile=join(dir,s.autoKey);
   }
   if(!current||codeFile){
    const k=privateCode(codeFile,root,[...s.targets,target]);
    writeFileSync(k,s.code+'\n',{mode:0o600,flag:'wx',flush:true});
    if(readFileSync(k,'utf8').trim()!==s.code)throw Error('private');
    (s.keyDirs??=[]).push(dirname(k));
   }
   for(const d of s.keyDirs)if(target.dir)separate(d,target.dir);
   if(!s.targets.some(t=>t.kind===target.kind&&t.dir===target.dir)){
    s.targets.push({...target,id:uid(),items:[]});
   }
   if(state){
    install(root,state);
    s.standardAccount=state.email;
   }
   if(target.kind!=='folder')for(const t of s.targets)if(t.kind!=='folder')t.paused=t.kind!==target.kind;
   s.enabled=true;save(s);
 }
 function setup(options){return exclusive(()=>configure(options))}
 async function choose(action){
  if(linking)throw Error('busy');
  if(action==='connect-standard'){
   linking=true;
   try{
    if(!vault(root))throw Error('vault');
    const state=await authorize(root);
    return await exclusive(()=>configure({standard:true,automatic:true},state));
   }finally{linking=false}
  }
  return exclusive(()=>{
   if(action==='use-standard')return configure({standard:true,automatic:true});
   if(action==='use-drive')return configure({drive:true,automatic:true});
   if(action==='add-folder')return configure({path:privateDir('Srebi-Backups'),automatic:true});
   if(!['disconnect-standard','disconnect-drive','folder-only'].includes(action))throw Error('action');
   const s=load(),kind=action.slice('disconnect-'.length);
   if(action==='folder-only'&&!s?.targets.some(t=>t.kind==='folder'))throw Error('folder');
   if(s){
    for(const t of s.targets)if(t.kind!=='folder'&&(action==='folder-only'||t.kind===kind))t.paused=true;
    if(!s.targets.some(t=>!t.paused))s.enabled=false;
    save(s);
   }
   if(action!=='folder-only')disconnect(root,kind);
  });
 }
 async function recoverGoogle(consume){
  if(linking||!vault(root))throw Error('busy');
  linking=true;
  try{
   const request=await temporary(root);
   const temp=mkdtempSync(join(root,'.retrieve-')),path=join(temp,'download');
   try{
    const remote=await latestGoogle(request,path);
    const s=load(),target=s?.targets.find(t=>t.kind==='standard');
    const receipt=target?.items.find(item=>item.id===remote.id);
    // A login alone must never expose the recovery code. Only unlock a
    // locally verified receipt after interactive consent from this device.
    if(receipt&&existsSync(configFile(root,'standard'))&&target.folder===remote.folder&&
      receipt.name===remote.name&&matches(receipt,remote)&&remote.bytes<=32*1024*1024){
     const letters=[];
     const info=await readBackup(await openAsBlob(path),s.code,m=>{letters.push(m)});
     if(info.created!==receipt.created||info.count!==receipt.count||info.attachments!==receipt.attachments)throw Error('integrity');
     await consume(null,{info,letters});
    }else await consume(path);
   }finally{rmSync(temp,{recursive:true,force:true})}
  }finally{linking=false}
 }
 function remember(data){
  if(!load()?.enabled)return;
  const text=JSON.stringify(preferences(data));
  if(text==='null')throw Error('preferences');
  if(!existsSync(marks)||secret(root,marks).toString()!==text)atomic(marks,protect(root,marks,text));
 }
 async function verify(path,s,item){
  if(!matches(await digest(path),item))throw Error('integrity');
  const summary=await readBackup(await openAsBlob(path),s.code);
  if(summary.created!==item.created||summary.count!==item.count||summary.attachments!==item.attachments)throw Error('integrity');
 }
 async function snapshot(dir,s,now){
  const store=recovery(root),src=join(dir,'encrypted');
  // Empty is normal before the first letter. Never mask a missing archive
  // after success, a failed read, or orphaned attachment data.
  if(s.targets.every(t=>!t.items.length&&!t.failed)){
   const {count,files}=store.usage();
   if(!count&&!files)return null;
  }
  const prefs=existsSync(marks)?JSON.parse(secret(root,marks)):null;
  const fh=await open(src,'wx',0o600);
  try{
   for await(const part of encodeBackup(s.code,store.entries(),prefs,now)){
    if(space(root).hold)throw Error('disk');
    await fh.writeFile(part);
   }
   await fh.sync();
  }finally{await fh.close()}
  const summary=await readBackup(await openAsBlob(src),s.code);
  if(!summary.count||summary.count!==store.usage().count)throw Error('incomplete');
  return {src,item:{...await digest(src),count:summary.count,attachments:summary.attachments,created:now,settings:!!prefs}};
 }
 function tick(force=false){
  const config=load(),now=clock();
  const due=t=>!t.paused&&(force||((!t.items.length||now-t.items.at(-1).created>=day)&&(!t.failed||now-t.failed>=3600000)));
  if(!config?.enabled||!config.targets.some(due))return;
  return exclusive(async()=>{
   const s=load();
   if(!s?.enabled)return;
   const todo=s.targets.filter(due);if(!todo.length)return;
   const tmp=mkdtempSync(join(root,'.snapshot-'));
   try{
    let snap;
    try{snap=await snapshot(tmp,s,now)}
    catch{delete s.waitingForMail;for(const t of todo)t.failed=now;save(s);return}
    if(!snap){
     if(!s.waitingForMail){s.waitingForMail=true;save(s)}
     return;
    }
    delete s.waitingForMail;
    for(const t of todo){
     const item={...snap.item,name:'srebi-'+now+'-'+uid()+'.srebi'};
     let dest;
     try{
      dest=await transport(root,t,()=>save(s));
      await dest.put(snap.src,item);
      const downloaded=join(tmp,uid());
      await dest.get(item,downloaded);
      await verify(downloaded,s,item);
      unlinkSync(downloaded);
     }catch{t.failed=now;save(s);continue}
     t.items.push(item);t.failed=0;t.cleanup=false;
     save(s); // Never retire anything without a durable receipt for this version.
     for(const old of [...t.items]){
      if(old===item||old.created>=now-30*day)continue;
      try{await dest.retire(old);t.items.splice(t.items.indexOf(old),1)}
      catch{t.cleanup=true}
     }
     save(s);
    }
   }finally{rmSync(tmp,{recursive:true,force:true})}
  });
 }
 function download(kind,path){
  return exclusive(async()=>{
   const s=load(),t=s.targets.find(t=>t.kind===kind),item=t.items.at(-1);
   if(!item||!isAbsolute(path)||existsSync(path))throw Error('file');
   const dest=await transport(root,t,()=>save(s));
   await dest.get(item,path);
   await verify(path,s,item);
   return {count:item.count,attachments:item.attachments,bytes:item.bytes};
  });
 }
 function enable(on){
  return exclusive(()=>{const s=load();if(!s||on&&!s.targets.some(t=>!t.paused))throw Error('setup');s.enabled=on===true;save(s)});
 }
 return {status,setup,choose,recoverGoogle,remember,enable,download,tick};
}
