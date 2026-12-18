import {homedir} from 'node:os';
import {windowsPrivate} from './windows.mjs';
import {createCipheriv,createDecipheriv,createHash,createHmac,createPrivateKey,randomBytes,timingSafeEqual,scryptSync} from 'node:crypto';
import {readFileSync,writeFileSync,renameSync,existsSync,openSync,closeSync,fsyncSync,lstatSync,readdirSync,chmodSync,mkdirSync} from 'node:fs';
import {join,relative,resolve,dirname,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const active=new Map(),tag='pr1.';
function requireOK(ok){if(!ok)throw Error('Srebi 보호 저장소를 열 수 없습니다. 원래 키와 권한을 확인해 주세요.')}
function restricted(file){
 const stat=lstatSync(file);
 requireOK(stat.isFile()&&stat.nlink===1);
 if(process.platform==='win32')windowsPrivate(file);
 else requireOK(!(stat.mode&0o077)&&(!process.getuid||stat.uid===process.getuid()));
 return readFileSync(file);
}
export function atomic(file,bytes,verify){
 const stage=file+'.'+randomBytes(12).toString('hex')+'.tmp';
 const fd=openSync(stage,'wx',0o600);
 try{writeFileSync(fd,bytes);fsyncSync(fd)}finally{closeSync(fd)}
 const disk=restricted(stage);
 requireOK(disk.equals(Buffer.from(bytes)));verify?.(disk);
 renameSync(stage,file);
 if(process.platform==='win32')return;
 const dir=openSync(dirname(file),'r');try{fsyncSync(dir)}finally{closeSync(dir)}
}
export function box(master){
 requireOK(Buffer.isBuffer(master)&&master.length===32);
 function seal(scope,data){
  const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',master,nonce);
  cipher.setAAD(Buffer.from('postroom:v1:'+scope));
  const raw=Buffer.concat([cipher.update(data),cipher.final()]);
  return tag+Buffer.concat([nonce,cipher.getAuthTag(),raw]).toString('base64');
 }
 function open(scope,text){
  requireOK(typeof text==='string'&&text.startsWith(tag));
  const b=Buffer.from(text.slice(tag.length),'base64');
  requireOK(b.length>=28&&tag+b.toString('base64')===text);
  const d=createDecipheriv('aes-256-gcm',master,b.subarray(0,12));
  d.setAAD(Buffer.from('postroom:v1:'+scope));d.setAuthTag(b.subarray(12,28));
  return Buffer.concat([d.update(b.subarray(28)),d.final()]);
 }
 // A keyed, device-local identifier prevents matching file names against public hashes.
 function fileId(data){return createHmac('sha256',master).update('postroom:attachment:v1:').update(data).digest('hex')}
 return {seal,open,fileId};
}
export function linuxKeyPath(root){
 const hash=createHash('sha256').update(resolve(root)).digest('hex').slice(0,24);
 return resolve(homedir(),'.config','srebi','keys',hash+'.bin');
}
function systemKey(id,create,root){
 if(process.platform==='linux'&&!process.env.POSTROOM_VAULT_KEY_FILE){
  const file=linuxKeyPath(root),dir=lstatSync(dirname(file));
  requireOK(relative(root,file).startsWith('../')&&dir.isDirectory()&&dir.uid===process.getuid()&&!(dir.mode&0o077));
  return restricted(file);
 }
 if(process.env.POSTROOM_VAULT_KEY_FILE){
  const path=process.env.POSTROOM_VAULT_KEY_FILE;
  requireOK(isAbsolute(path));
  return restricted(path);
 }
 if(process.platform==='win32')return windowsPrivate(root,create?'create-key':'read-key',id);
 requireOK(process.platform==='darwin');
 const r=spawnSync(process.env.SREBI_PYTHON||'python3',['-I','-B',fileURLToPath(new URL('./keychain.py',import.meta.url)),id,create?'create':'read'],{timeout:20000,maxBuffer:1024,stdio:['ignore','pipe','ignore'],env:{PATH:process.env.PATH,HOME:process.env.HOME}});
 requireOK(r.status===0&&r.stdout.length===32);
 return r.stdout;
}
// Remove ephemeral in-process key references when a disposable mailbox closes.
export function releaseVault(root){active.delete(resolve(root))}
export function vault(root){
 root=resolve(root);
 if(active.has(root))return active.get(root);
 const file=join(root,'vault.info');
 if(!existsSync(file))return null;
 return init(root);
}
export function init(root,provider=systemKey){
 root=resolve(root);
 if(active.has(root))return active.get(root);
 if(process.platform==='win32')windowsPrivate(root,'create-directory');
 else mkdirSync(root,{recursive:true,mode:0o700});
 const dir=lstatSync(root);requireOK(dir.isDirectory()&&(!process.getuid||dir.uid===process.getuid()));
 if(process.platform!=='win32')chmodSync(root,0o700);
 if(provider===systemKey&&process.env.POSTROOM_VAULT_KEY_FILE){
  const rel=relative(root,resolve(process.env.POSTROOM_VAULT_KEY_FILE));
  requireOK(rel.startsWith('../')||rel.startsWith('..\\')||isAbsolute(rel));
 }
 const file=join(root,'vault.info'),create=!existsSync(file);
 const info=create?{id:randomBytes(16).toString('hex')}:JSON.parse(restricted(file));
 requireOK(/^[a-f0-9]{32}$/.test(info.id));
 const k=provider(info.id,create,root),v=box(k);
 if(create){
  info.check=v.seal('check',info.id);
  const confirm=provider(info.id,false,root);
  requireOK(timingSafeEqual(k,confirm));
  writeFileSync(file,JSON.stringify(info),{mode:0o600,flag:'wx'});
 }
 requireOK(v.open('check',info.check).toString()===info.id);
 active.set(root,v);return v;
}
const context=(root,file)=>'file:'+relative(resolve(root),resolve(file));
export function secret(root,file){
 const data=restricted(file);
 if(data.subarray(0,tag.length).toString()===tag)return vault(root).open(context(root,file),data.toString());
 requireOK(!existsSync(join(root,'vault.info')));
 return data;
}
export function protect(root,file,bytes){
 const v=vault(root);
 return v?v.seal(context(root,file),bytes):bytes;
}
export function keyfiles(root){
 const paths=[];
 for(const folder of ['signing','http-keys','reply-pilot']){
  const dir=join(root,folder);if(!existsSync(dir))continue;
  requireOK(lstatSync(dir).isDirectory());
  for(const name of readdirSync(dir))if(/^[a-z0-9.-]+\.pem$/.test(name))paths.push(join(dir,name));
 }
 return paths;
}
export function migrateKeys(root){
 const v=vault(root);requireOK(v);
 const paths=keyfiles(root);
 for(const file of paths){
  const scope=context(root,file),data=restricted(file);
  if(data.toString().startsWith(tag)){createPrivateKey(v.open(scope,data.toString()));continue}
  createPrivateKey(data);
  const verify=bytes=>requireOK(timingSafeEqual(v.open(scope,bytes.toString()),data));
  const encrypted=v.seal(scope,data);
  verify(Buffer.from(encrypted));
  atomic(file,encrypted,verify);
  data.fill(0);
 }
 return paths.length;
}
export const readText=(store,key,s)=>store?store.open(key,s).toString('utf8'):s;
export const saveText=(store,key,s)=>store?store.seal(key,s):s;
