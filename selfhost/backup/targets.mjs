import {join,resolve,relative,isAbsolute,sep} from 'node:path';
import {openAsBlob,lstatSync,realpathSync,constants,unlinkSync,copyFileSync,createReadStream,createWriteStream} from 'node:fs';
import {pipeline} from 'node:stream/promises';
import {createHash} from 'node:crypto';
import {connect} from './google.mjs';

export async function digest(path){
 const s=lstatSync(path);
 if(!s.isFile()||s.nlink!==1)throw Error('file');
 const sum=createHash('sha256');
 for await(const b of createReadStream(path,{flags:constants.O_RDONLY|(constants.O_NOFOLLOW||0)}))sum.update(b);
 return {sha256:sum.digest('hex'),bytes:s.size};
}
export const matches=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256;
export function separate(a,b){
 const outside=(p,q)=>{const d=relative(p,q);return d==='..'||d.startsWith('..'+sep)||isAbsolute(d)};
 if(!outside(a,b)||!outside(b,a))throw Error('separate');
}
export function folder(path){
 if(!isAbsolute(path)||!lstatSync(path).isDirectory())throw Error('folder');
 const dir=realpathSync(path),s=lstatSync(dir,{bigint:true});
 return {kind:'folder',dir,dev:String(s.dev),ino:String(s.ino)};
}
function local(target){
 const f=folder(target.dir);
 if(f.dev!==target.dev||f.ino!==target.ino||f.dir!==target.dir)throw Error('folder');
 const path=item=>{
  if(!/^srebi-\d{13}-[a-f0-9]{32}\.srebi$/.test(item.name))throw Error('file');
  return join(f.dir,item.name);
 };
 return {
  async put(file,item){copyFileSync(file,path(item),constants.COPYFILE_EXCL)},
  async get(item,dest){
   const src=path(item),s=lstatSync(src);
   if(!s.isFile()||s.size!==item.bytes||s.nlink!==1)throw Error('file');
   copyFileSync(src,dest,constants.COPYFILE_EXCL);
  },
  async retire(item){
   const file=path(item);
   try{
    if(!matches(await digest(file),item))throw Error('changed');
    unlinkSync(file);
   }catch(e){if(e.code!=='ENOENT')throw e}
  }
 };
}

const base='https://www.googleapis.com/drive/v3/files';
const fileURL=id=>{
 if(!/^[\w-]{5,256}$/.test(id))throw Error('id');
 return base+'/'+id;
};
const json=(body,method='POST')=>({method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
const fields='id,name,mimeType,trashed,shared,ownedByMe,parents,appProperties,size,sha256Checksum';
export async function googleTarget(request,target,save){
 const tag={srebi:target.id},type='application/vnd.google-apps.folder';
 const meta=async id=>(await request(fileURL(id)+'?fields='+fields)).json();
 function owned(row){
  if(!row.ownedByMe||row.shared||row.trashed||row.appProperties?.srebi!==target.id)throw Error('owner');
 }
 if(!target.folder){
  const row=await (await request(base+'?fields='+fields,json({name:'Srebi Backups '+target.id.slice(0,8),mimeType:type,appProperties:tag}))).json();
  owned(row);fileURL(row.id);target.folder=row.id;save();
 }
 const dir=await meta(target.folder);
 owned(dir);if(dir.mimeType!==type)throw Error('folder');
 async function verify(item){
  const row=await meta(item.id);
  owned(row);
  if(row.id!==item.id||row.name!==item.name||row.parents?.length!==1||row.parents[0]!==target.folder||
   Number(row.size)!==item.bytes||row.sha256Checksum&&row.sha256Checksum!==item.sha256)throw Error('changed');
  return row;
 }
 return {
  async put(file,item){
   const start=await request(base.replace('/drive/','/upload/drive/')+'?uploadType=resumable&fields=id',{
    method:'POST',headers:{'Content-Type':'application/json','X-Upload-Content-Type':'application/octet-stream','X-Upload-Content-Length':String(item.bytes)},
    body:JSON.stringify({name:item.name,parents:[target.folder],appProperties:tag})
   });
   const dest=start.headers.get('location');
   if(!dest||!dest.startsWith('https://www.googleapis.com/upload/drive/v3/files?'))throw Error('endpoint');
   const row=await (await request(dest,{method:'PUT',headers:{'Content-Type':'application/octet-stream'},body:await openAsBlob(file)})).json();
   fileURL(row.id);item.id=row.id;
  },
  async get(item,dest){
   await verify(item);
   const response=await request(fileURL(item.id)+'?alt=media');
   await pipeline(response.body,async function*(chunks){
    let n=0;for await(const b of chunks){if((n+=b.length)>item.bytes)throw Error('length');yield b}
    if(n!==item.bytes)throw Error('short');
   },createWriteStream(dest,{mode:0o600,flags:'wx'}));
  },
  async retire(item){
   const row=await verify(item);
   if(row.sha256Checksum!==item.sha256)throw Error('changed');
   const result=await (await request(fileURL(item.id)+'?fields=trashed',json({trashed:true},'PATCH'))).json();
   if(!result.trashed)throw Error('trash');
  }
 };
}
// One-time recovery on a replacement device. No registration, upload or retention.
export async function latestGoogle(request,path){
 const params=new URLSearchParams({q:"trashed = false and 'me' in owners and name contains 'srebi-'",
  spaces:'drive',fields:'files('+fields+')',orderBy:'createdTime desc',pageSize:'100'});
 const list=await (await request(base+'?'+params)).json();
 const row=list.files?.find(f=>f.ownedByMe&&!f.shared&&!f.trashed&&f.parents?.length===1&&
  /^[a-f0-9]{32}$/.test(f.appProperties?.srebi)&&/^srebi-\d{13}-[a-f0-9]{32}\.srebi$/.test(f.name));
 if(!row)throw Error('missing');
 const item={id:row.id,bytes:Number(row.size),name:row.name,sha256:row.sha256Checksum};
 if(!Number.isSafeInteger(item.bytes)||item.bytes<40||item.bytes>536870912||!/^[a-f0-9]{64}$/.test(item.sha256))throw Error('manual');
 fileURL(row.parents[0]);
 const dest=await googleTarget(request,{id:row.appProperties.srebi,folder:row.parents[0]},()=>{throw Error('folder')});
 await dest.get(item,path);
 if(!matches(await digest(path),item))throw Error('integrity');
 return {...item,folder:row.parents[0]};
}
export async function destination(root,target,save){
 if(['drive','standard'].includes(target.kind))return googleTarget(await connect(root,target.kind),target,save);
 if(target.kind==='folder')return local(target);
 throw Error('target');
}
