// Only acknowledged, locally verified original SMTP messages are exportable.
// Raw bytes are kept separately from the normalized mailbox.
import {createHash} from 'node:crypto';
import {privateZip} from '../../scripts/pack.mjs';
import {vault} from '../security/vault.mjs';
const ensure=ok=>{if(!ok)throw Error('Original unavailable')};
export function smtpOriginals(db,root,allowed){
 const stmt=db.prepare("SELECT o.sealed,i.address,i.created FROM smtp_originals o JOIN incoming i ON i.id=o.id JOIN mailboxes m ON m.address=i.address WHERE i.id=? AND i.payload IS NULL AND m.owner='local-operator'");
 function get(id,remaining){
  ensure(typeof id==='string'&&/^[0-9a-f]{64}$/.test(id));
  const row=stmt.bind(id).firstSync();
  ensure(row&&row.sealed.length<=36000028&&row.sealed.length<=remaining&&allowed(id,row.address));
  const raw=vault(root).open('smtp-original:'+id+':'+row.address,'pr1.'+Buffer.from(row.sealed).toString('base64'));
  if(createHash('sha256').update(row.address+'\0').update(raw).digest('hex')!==id){
   raw.fill(0);throw Error('Original mismatch');
  }
  return {raw,created:row.created,bytes:row.sealed.length};
 }
 function verify(id){get(id,36000028).raw.fill(0)}
 function output({ids,format}){
  ensure(['eml','maildir'].includes(format)&&Array.isArray(ids)&&ids.length>0&&
   ids.length<=(format==='eml'?1:50)&&new Set(ids).size===ids.length);
  let remaining=48*1048576;
  if(format==='eml')return get(ids[0],remaining).raw;
  const files=new Map(['Maildir/','Maildir/tmp/','Maildir/cur/','Maildir/new/'].map(name=>[name,Buffer.alloc(0)]));
  try{
   for(const id of ids){
    const {raw,created,bytes}=get(id,remaining);
    remaining-=bytes;
    files.set('Maildir/new/'+Math.floor(created/1000)+'.'+id+'.srebi',raw);
   }
   return privateZip(files);
  }finally{for(const b of files.values())b.fill(0)}
 }
 return {verify,output};
}
