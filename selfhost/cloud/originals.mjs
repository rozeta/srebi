import {createHash} from 'node:crypto';
import {privateZip} from '../../scripts/pack.mjs';
import {incoming} from '../../public/desk/filter.js';

const MiB=1048576;
const guard=x=>{if(!x)throw Error('original unavailable')};
const idFor=(addr,raw)=>createHash('sha256').update(addr+'\0').update(raw).digest('hex');
export function originals(db,box,primary){
 db.exec(`CREATE TABLE IF NOT EXISTS cloud_originals(
   id TEXT PRIMARY KEY, sealed BLOB NOT NULL);
  CREATE TABLE IF NOT EXISTS cloud_preferences(id INTEGER PRIMARY KEY CHECK(id=1),
   enabled INTEGER NOT NULL, capacity INTEGER NOT NULL);`);
 function usage(){
  const {used,count}=db.prepare('SELECT coalesce(sum(length(sealed)),0) used,count(*) count FROM cloud_originals').get();
  const pref=db.prepare('SELECT enabled,capacity FROM cloud_preferences WHERE id=1').get();
  return {used,count,enabled:!!pref?.enabled,limit:pref?.capacity??128*MiB};
 }
 function configure({enabled,limit}){
  guard(box&&typeof enabled==='boolean'&&Number.isSafeInteger(limit)&&limit>=MiB&&limit<=1000000*MiB&&limit%MiB===0&&limit>=usage().used);
  db.prepare('INSERT OR REPLACE INTO cloud_preferences VALUES(1,?,?)').run(+enabled,limit);
  return usage();
 }
 function read(id){
  const row=db.prepare('SELECT sealed FROM cloud_originals WHERE id=?').get(id);
  guard(row&&row.sealed.length<=26_213_404);
  const raw=box.open('srebi:original:1:'+primary+':'+id,'pr1.'+Buffer.from(row.sealed).toString('base64'));
  if(idFor(primary,raw)!==id){raw.fill(0);throw Error('original mismatch')}
  return raw;
 }
 function verify(id){read(id).fill(0)}
 // Called inside the same FULL synchronous transaction as the decoded queue row.
 function save(id,letter,wire){
  if(!box||incoming(letter).folder!=='inbox'||letter.ambiguous||letter.hiddenParts||letter.replyMismatch)return false;
  const pref=usage();
  if(!pref.enabled)return false;
  if(pref.used+wire.length+28>pref.limit||pref.count>=10000)throw Error('original capacity');
  guard(idFor(primary,wire)===id);
  const sealed=box.seal('srebi:original:1:'+primary+':'+id,wire);
  db.prepare('INSERT INTO cloud_originals VALUES(?,?)').run(id,Buffer.from(sealed.slice(4),'base64'));
  verify(id);
  return true;
 }
 function output({ids,format},allowed){
  guard(['maildir','eml'].includes(format)&&Array.isArray(ids)&&ids.length>0&&ids.length<=(format==='eml'?1:50)&&new Set(ids).size===ids.length);
  const items=ids.map(id=>{
   guard(typeof id==='string'&&/^[0-9a-f]{64}$/.test(id));
   const row=db.prepare(`SELECT length(o.sealed) bytes,i.created FROM cloud_originals o JOIN incoming i ON o.id=i.id
    JOIN mailboxes m ON i.address=m.address WHERE m.owner='local-operator' AND i.address=? AND o.id=? AND i.payload IS NULL`).get(primary,id);
   guard(row);return {...row,id};
  });
  guard(items.reduce((s,x)=>s+x.bytes,0)<=48*MiB);
  for(const {id} of items)guard(allowed(id,primary));
  if(format==='eml')return read(ids[0]);
  const files=new Map(['Maildir/','Maildir/tmp/','Maildir/cur/','Maildir/new/'].map(s=>[s,Buffer.alloc(0)]));
  try{
   for(const {id,created} of items){
    const raw=read(id);
    files.set('Maildir/new/'+Math.floor(created/1000)+'.'+id+'.srebi',raw);
   }
   return privateZip(files);
  }finally{for(const v of files.values())v.fill(0)}
 }
 return {usage,save,read,verify,configure,output};
}
