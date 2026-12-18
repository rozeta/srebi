import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
import {vault,init,migrateKeys} from './vault.mjs';

export function secureStore(root,provider){
 const v=init(root,provider);
 migrateKeys(root);
 const db=new DatabaseSync(join(root,'postroom.sqlite'));
 let changed=false;
 try{
  db.exec('PRAGMA busy_timeout=5000;PRAGMA synchronous=FULL;PRAGMA secure_delete=ON;BEGIN IMMEDIATE');
  for(const [table,field,label] of [['incoming','payload','in'],['outgoing','payload','out'],['outgoing','http_body','hmtp']]){
   const rows=db.prepare('SELECT id,address FROM '+table+' WHERE '+field+' IS NOT NULL').all();
   const current=db.prepare('SELECT '+field+' AS body FROM '+table+' WHERE id=?');
   for(const row of rows){
    const body=current.get(row.id).body;
    const scope=label+':'+row.id+':'+row.address;
    if(body.startsWith('pr1.')){v.open(scope,body);continue}
    JSON.parse(body);
    const text=v.seal(scope,body);
    if(v.open(scope,text).toString()!==body)throw Error('migration mismatch');
    db.prepare('UPDATE '+table+' SET '+field+'=? WHERE id=?').run(text,row.id);
    changed=true;
   }
  }
  db.exec('COMMIT');
  if(changed){db.exec('PRAGMA wal_checkpoint(TRUNCATE)')}
 }finally{db.close()}
 return v;
}
export function codecs(root){
 const v=vault(root);
 return {
  encode:(type,id,addr,data)=>v?v.seal(type+':'+id+':'+addr,data):data,
  decode:(type,id,addr,text)=>v?v.open(type+':'+id+':'+addr,text).toString('utf8'):text
 };
}
