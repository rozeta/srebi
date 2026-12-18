import {createHmac,timingSafeEqual} from 'node:crypto';

const day=86400000;
export const packetName=/^([pm]-)?([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/;
export const lifetime=name=>name.startsWith('m-')?30:7;
export function readMarker(key,cfg,now){
 const parts=key.split('.');
 const [version,date,name,tag]=parts,ts=Number(date);
 if(parts.length!==4||version!=='r1'||!/^\d{13}$/.test(date)||!packetName.test(name)||
    !/^[a-f0-9]{64}$/.test(tag)||ts>now+300000||ts<=now-31*day||cfg.mac.length!==32)throw Error('invalid marker');
 const ref=parts.slice(0,3).join('.');
 const expected=createHmac('sha256',cfg.mac).update('srebi-observe-v1|'+cfg.primary+'|'+ref).digest();
 if(!timingSafeEqual(expected,Buffer.from(tag,'hex')))throw Error('invalid marker');
 return {ts,name};
}

// Only store authenticated observations. Never infer loss from a missing list
// result: KV pages are not a snapshot and two distinct puts are not atomic.
export function trace(db,cfg,now){
 db.exec(`CREATE TABLE IF NOT EXISTS cloud_observed(
    name TEXT PRIMARY KEY,ts INTEGER NOT NULL,marked INTEGER NOT NULL, seen INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS cloud_sweep(id INTEGER PRIMARY KEY CHECK(id=1),completed INTEGER NOT NULL);`);
 const write=db.prepare(`INSERT INTO cloud_observed(name,ts,marked,seen) VALUES(?,?,?,?)
   ON CONFLICT(name) DO UPDATE SET marked=max(marked,excluded.marked), seen=max(seen,excluded.seen)
   WHERE ts=excluded.ts AND (marked<excluded.marked OR seen<excluded.seen)`);
 function observe(name,ts,marked=false){
  const r=write.run(name,ts,+marked,+!marked);
  if(!r.changes&&db.prepare('SELECT ts FROM cloud_observed WHERE name=?').get(name)?.ts!==ts)throw Error('observation mismatch');
 }
 function marker(key){
  const {name,ts}=readMarker(key,cfg,now());
  observe(name,ts,true);
 }
 function completed(){
  const t=now();
  db.prepare('INSERT OR REPLACE INTO cloud_sweep(id,completed) VALUES(1,?)').run(t);
  db.prepare('DELETE FROM cloud_observed WHERE ts<?').run(t-37*day);
  db.prepare('DELETE FROM cloud_receipts WHERE created<?').run(t-38*day);
 }
 function report(){
  const t=now();
  const last=db.prepare('SELECT completed FROM cloud_sweep WHERE id=1').get()?.completed||0;
  const stats={mode:!!cfg.receipts,last,records:0,marked:0,confirmed:0,delivered:0,cleaned:0,
   pending:0,checking:0,overdue:0,localOnly:0,soon:0,nextExpiry:0,unseen:0,attention:[]};
  const rows=db.prepare(`SELECT o.name,o.ts,o.marked,o.seen,r.mid,r.cleared,i.id AS local,
   (i.id IS NOT NULL AND i.payload IS NULL) AS ack
   FROM cloud_observed o LEFT JOIN cloud_receipts r ON o.name=r.name
   LEFT JOIN incoming i ON i.id=r.mid AND i.address=? WHERE o.ts>=? OR (o.name LIKE 'm-%' AND NOT (i.id IS NOT NULL AND i.payload IS NULL) AND o.ts>=?) ORDER BY o.ts`);
  const ids=new Set();
  for(const row of rows.iterate(cfg.primary,t-30*day,t-37*day)){
   stats.records++;stats.marked+=row.marked;
   if(row.ack){
    stats.confirmed++;stats.cleaned+=row.cleared;ids.add(row.mid);
    continue;
   }
   if(!row.seen)stats.unseen++;
   const end=row.ts+lifetime(row.name)*day;
   if(stats.attention.length<8&&t-row.ts>=300000){
    const state=row.local?'queued':row.seen?'processing':'attempt';
    stats.attention.push({ts:row.ts,expiry:end,state,expired:t>=end+300000});
   }
   if(t>=end+300000){
    if(row.local)stats.localOnly++;
    else stats.overdue++;
   }else{
    if(!row.local&&t-row.ts<300000){stats.checking++;continue}
    stats.pending++;
    if(end<=t+day)stats.soon++;
    if(!stats.nextExpiry||end<stats.nextExpiry)stats.nextExpiry=end;
   }
  }
  stats.delivered=ids.size;
  return stats;
 }
 return {marker,observe,report,completed};
}
