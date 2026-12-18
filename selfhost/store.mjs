import {DatabaseSync} from "node:sqlite";
import {readFileSync} from "node:fs";
export function openStore(path) {
 const db=new DatabaseSync(path); db.exec("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL");
 if(!db.prepare("SELECT name FROM sqlite_master WHERE name='transport'").get()){
  const schema=readFileSync(new URL("../drizzle/0000_postroom.sql",import.meta.url),"utf8");
  db.exec("BEGIN IMMEDIATE");try{db.exec(schema);db.exec("COMMIT")}catch(e){db.exec("ROLLBACK");throw e}
 }
 // Local-only fields. A legacy or colocated Postfix bridge may never claim a direct job.
 db.exec("BEGIN IMMEDIATE");
 try {
  const cols=new Set(db.prepare("PRAGMA table_info(outgoing)").all().map(row=>row.name));
  for(const def of ["lane TEXT NOT NULL DEFAULT 'bridge'","detail TEXT","due INTEGER NOT NULL DEFAULT 0","tries INTEGER NOT NULL DEFAULT 0","http_body TEXT","http_peer TEXT","peer_link TEXT","submission TEXT"])
   if(!cols.has(def.split(" ")[0]))db.exec("ALTER TABLE outgoing ADD COLUMN "+def);
  db.exec("CREATE TABLE IF NOT EXISTS maintenance(address TEXT PRIMARY KEY, identity TEXT NOT NULL, enabled INTEGER NOT NULL, checked INTEGER NOT NULL, report TEXT NOT NULL)");
  db.exec("CREATE TABLE IF NOT EXISTS peer_seen(id TEXT PRIMARY KEY,digest TEXT NOT NULL)");
  db.exec("CREATE TABLE IF NOT EXISTS peer_links(id TEXT PRIMARY KEY,local TEXT NOT NULL,contact TEXT NOT NULL)");
  db.exec("CREATE INDEX IF NOT EXISTS peer_outbox ON outgoing(peer_link,state,created)");
  db.exec("CREATE TABLE IF NOT EXISTS smtp_originals(id TEXT PRIMARY KEY,sealed BLOB NOT NULL)");
  db.exec("CREATE TABLE IF NOT EXISTS receiver_status(domain TEXT PRIMARY KEY,host TEXT NOT NULL,bind TEXT NOT NULL,dkim INTEGER NOT NULL,updated INTEGER NOT NULL)");
  db.exec("CREATE TABLE IF NOT EXISTS direct_routes(domain TEXT PRIMARY KEY,host TEXT NOT NULL,ip TEXT NOT NULL,selector TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 0)");
  db.exec(`CREATE TABLE IF NOT EXISTS manual_senders(
    address TEXT PRIMARY KEY,owner TEXT NOT NULL,mode TEXT NOT NULL,selector TEXT NOT NULL,revision TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS manual_reports(
    id TEXT PRIMARY KEY,match_key TEXT NOT NULL UNIQUE,expires INTEGER NOT NULL,action TEXT,code TEXT);
    CREATE TABLE IF NOT EXISTS manual_spf_cleanup(
    name TEXT PRIMARY KEY,domain TEXT NOT NULL,address TEXT NOT NULL,ip TEXT NOT NULL,marker TEXT NOT NULL,created INTEGER NOT NULL);`);
  const routeCols=new Set(db.prepare("PRAGMA table_info(direct_routes)").all().map(row=>row.name));
  if(!routeCols.has('profile'))db.exec("ALTER TABLE direct_routes ADD COLUMN profile TEXT NOT NULL DEFAULT 'fixed'");
  if(!routeCols.has('until_ms'))db.exec("ALTER TABLE direct_routes ADD COLUMN until_ms INTEGER NOT NULL DEFAULT 0");
  db.exec("CREATE TABLE IF NOT EXISTS http_routes(domain TEXT PRIMARY KEY,selector TEXT NOT NULL,dkim TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 0)");
  db.exec("COMMIT");
 }catch(e){db.exec("ROLLBACK");throw e}
 // A retry must find both the durable inbox row and its original digest, or neither.
 function commitPeer(id,digest,address,payload){
  db.exec('BEGIN IMMEDIATE');
  try{
   const now=Date.now();
   const used=db.prepare("SELECT COALESCE(sum(length(payload)),0) AS n FROM incoming WHERE payload IS NOT NULL").get().n;
   if(used+payload.length>128*1024*1024||db.prepare("SELECT count(*) AS n FROM incoming WHERE created>?").get(now-86400000).n>=500)
    throw Error('inbound quota');
   db.prepare("INSERT INTO peer_seen VALUES(?,?)").run(id,digest);
   db.prepare("INSERT INTO incoming(id,address,payload,created) VALUES(?,?,?,?)").run(id,address,payload,now);
   db.exec('COMMIT');
  }catch(err){db.exec('ROLLBACK');throw err}
 }
 return {commitPeer,prepare(sql){const stmt=db.prepare(sql);return{bind(...args){return {
   firstSync:()=>stmt.get(...args)||null,first:async()=>stmt.get(...args)||null,all:async()=>({results:stmt.all(...args)}),
   run:async()=>({meta:{changes:stmt.run(...args).changes}})
 }}}},close(){db.close()}};
}
