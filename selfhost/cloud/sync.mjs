import {applyReport} from '../direct/reports.mjs';
import {finalize} from '../../lib/mail-recovery/index.mjs';
import {createHash,createHmac,timingSafeEqual,privateDecrypt,createDecipheriv} from 'node:crypto';
import {promisify} from 'node:util';
import {execFile} from 'node:child_process';
import {parse} from '../receive/mime.mjs';
import {join,isAbsolute} from 'node:path';
import {space} from '../security/recovery.mjs';
import {contentProof} from '../../public/desk/continuity.js';
import {DatabaseSync} from 'node:sqlite';
import {trace,lifetime,packetName as pattern} from './trace.mjs';
import {originals} from './originals.mjs';
const run=promisify(execFile);
const check=(v)=>{if(!v)throw Error('invalid packet')};
const wireLimit=25*1024*1024-1024,chunkSize=1048576;
// Include m- in both HMAC and AEAD. Renaming a pilot packet cannot
// extend its life or change which sender check applies.
function packetIdentity(name,cfg){
 const [,prefix,uuid]=pattern.exec(name)||[];
 check(uuid&&(prefix!=='m-'||cfg.profile==='screened-v1'||cfg.readScreened===true));
 return {id:prefix==='m-'?name:uuid,address:prefix?cfg.primary:cfg.alias};
}
function unpackBinary(value,name,cfg,now){
 const {id,address}=packetIdentity(name,cfg);
 const packet=Buffer.from(value.buffer,value.byteOffset,value.byteLength);
 check(id&&address&&packet.length>=448&&packet.subarray(0,4).toString()==='PR03');
 const ts=Number(packet.readBigUInt64BE(4)),length=packet.readUInt32BE(12),n=Math.ceil(length/chunkSize);
 check(Number.isSafeInteger(ts)&&ts<=now+300000&&ts>now-lifetime(name)*86400000-300000);
 check(length>0&&length<=wireLimit&&packet.length===432+length+n*16);
 const wrapped=packet.subarray(16,400);
 const aad=Buffer.from(['postroom-v3',id,address,ts,length,wrapped.toString('base64')].join('|'));
 const mac=createHmac('sha256',cfg.mac).update(aad).digest();
 check(cfg.mac.length===32&&timingSafeEqual(mac,packet.subarray(400,432)));
 const key=privateDecrypt({key:cfg.key,oaepHash:'sha256'},wrapped);
 const wire=Buffer.alloc(length);
 try{
  check(key.length===32);
  for(let i=0,p=432;i<n;i++){
   const iv=Buffer.alloc(12);iv.writeUInt32BE(i,8);
   const dec=createDecipheriv('aes-256-gcm',key,iv);
   const end=p+Math.min(chunkSize,length-i*chunkSize);
   dec.setAAD(aad);dec.setAuthTag(packet.subarray(end,end+16));
   dec.update(packet.subarray(p,end)).copy(wire,i*chunkSize);dec.final();p=end+16;
  }
  return {address,ts,wire};
 }catch(e){wire.fill(0);throw e}finally{key.fill(0)}
}
export function unpack(packet,name,cfg,now=Date.now()){
 if(packet instanceof ArrayBuffer)packet=new Uint8Array(packet);
 if(packet instanceof Uint8Array)return unpackBinary(packet,name,cfg,now);
 const {id,address}=packetIdentity(name,cfg);
 const {v,ts,iv,wrapped,data,tag}=packet;
 check(id&&address&&v===2&&Number.isSafeInteger(ts)&&ts<=now+300000&&ts>now-lifetime(name)*86400000-300000);
 for(const [s,n] of [[iv,16],[wrapped,512],[tag,44],[data,2666692]])check(typeof s==='string'&&s.length<=n&&Buffer.from(s,'base64').toString('base64')===s);
 const auth=createHmac('sha256',cfg.mac).update([id,address,ts,iv,wrapped,data].join('|')).digest();
 check(cfg.mac.length===32&&tag.length===44&&timingSafeEqual(auth,Buffer.from(tag,'base64')));
 const key=privateDecrypt({key:cfg.key,oaepHash:'sha256'},Buffer.from(wrapped,'base64'));
 try{
  const enc=Buffer.from(data,'base64');
  check(enc.length>16&&enc.length<=2000016&&iv.length===16);
  const dec=createDecipheriv('aes-256-gcm',key,Buffer.from(iv,'base64'));
  dec.setAAD(Buffer.from(['postroom-v2',id,address,ts].join('|')));
  dec.setAuthTag(enc.subarray(-16));
  return {address,ts,wire:Buffer.concat([dec.update(enc.subarray(0,-16)),dec.final()])};
 }finally{key.fill(0)}
}
// Wrangler stays outside the MIME decoder. Never pass credentials to children.
export async function wranglerAuth(cfg){
 check(isAbsolute(cfg.cli)&&cfg.cli.endsWith('/wrangler/bin/wrangler.js'));
 const {stdout}=await run(process.execPath,[cfg.cli,'auth','token','--json'],{
  timeout:20000,maxBuffer:65536,env:{HOME:process.env.HOME,PATH:process.env.PATH,WRANGLER_SEND_METRICS:'false'}
 });
 return JSON.parse(stdout).token;
}
export async function remote(cfg){
 check([cfg.account,cfg.namespace].every(x=>/^[0-9a-f]{32}$/.test(x)));
 const token=process.env.POSTROOM_KV_TOKEN||await wranglerAuth(cfg);
 check(typeof token==='string'&&token.length>20);
 const base='https://api.cloudflare.com/client/v4/accounts/'+cfg.account+'/storage/kv/namespaces/'+cfg.namespace;
 async function call(path,method='GET'){
  const r=await fetch(base+path,{method,headers:{Authorization:'Bearer '+token},redirect:'error',signal:AbortSignal.timeout(60000)});
  if(method==='DELETE'&&[404,204].includes(r.status))return;
  check(r.ok);
  const value=path.startsWith('/values/')&&method==='GET';
  const blocks=[];let size=0;
  for await(const block of r.body){size+=block.length;check(size<=(value?25*1024*1024:2800000));blocks.push(block)}
  const raw=Buffer.concat(blocks);
  if(value&&raw.subarray(0,4).toString()==='PR03')return raw;
  check(size<2800000);
  const obj=JSON.parse(raw.toString('utf8'));
  if(value)return obj;
  check(obj.success);
  return obj;
 }
 return {list:async cursor=>{
   const obj=await call('/keys?limit=1000'+(cursor?'&cursor='+encodeURIComponent(cursor):''));
   return {keys:obj.result.map(r=>r.name),next:obj.result_info?.cursor||''};
 },get:name=>call('/values/'+encodeURIComponent(name)),remove:async name=>{await call('/values/'+encodeURIComponent(name),'DELETE');return true}};
}
export function collector({root,cfg,seal,box,inspect,connect=remote,now=Date.now,capacity=space,verifyCopy}){
 const sql=new DatabaseSync(join(root,'postroom.sqlite'));
 sql.exec('PRAGMA busy_timeout=3000;PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS cloud_receipts (name TEXT PRIMARY KEY,mid TEXT NOT NULL,created INTEGER NOT NULL,cleared INTEGER NOT NULL DEFAULT 0)');
 if(!sql.prepare('PRAGMA table_info(cloud_receipts)').all().some(r=>r.name==='original'))
  sql.exec('ALTER TABLE cloud_receipts ADD COLUMN original INTEGER NOT NULL DEFAULT 0');
 if(!sql.prepare('PRAGMA table_info(cloud_receipts)').all().some(r=>r.name==='proof'))
  sql.exec('ALTER TABLE cloud_receipts ADD COLUMN proof TEXT');
 if(!sql.prepare('PRAGMA table_info(cloud_receipts)').all().some(r=>r.name==='requested'))
  sql.exec('ALTER TABLE cloud_receipts ADD COLUMN requested INTEGER NOT NULL DEFAULT 0');
 const journal=trace(sql,cfg,now),archive=originals(sql,box,cfg.primary);
 const local=cfg.primary,domain=local.split('@')[1];
 const owner=()=>sql.prepare("SELECT 1 FROM mailboxes m JOIN domains d ON d.owner=m.owner WHERE m.owner='local-operator' AND m.address=? AND d.domain=?").get(local,domain);
 const screened=cfg.profile==='screened-v1';
 const status={enabled:true,screened,checked:0,errors:0,waiting:0,imported:0,offlineDays:screened?30:7,copyDamaged:false};
 // Count attempted KV list calls, including failed requests, across restarts.
 // Reserve 600 automatic checks out of the local 900/day budget.
 sql.exec('CREATE TABLE IF NOT EXISTS cloud_lists(day INTEGER PRIMARY KEY, total INTEGER NOT NULL, manual INTEGER NOT NULL)');
 const usage=sql.prepare('SELECT total,manual FROM cloud_lists WHERE day=?');
 const reserve=sql.prepare(`INSERT INTO cloud_lists(day,total,manual) VALUES(?,1,?)
  ON CONFLICT(day) DO UPDATE SET total=total+1,manual=manual+excluded.manual
  WHERE total<900 AND (excluded.manual=0 OR manual<300)`);
 let busy=false,cursor='',failures=0,next=0;
 async function handle(name,api){
  if(name.startsWith('r1.')){journal.marker(name);return}
  check(pattern.test(name));
  let receipt=sql.prepare('SELECT mid,cleared,original,proof FROM cloud_receipts WHERE name=?').get(name);
  if(!receipt){
   check(!capacity(root).hold);
   const {wire,address,ts}=unpack(await api.get(name),name,cfg,now());
   try{
    journal.observe(name,ts);
    const mid=createHash('sha256').update(local+'\0').update(wire).digest('hex');
    const m=await parse(wire,local,screened&&cfg.bounces===true&&address===local&&name.startsWith('m-'));
    const report=m._report;delete m._report;
    check(m.id===mid&&m.to===local);
    delete m.id;delete m.to;m.deliveredTo=address;m.transport='email-routing';
    const ref=/^<([0-9a-f-]{36})@([^>]+)>$/.exec(m.inReplyTo);
    if(ref&&ref[2]===domain&&sql.prepare("SELECT 1 FROM outgoing WHERE id=? AND owner='local-operator' AND address=?").get(ref[1],local))m.replyToLocalId=ref[1];
    await inspect(m,wire,{sender:cfg.sender,screened:name.startsWith('m-')});
    check(!capacity(root).hold);
    sql.exec('BEGIN IMMEDIATE');
    try{
     check(owner());
     const exists=sql.prepare('SELECT 1 FROM incoming WHERE id=? AND address=?').get(mid,local);
     const saved=exists?!!sql.prepare('SELECT 1 FROM cloud_originals WHERE id=?').get(mid):archive.save(mid,m,wire);
     if(saved)m.originalSaved=true;
     const blob=seal('in:'+mid+':'+local,JSON.stringify(m));
     const quota=sql.prepare('SELECT count(*) n,coalesce(sum(length(payload)),0) bytes FROM incoming WHERE payload IS NOT NULL').get();
     check(quota.n<1000&&quota.bytes+blob.length<=128*1024*1024);
     const wrote=sql.prepare('INSERT OR IGNORE INTO incoming(id,address,payload,created) VALUES(?,?,?,?)').run(mid,local,blob,ts);
     if(wrote.changes&&report)applyReport(sql,box,local,report,now());
     const proof=exists?sql.prepare('SELECT proof FROM cloud_receipts WHERE mid=? AND proof IS NOT NULL LIMIT 1').get(mid)?.proof:
      box?.fileId?.(contentProof({...m,id:mid,to:local,created:ts}));
     sql.prepare('INSERT INTO cloud_receipts(name,mid,created,original,proof) VALUES(?,?,?,?,?)').run(name,mid,now(),+saved,proof||null);
     sql.exec('COMMIT');
     status.imported+=Number(wrote.changes);receipt={mid,original:saved,proof};
    }catch(e){sql.exec('ROLLBACK');throw e}
   }finally{wire.fill(0)}
  }
  if(receipt.cleared)return;
  const read=()=>{
   if(!owner())return null;
   const r=sql.prepare(`SELECT r.mid,r.original,r.proof,r.cleared,i.payload IS NULL AS ack
    FROM cloud_receipts r JOIN incoming i ON i.id=r.mid AND i.address=? WHERE r.name=?`).get(local,name);
   return r&&{id:r.mid,remote:name,acked:r.ack===1,cleared:r.cleared===1,original:r.original===1,proof:r.proof};
  };
  const outcome=await finalize({read,
   verify:({id,proof})=>verifyCopy?.(id,local,proof),
   verifyOriginal:({id})=>{try{archive.verify(id);return true}catch{return false}},
   remove:r=>{
    // Persist the intent first. A lost confirmation may also remove this
    // immutable key from future list responses. Never infer success from that.
    check(sql.prepare(`UPDATE cloud_receipts SET requested=? WHERE name=? AND mid=? AND proof=? AND original=? AND cleared=0`)
      .run(now(),name,r.id,r.proof,+r.original).changes===1);
    return api.remove(r.remote);
   },
   commit:r=>sql.prepare(`UPDATE cloud_receipts SET cleared=1 WHERE name=? AND mid=? AND proof=? AND original=? AND cleared=0`)
    .run(name,r.id,r.proof,+r.original).changes===1
  });
  if(outcome==='waiting'){status.waiting++;return}
  if(outcome==='unverified')status.copyDamaged=true;
  check(['done','cleared'].includes(outcome));
 }
 async function poll(manual=false){
  if(busy)return 'busy';
  if(now()<next&&(!manual||failures||now()-status.checked<15000))return 'recent';
  const day=Math.floor(now()/86400000);
  if(!reserve.run(day,+!!manual).changes)return 'limited';
  busy=true;status.errors=0;status.copyDamaged=false;status.archiveFull=false;status.waiting=0;
  try{
   if(cfg.bounces)sql.prepare('DELETE FROM manual_reports WHERE expires<=?').run(now());
   sql.prepare('DELETE FROM cloud_lists WHERE day<?').run(day-1);
   check(owner());
   const api=await connect(cfg),page=await api.list(cursor);
   const keys=new Set(page.keys);
   const outstanding=sql.prepare('SELECT name FROM cloud_receipts WHERE cleared=0 AND requested>0 AND requested<? ORDER BY requested LIMIT 8').all(now()-180000);
   for(const {name} of outstanding)keys.add(name);
   for(const name of keys){
    try{await handle(name,api)}catch(err){status.errors++;if(err.message==='original capacity')status.archiveFull=true}
   }
   cursor=page.next||'';failures=0;
   if(!cursor)journal.completed();
  }catch{status.errors++;cursor='';failures++}
  finally{status.checked=now();next=now()+Math.min(1800000,180000*2**Math.min(4,failures));status.next=next;busy=false}
  return status.errors?'errors':'checked';
 }
 function snapshot(){
  const {total=0,manual=0}=usage.get(Math.floor(now()/86400000))||{};
  return {...status,listToday:total,manualToday:manual,budgetHold:total>=900,
   partial:!!cursor,trace:journal.report(),originals:archive.usage()};
 }
 return {poll,status,snapshot,archive,close:()=>sql.close()};
}
