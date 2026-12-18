import {contentProof} from '../../public/desk/continuity.js';
// End-to-end batch of synthetic receipts. No configuration, keys, addresses,
// network adapters or user mail are read from the running installation.
import {generateKeyPair,randomBytes} from 'node:crypto';
import {promisify} from 'node:util';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {openStore} from '../store.mjs';
import {box} from '../security/vault.mjs';
import {screen} from '../security/screen.mjs';
import {collector} from './sync.mjs';
import worker from './worker.mjs';

let running=false;
export async function trial(){
 if(running)throw Error('trial running');
 running=true;
 let root,db,c;
 try{
  const {privateKey:key,publicKey}=await promisify(generateKeyPair)('rsa',{modulusLength:3072});
  root=mkdtempSync(join(tmpdir(),'srebi-offline-'));
  const filename=join(root,'postroom.sqlite'),primary='me@example.test',sender='a@sender.test';
  openStore(filename).close();
  db=new DatabaseSync(filename);
  db.exec("INSERT INTO domains VALUES('example.test','local-operator',1);INSERT INTO mailboxes VALUES('me@example.test','local-operator',1)");
  const v=box(randomBytes(32)),cfg={key,primary,sender,mac:randomBytes(32),receipts:true};
  const store=new Map(),day=86400000;
  let now=Date.now(),hold=true,unavailable=true;
  const env={PRIMARY:primary,TEST_FROM:sender,RECEIPT_DAYS:'30',INGRESS_MAC:cfg.mac.toString('base64'),
   PUBLIC_KEY:publicKey.export({type:'spki',format:'der'}).toString('base64'),
   BUFFER:{put:async(k,s,opts)=>store.set(k,{s:k.startsWith('r1.')?s:JSON.parse(s),expires:now+opts.expirationTtl*1000})}};
  const connect=async()=>({
   list:async()=>({keys:[...store.keys()].filter(k=>store.get(k).expires>now)}),
   get:async k=>store.get(k).s,
   remove:async k=>{if(unavailable)throw Error('simulated interruption');return store.delete(k)}
  });
  const copies=new Map();
  const verifyCopy=(id,to,proof)=>{
   const {copy,created}=copies.get(id);
   return v.fileId(contentProof({...JSON.parse(v.open('trial-copy:'+id,copy)),id,to,created}))===proof;
  };
  const make=()=>collector({root,verifyCopy,cfg,box:v,seal:v.seal,inspect:screen,connect,now:()=>now,capacity:()=>({hold})});
  const tick=async(delta=210000)=>{now+=delta;await c.poll();return c.snapshot()};
  async function receive(text){
   const raw=Buffer.from('Authentication-Results: mx.cloudflare.net; dmarc=pass\r\nFrom: '+sender+'\r\nTo: '+primary+'\r\nSubject: offline\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'+text+'\r\n');
   await worker.email({from:sender,to:primary,raw,rawSize:raw.length,setReject(){throw Error('unexpected rejection')}},env);
   return raw;
  }
  c=make();c.archive.configure({enabled:true,limit:1048576});
  const original=await receive('same');
  await receive('same');
  const stalled=await tick(420000);
  hold=false;
  const resumed=await tick();
  c.close();c=make();
  const restarted=await tick();
  // Simulate the UI commit only after decrypting and checking a separate copy.
  const rows=db.prepare('SELECT * FROM incoming WHERE payload IS NOT NULL').all();
  const verified=rows.length===1&&rows.every(row=>{
   const decoded=v.open('in:'+row.id+':'+primary,row.payload);
   const copy=v.seal('trial-copy:'+row.id,decoded);
   copies.set(row.id,{copy,created:row.created});
   return JSON.parse(decoded).body.trim()==='same'&&v.open('trial-copy:'+row.id,copy).equals(decoded)&&c.archive.read(row.id).equals(original);
  });
  if(verified)db.exec('UPDATE incoming SET payload=NULL');
  const interrupted=await tick();unavailable=false;
  const retried=await tick();
  await receive('unseen');
  const expired=await tick(8*day);
  const checks={
   offline:stalled.errors===2&&stalled.trace.pending===2&&stalled.originals.count===0,
   duplicate:resumed.imported===1&&resumed.trace.records===2&&resumed.waiting===2,
   restart:verified&&restarted.trace.confirmed===0&&restarted.trace.cleaned===0&&restarted.waiting===2,
   interruption:interrupted.errors===2&&interrupted.trace.confirmed===2&&interrupted.trace.cleaned===0,
   retry:retried.trace.cleaned===2&&retried.trace.delivered===1&&retried.errors===0,
   expiry:expired.trace.overdue===1&&expired.trace.confirmed===2&&expired.trace.records===3
  };
  return {scope:'offline-simulation',ok:Object.values(checks).every(Boolean),checks};
 }finally{
  running=false;c?.close();db?.close();
  if(root)rmSync(root,{recursive:true,force:true});
 }
}
