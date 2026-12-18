import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {openStore} from '../selfhost/store.mjs';
import {collector} from '../selfhost/cloud/sync.mjs';
import {screenedTrial} from '../selfhost/cloud/screened-trial.mjs';
import {mailApi} from '../core/mail-api.mjs';
import {issue,reliability} from '../public/desk/continuity.js';
import {alignment} from '../selfhost/security/screen.mjs';

test('screened receipt preserves routes, authenticated expiry, AI scope, ACK and rollback',async()=>{
 const result=await screenedTrial();
 assert.equal(result.scope,'offline-simulation');
 assert.deepEqual(Object.entries(result.checks).filter(([,ok])=>!ok),[]);
 assert(result.ok);
});
test('polling reserves automatic checks, persists across restart and resets at UTC midnight',async t=>{
 const root=mkdtempSync(join(tmpdir(),'srebi-budget-')),path=join(root,'postroom.sqlite');
 openStore(path).close();
 const sql=new DatabaseSync(path);
 sql.exec("INSERT INTO domains VALUES('example.test','local-operator',1);INSERT INTO mailboxes VALUES('me@example.test','local-operator',1)");
 const day=22000;
 let now=day*86400000,calls=0;
 const make=()=>collector({root,now:()=>now,cfg:{primary:'me@example.test'},connect:async()=>({list:async()=>{calls++;return {keys:[]}}})});
 let c=make();
 t.after(()=>{c.close();sql.close();rmSync(root,{recursive:true,force:true})});
 assert.equal(await c.poll(),'checked');
 assert.equal(await c.poll(true),'recent');
 now+=16000;
 assert.equal(await c.poll(true),'checked');
 assert.equal(c.snapshot().manualToday,1);
 sql.prepare('UPDATE cloud_lists SET total=898,manual=300 WHERE day=?').run(day);
 c.close();c=make();
 assert.equal(await c.poll(true),'limited');
 assert.equal(await c.poll(),'checked');
 now+=190000;
 assert.equal(await c.poll(),'checked');
 assert.equal(c.snapshot().budgetHold,true);
 now+=190000;
 assert.equal(await c.poll(),'limited');
 assert.equal(calls,4);
 now=(day+1)*86400000;
 assert.equal(await c.poll(),'checked');
 assert.equal(c.snapshot().listToday,1);assert.equal(c.snapshot().manualToday,0);
});
test('remaining outbound submissions include failed jobs, exclude other owners, and use rolling time',async t=>{
 const db=openStore(':memory:');
 t.after(()=>db.close());
 const now=Date.now();
 for(const [id,stamp,owner] of [['a',now,'one'],['b',now-120000,'one'],['c',now-86410000,'one'],['d',now,'two']]){
  await db.prepare("INSERT INTO outgoing(id,owner,address,state,created,updated) VALUES(?,?,'me@example.test','failed',?,?)").bind(id,owner,stamp,stamp).run();
 }
 for(const path of ['state','messages']){
  const r=await mailApi(new Request('http://127.0.0.1/api/v1/'+path),{db,owner:'one'});
  const {allowance}=await r.json();
  assert.equal(allowance.dayLeft,48);assert.equal(allowance.minuteLeft,4);
 }
});
test('trust page separates local outbound from inbound provider and shows only the actual profile',()=>{
 const cloud={enabled:true,screened:true,offlineDays:30,listToday:42,manualToday:4};
 const opts={me:{cloud,directDomains:['example.test'],allowance:{minuteLeft:3,dayLeft:41}},records:[],esc:s=>s,icon:()=>''};
 const html=reliability(opts);
 for(const s of ['Cloudflare → 이 기기','상대 메일 서버','일반 발신자 허용','최대 30일','3/5통','41/50통','42/900회'])assert(html.includes(s),s);
 assert(!html.includes('지정 발신자만'));
 cloud.screened=false;cloud.offlineDays=7;
 assert(reliability(opts).includes('지정 발신자만'));assert(reliability(opts).includes('최대 7일'));
 assert.match(issue({...cloud,copyDamaged:true}),/삭제를 보류/);
 assert.match(issue({...cloud,budgetHold:true}),/한도/);
});
test('cloud authentication only trusts first CF field, rejects ambiguous or inconsistent domain',()=>{
 const read=s=>alignment(Buffer.from('Authentication-Results: mx.cloudflare.net; '+s+'\r\n\r\nBody'),'sender.test');
 assert.equal(read('dmarc=pass header.from=sender.test'),'cloudflare-dmarc');
 for(const value of ['dmarc=pass header.from=other.test','dmarc=pass header.from=sender.test header.from=sender.test','dmarc=pass; dmarc=fail',
  'dkim=pass (dmarc=pass)','dmarc=fail\r\nAuthentication-Results: mx.cloudflare.net; dmarc=pass'])
  assert.notEqual(read(value),'cloudflare-dmarc');
});
