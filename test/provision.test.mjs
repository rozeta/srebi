import test from 'node:test';
import assert from 'node:assert/strict';
import {tmpdir} from 'node:os';
import {mkdtempSync,rmSync,readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {randomBytes} from 'node:crypto';
import {openStore} from '../selfhost/store.mjs';
import {init,secret} from '../selfhost/security/vault.mjs';
import {provision} from '../selfhost/cloud/provision.mjs';
import {createPrivateKey} from 'node:crypto';
test('cloud pilot refuses changes to an existing route and resumes only its own deployment',async t=>{
 const root=mkdtempSync(join(tmpdir(),'pr-inst-')),master=randomBytes(32);
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 const v=init(root,()=>master),db=openStore(join(root,'postroom.sqlite'));
 await db.prepare("INSERT INTO domains VALUES('example.test','local-operator',1)").bind().run();
 await db.prepare("INSERT INTO mailboxes VALUES('u@example.test','local-operator',1)").bind().run();
 db.close();
 const zone='a'.repeat(32),z='/zones/'+zone,primary='u@example.test',sender='s@sender.test',account='b'.repeat(32),b='/accounts/'+account;
 const workers=[],rules=[],posts=[];
 let fail=true;
 async function api(path,data){
  if(data)posts.push(path);
  if(path===z)return {name:'example.test',status:'active',account:{id:account}};
  if(path===z+'/email/routing')return {status:'ready',synced:true};
  if(path===z+'/email/routing/rules?per_page=100')return rules;
  if(path===b+'/workers/scripts')return workers;
  if(path===b+'/storage/kv/namespaces')return {title:data.title,id:'c'.repeat(32)};
  if(path===z+'/email/routing/rules'){rules.push(data);if(fail)throw Error('connection lost');return data}
  throw Error('Unexpected action');
 }
 const opts={root,zone,primary,sender,api,deploy:async({config,mac})=>{
  assert.equal(config.workers_dev,false);assert.equal(config.preview_urls,false);assert(!JSON.stringify(config).includes(mac));
  assert.equal(config.vars.PRIMARY,primary);workers.push({id:config.name});
 }};
 const plan=await provision(opts);assert(!existsSync(join(root,'cloud.json.pending')));
 const withRecords=await provision({...opts,receipts:true});
 assert.notEqual(withRecords.review,plan.review);
 assert.equal(withRecords.kvWritesPerMessage,2);assert.equal(withRecords.attemptRecordDays,30);
 await assert.rejects(provision({...opts,apply:true,receipts:true,review:plan.review}));
 const apply={...opts,apply:true,review:plan.review};
 await assert.rejects(provision({...apply,sender:'new@sender.test'}));
 rules.push({matchers:[{value:primary}]});await assert.rejects(provision(apply));rules.pop();
 assert.equal(posts.length,0);
 await assert.rejects(provision(apply),/connection lost/);fail=false;
 assert.equal((await provision(apply)).installed,true);
 assert.equal(posts.length,2);assert.equal(workers.length,1);
 const text=readFileSync(join(root,'cloud.json'),'utf8');assert(!text.includes(sender));
 assert.equal(JSON.parse(v.open('cloud-config',text)).primary,primary);
 assert.equal(createPrivateKey(secret(root,join(root,'reply-pilot/device.pem'))).asymmetricKeyDetails.modulusLength,3072);
 await assert.rejects(provision(apply));
});
