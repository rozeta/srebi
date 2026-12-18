import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,readFileSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {submissionDigest} from '../public/desk/continuity.js';
import {createIdentity,card,profile} from '../selfhost/travel/identity.mjs';
import {travelTrial,testBrowser} from '../selfhost/travel/trial.mjs';
import {travelClient} from '../selfhost/travel/client.mjs';
import {allowed,limit} from '../selfhost/travel/sync.mjs';

const unix={skip:process.platform==='win32'};
test('roaming client loses its receipt and disconnects during SMTP replies',unix,async()=>{
 const r=await travelTrial();
 assert.equal(r.scope,'loopback');assert.equal(r.externalMailSent,false);
 assert.equal(r.sent,250);assert.equal(r.newMail,true);assert.equal(r.linked,true);
 assert.equal(r.aligned,2);assert.equal(r.quarantined,2);
 assert.equal(r.encryptedCopies,4);assert.equal(r.travel.queuedCopies,1);
 for(const k of ['mutualTLS','pinnedBrowser','replayRejected','adminBlocked','lostReceiptRecovered','editedRetryBlocked',
  'receivedWhileDisconnected','readAgainBeforeAck','fullArchivePreservesMail','ackAfterStorage'])assert.equal(r.travel[k],true,k);
});
test('card export contains public material only and a swapped peer or insecure key is rejected',unix,()=>{
 const dir=mkdtempSync(join(tmpdir(),'srebi-identity-')),a=join(dir,'away'),h=join(dir,'home');
 try{
  createIdentity(a,'away');createIdentity(h,'home');assert.throws(()=>createIdentity(h,'home'));
  assert.throws(()=>card(a));
  writeFileSync(join(a,'browser.pub'),testBrowser()('state').headers['x-postroom-key'],{mode:0o600});
  const local=card(a),remote=card(h);
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(local.path))),['v','role','cert','browser']);
  assert.doesNotMatch(readFileSync(local.path,'utf8'),/PRIVATE KEY/);
  assert.throws(()=>profile(a,'away',local.path,local.hash));
  assert.throws(()=>profile(a,'away',remote.path,local.hash));
  assert.throws(()=>travelClient({remote:{}}));
  chmodSync(join(a,'device.pem'),0o644);
  assert.throws(()=>profile(a,'away',remote.path,remote.hash));
 }finally{rmSync(dir,{recursive:true,force:true})}
});
test('sync supports only four fixed operations with bounded payloads',()=>{
 assert(allowed('GET','/api/v1/state'));assert(allowed('POST','/api/v1/messages'));
 for(const path of ['/api/v1/state?x=1','/api/v1/local/ai','/api/v1/direct/enable','/api/v1/messages/../state',
  '/agent/v1','/api/v1/local/recovery','/api/v1/messages/ack/','https://outside.invalid/']){
  for(const verb of ['GET','POST'])assert(!allowed(verb,path));
 }
 assert.equal(limit('GET','/api/v1/state'),0);
 assert.equal(limit('POST','/api/v1/messages'),36000000);
 assert.equal(limit('POST','/api/v1/messages/ack'),8192);
});
test('receipt ties the destination, body, reference and file bytes to one submission',async()=>{
 const letter={from:'one@demo.test',to:'two@demo.test',subject:'제목',body:'편지',inReplyTo:'<one@test>',attachments:[{name:'a.txt',data:'QQ=='}]};
 const ref=await submissionDigest(letter);
 assert.equal(await submissionDigest({...letter,folder:'sent',from:'ONE@demo.test'}),ref);
 for(const patch of [{to:'other@test.test'},{subject:''},{body:'내용'},{inReplyTo:''},{attachments:[]},{attachments:[{name:'a.txt',data:'Qg=='}]}])
  assert.notEqual(await submissionDigest({...letter,...patch}),ref);
});
test('the in-app travel guide matches the offline copy',()=>{
 const read=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8');
 assert.equal(read('public/docs/travel.txt'),read('selfhost/travel/README.md'));
});
