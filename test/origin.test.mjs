import {test} from 'node:test';
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {readFileSync} from 'node:fs';
import {client,hash} from '../selfhost/origin/client.mjs';
import {originTrial} from '../selfhost/origin/trial.mjs';

test('a cooperating origin and a device with no listener exchange actual mail, with no home machine', {skip:process.platform==='win32',timeout:75000},async()=>{
 const r=await originTrial();
 assert.equal(r.scope,'loopback');
 for(const k of ['externalMailSent','homeServer','intermediary'])assert.equal(r[k],false,k);
 for(const k of ['requiresPartnerSupport','partnerRestart','storageFailure','missedAck','firstContact','unknownAuthor',
  'anonymousRejected','storedOnce','accepted','duplicateSuppressed','relayDenied','changedRejected',
  'repliedWhileDeviceExited','reply','linked'])assert.equal(r[k],true,k);
 assert.equal(r.mobileListeners,0);assert.equal(r.partnerMaildir,1);
 assert.equal(r.encryptedLocalCopies,3);assert.equal(r.dkimVerified,3);
 const spec=JSON.parse(readFileSync(new URL('../public/openapi.json',import.meta.url)));
 const schema=spec.paths['/direct/origin-trial'].post.responses[200].content['application/json'].schema;
 assert.deepEqual(new Set(Object.keys(r)),new Set(schema.required));
});
test('independent operator handles expiry, interrupted delivery, out-of-order receipts and envelope scope',async()=>{
 await promisify(execFile)(process.env.SREBI_PYTHON||'python3',['-I','-B',fileURLToPath(new URL('origin-store.py',import.meta.url))],{timeout:20000});
});
test('no receipt on damaged content, uncommitted local copy or redirect',async()=>{
 const body=Buffer.from('wire');
 const item={code:200,type:'message/rfc822',body,etag:'"'+hash(body)+'"'};
 for(const response of [{...item,code:302},{...item,type:'text/html'},{...item,etag:'bad'},item]){
  const calls=[];
  const link=client(async(method,path)=>{calls.push([method,path]);return response});
  await assert.rejects(link.receive(async()=>false));
  assert.deepEqual(calls,[['GET','next']]);
 }
});
test('missing receipt never triggers automatic delivery replay or changes the transport',async()=>{
 const body=Buffer.from('wire');
 for(const code of [200,201,302,409,503]){
  let calls=0;
  const link=client(async(method,path)=>{
   calls++;assert.equal(method,'PUT');assert.match(path,/^delivery\/[0-9a-f]{64}$/);
   return {code,etag:'"stale"'};
  });
  await assert.rejects(link.deliver(body,'<one@mobile.test>'));
  assert.equal(calls,1);
 }
});
