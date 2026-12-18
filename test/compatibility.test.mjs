import {test} from 'node:test';
import assert from 'node:assert/strict';
import {evidence} from '../scripts/compatibility.mjs';
const options={authserv:'mx.receiver.test',provider:'other',from:'me@sender.test',id:'6a18756b-d232-46d3-bbac-89d7611a7a11',folder:'junk',selector:'pr0123'};
const origin='From: '+options.from+'\r\nMessage-ID: <'+options.id+'@sender.test>\r\n';
const auth='Authentication-Results: mx.receiver.test;\r\n spf=pass smtp.mailfrom=me+srb'+'0'.repeat(32)+'@sender.test;\r\n dkim=pass header.d=sender.test header.s=pr0123; dmarc=pass header.from=sender.test\r\n';
const check=(h=auth,extra={})=>evidence(origin+h+'\r\nSecret message body\r\n'+auth,{...options,...extra});
test('An explicit original binds sender and ID, reports claims separately from folder, leaks no identifiers',()=>{
 for(const provider of ['gmail','naver','outlook','yahoo','other']){
  const r=check(auth,{provider});
  assert.deepEqual(r,{format:1,provider,source:'user-selected-original',folder:'junk',authentication:'reported',spf:'pass',dkim:'pass',dmarc:'pass'});
 }
 for(const opt of [{id:'0'.repeat(36)},{from:'you@sender.test'},{provider:'me@example.org'},{folder:'../../file'}])assert.throws(()=>check(auth,opt));
});
test('Untrusted, ambiguous, omitted, injected and oversized evidence fails closed',()=>{
 for(const h of [auth+auth,'',auth.replace('mx.receiver','spoof.receiver'),auth.replace('me+','you+'),auth.replace('spf=pass','spf=pass; spf=fail'),auth.replace('smtp.mailfrom','other')])assert.equal(check(h).spf,'unknown');
 assert.equal(check(auth.replace('pr0123','wrong')).dkim,'unknown');
 assert.equal(check(auth.replace('header.from=sender','header.from=other')).dmarc,'unknown');
 assert.equal(check(auth.replace('spf=pass','spf=softfail')).spf,'softfail');
 assert.throws(()=>check(origin+auth));assert.throws(()=>check('X: '+'x'.repeat(131072)));
});
