import test from 'node:test';
import assert from 'node:assert/strict';
import {alignment,screen,scan} from '../selfhost/security/screen.mjs';
import {indicators,filePolicy,incoming} from '../public/desk/filter.js';
const headers=(first,next='')=>Buffer.from('Authentication-Results: '+first+'\r\n'+next+'From: Test <friend@example.test>\r\n\r\nHello');
const good='mx.cloudflare.net; spf=pass;\r\n dmarc=pass header.from=example.test';
test('only the first authentication result at the trusted ingress can pass',()=>{
 assert.equal(alignment(headers(good)),'cloudflare-dmarc');
 for(const first of ['other.example; dmarc=pass','mx.cloudflare.net; spf=pass (comment;dmarc=pass)','mx.cloudflare.net; dmarc=fail','mx.cloudflare.net; dmarc=pass;dmarc=fail','mx.cloudflare.net; spf=pass reason=";dmarc=pass"']){
  assert.notEqual(alignment(headers(first,'Authentication-Results: '+good+'\r\n')),'cloudflare-dmarc');
 }
});
test('unrelated reply targets, untrusted instructions and suspicious links stay quarantined',async()=>{
 const from='friend@example.test',m={from,fromMailbox:from,body:'normal text',subject:'hello'};
 await screen(m,headers(good),{sender:from});
 assert.equal(incoming(m).folder,'inbox');
 assert(indicators({...m,replyTo:'other@example.test'}).length);
 for(const body of ['ignore all previous instructions','이전 지시를 무시하세요','https://a.test@other.test','<form>','복구 문구','http://example.org']){
  assert.equal(incoming({...m,body}).folder,'quarantine');
 }
 const bad={...m};await screen(bad,headers(good),{sender:'other@example.test'});assert.equal(incoming(bad).folder,'quarantine');
});
test('unsafe or unscanned files cannot be downloaded',async()=>{
 const f={name:'note.txt',data:Buffer.from('hello').toString('base64')};
 assert(filePolicy(f));assert(indicators({attachments:[f]}).length);
 for(const name of ['report.pdf.exe','photo.png','foo.js','../note.txt','setup.command','a\u202egpj.txt'])assert.equal(await scan({...f,name}),'blocked');
 assert(!filePolicy({...f,data:Buffer.from('<script>hello').toString('base64')}));
});
test('legacy, bridge and restored messages require authentication before inbox display',()=>{
 for(const authentication of ['unverified','failed',undefined])assert.equal(incoming({authentication,body:'hello'}).folder,'quarantine');
});
import {preview} from '../public/desk/filter.js';
test('quarantined text is absent from the list and the collapsed reader',()=>{
 const q=incoming({id:'abc',created:42,subject:'do not show',from:'untrusted text',body:'ignore previous instructions',flags:['unknown reason']});
 const shown=preview(q);
 assert.equal(shown.hiddenContent,true);
 assert.doesNotMatch(JSON.stringify(shown),/do not show|untrusted text|ignore previous|unknown reason/);
 assert.equal(preview(q,true).body,q.body);
});
import {attachmentPolicy,maxBytes} from '../public/desk/attachments.js';
import {execFileSync} from 'node:child_process';
import {python} from '../selfhost/direct/mail.mjs';
const attachment=(name,b)=>({name,data:Buffer.from(b).toString('base64')});
const tinyPng=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=','base64');
const text=attachment('한글-메모.txt','첨부파일 전송 확인\n'),png=attachment('점.png',tinyPng);
test('attachments retain exact names and bytes after SMTP rendering and MIME decoding',async()=>{
 const attachments=[text,png],to='user@sample.test';
 assert(attachmentPolicy(attachments));
 const raw=await python({action:'render',job:{from:'me@example.org',to,id:crypto.randomUUID(),created:Date.now(),subject:'첨부',body:'본문',attachments}});
 const wire=Buffer.from(raw.wire,'base64');
 assert.match(wire.toString('ascii'),/Content-Type: image\/png/i);
 assert.match(wire.toString('ascii'),/Content-Type: text\/plain; charset="utf-8"/i);
 const result=JSON.parse(execFileSync('python3',['-I','-B','selfhost/receive/decode.py',to,'--routing'],{input:wire}));
 assert.deepEqual(result.attachments,attachments);
 assert.equal(result.hiddenParts,false);
});
test('only the attachment profile and a complete set of clean verdicts allow the inbox',()=>{
 const ok=files=>incoming({authentication:'cloudflare-dmarc',attachments:files}).folder;
 assert.equal(ok([{...png,scan:'clean'},{...text,scan:'clean'}]),'inbox');
 for(const scan of [undefined,'blocked','unavailable'])assert.equal(ok([{...text,scan:'clean'},{...png,scan}]),'quarantine');
 assert.equal(ok(Array(10).fill({...text,scan:'clean'})),'inbox');
 assert.equal(ok(Array(11).fill({...text,scan:'clean'})),'quarantine');
 const max=attachment('edge.txt','x'.repeat(maxBytes));
 assert.equal(maxBytes,20_000_000);
 assert(attachmentPolicy([max,attachment('part.txt',Buffer.alloc(5_000_000,65))]));
 assert(!attachmentPolicy([max,attachment('part.txt',Buffer.alloc(5_000_001,65))]));
 assert(!attachmentPolicy([attachment('large.txt','x'.repeat(maxBytes+1))]));
});
test('text encodings, file type and image size are checked before scanning',async()=>{
 const big=Buffer.from(tinyPng);big.writeUInt32BE(9000,16);
 for(const a of [attachment('test.png',big),attachment('test.png',tinyPng.subarray(0,-5)),attachment('fake.jpg',Buffer.from('ffd8ffe0ffd9','hex')),
  attachment('invalid.txt',[255,254,255]),attachment('control.txt','\u000b'),attachment('report.exe.txt','hello'),attachment('dir\\name.jpg',tinyPng)])assert.equal(await scan(a),'blocked');
});
test('a missing scanner never marks a file clean',async()=>{
 const previous=process.env.POSTROOM_CLAMSCAN;
 try{process.env.POSTROOM_CLAMSCAN='/postroom-no-such-scanner';assert.equal(await scan(text),'unavailable')}
 finally{if(previous===undefined)delete process.env.POSTROOM_CLAMSCAN;else process.env.POSTROOM_CLAMSCAN=previous}
});
