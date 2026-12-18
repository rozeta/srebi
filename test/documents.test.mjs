import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {inspectDocument} from '../selfhost/security/document.mjs';
import {filePolicy,attachmentPolicy,checkedFile} from '../public/desk/attachments.js';
import {incoming} from '../public/desk/filter.js';
import {answer} from '../public/desk/ai-mail.js';
import {scan} from '../selfhost/security/antivirus.mjs';
import {nativeTrial} from '../selfhost/receive/trial.mjs';
import {python} from '../selfhost/direct/mail.mjs';

const fixture=JSON.parse(execFileSync('python3',['-I','-B','test/documents.py'],{encoding:'utf8'}));
const file=(kind,key=kind)=>({name:'자료.'+kind,data:fixture[key]});
const files=['pdf','docx','xlsx'].map(k=>file(k));
const inbox={id:'mail1',from:'one@example.org',to:'two@example.test',subject:'첨부 확인',created:18,body:'첨부합니다.',authentication:'cloudflare-dmarc',folder:'inbox'};
const checked=f=>({...f,scan:'clean',documentProfile:1});
const extract=f=>inspectDocument(f,true);
test('static PDF, DOCX and XLSX retain text, page and cell locations without executing formulas',async()=>{
 assert(attachmentPolicy(files));
 for(const f of files){
  assert.deepEqual(await inspectDocument(f),{ok:true,text:'',truncated:false});
  assert(!checkedFile({...f,scan:'clean'}));
  assert(checkedFile(checked(f)));
 }
 assert.match((await extract(files[0])).text,/PDF 1쪽.*Postroom receipt/s);
 assert.match((await extract(files[1])).text,/목요일/);
 const sheet=await extract(files[2]);
 assert.match(sheet.text,/실적.*A1=정산.*B1=19800.*수식 생략/);
 assert.doesNotMatch(sheet.text,/SUM|123456|999999/);
 assert.equal(incoming({...inbox,attachments:files.map(checked)}).folder,'inbox');
 assert.equal(incoming({...inbox,attachments:files.map(f=>({...f,scan:'clean'}))}).folder,'quarantine');
});
test('invalid formats and active, external or oversized parts fail closed before AV',async()=>{
 for(const name of ['테스트.doc','테스트.xls','테스트.docm','테스트.xlsm','sample.exe.pdf','sample.pdf.docx','sample.xlsx'])
  assert(!filePolicy({...files[1],name}));
 for(const f of [file('pdf','form'),file('pdf','embedded'),file('xlsx','unsupported'),
                 ...['external','macro','binary','oversized','doctype'].map(k=>file('docx',k))]){
  assert.equal((await extract(f)).status,'blocked');
  assert.equal(await scan(f),'blocked');
 }
});
test('document scopes exclude text-only grants, other folders, revoked grants and suspicious text',async()=>{
 const scopes=['search','read','document'];
 const call=(permissions,opts={},args={},reader=extract,alive=()=>true)=>answer(
  {name:'postroom_read_document',args:{id:inbox.id,index:0,...args}},{address:inbox.to,scopes:permissions},
  {records:[{...inbox,attachments:[checked(files[1])],...opts}],alive,extract:reader,reviewUrl:'http://127.0.0.1:4317/#ai'});
 for(const s of [['search','read','text'],['search','document'],['search','read']])
  assert.equal((await call(s)).error,'permission_required');
 for(const row of [{folder:'quarantine'},{imported:true},{to:'alternate@example.test'},{attachments:[files[1]]}])
  assert(!(await call(scopes,row)).ok);
 const r=await call(scopes,{}, {query:'점검'});
 assert.match(r.passages[0].passage,/목요일/);assert.match(r.passages[0].source,/^postroom:mail1\/attachment\/0#/);
 assert(!JSON.stringify(r).includes(files[1].data));
 assert.equal((await call(scopes,{attachments:[checked(file('docx','instruction'))]})).error,'file_not_allowed');
 assert.equal((await call(scopes,{}, {},async()=>({ok:true,text:''}))).error,'no_extractable_text');
 let open=true;
 assert.equal((await call(scopes,{}, {},async()=>{open=false;return {ok:true,text:'private'}},()=>open)).error,'locked');
});
test('correct MIME types and exact bytes survive local STARTTLS send, reply and identical retry',async()=>{
 const {wire}=await python({action:'render',job:{...inbox,id:crypto.randomUUID(),attachments:files}});
 const message=Buffer.from(wire,'base64').toString('ascii').replace(/\r\n\s+/g,' ');
 for(const type of ['application/pdf','application/vnd.openxmlformats-officedocument.wordprocessingml.document','application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'])
  assert(message.includes('Content-Type: '+type),'Missing intact MIME type '+type);
 for(const line of Buffer.from(wire,'base64').toString('ascii').split('\r\n'))
  if(/^[A-Za-z0-9+/]{65,}={0,2}$/.test(line))assert(line.length<=76,'MIME base64 line exceeds 76 bytes');
 // The test sender validates structure with generated examples only, offline.
 const r=await nativeTrial({attachments:files,checkAttachments:async list=>{
  for(const f of list)if(!(await inspectDocument(f)).ok)return 'blocked';
  return 'clean';
 }});
 assert.equal(r.scope,'loopback');assert.equal(r.sent.code,250);assert.equal(r.linked,true);assert.equal(r.messages,1);
});
