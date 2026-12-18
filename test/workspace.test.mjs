import test from 'node:test';
import assert from 'node:assert/strict';
import {mailList,folderFrom,mailboxViews} from '../public/desk/mailbox.js';
import {marksFrom,markData,applyChanges,inFolder,demoMailbox,searchParts,tokens,shortcutKey} from '../public/desk/workspace.js';
test('mailbox shortcuts support Korean input and respect Latin keyboard layouts',()=>{
 for(const [code,key,result] of [['KeyJ','ㅓ','j'],['KeyK','ㅏ','k'],['KeyX','ㅌ','x'],['KeyC','ㅊ','c'],['KeyJ','Process','j'],['KeyJ','z','z'],['ArrowDown','ArrowDown','arrowdown']]){
  assert.equal(shortcutKey({key,code}),result);
 }
});
const date=new Date(2026,5,4,0,0).getTime();
const rows=[
 {id:'1',from:'달빛 서점 <book@moon.example>',subject:'서점 개관',body:'책과 여름',to:'sky@example.org',created:date,folder:'inbox',attachments:[{name:'안내 서류.PDF'},{name:'lights.jpg'}]},
 {id:'2',from:'moon@example.org',subject:'여름 책방',body:'새 소식',to:'sky@example.org',created:date-1,folder:'inbox',attachments:[{name:'price.xlsx'}]},
 {id:'3',from:'hidden@other.example',subject:'secret',body:'private',folder:'quarantine',created:date,attachments:[{name:'hidden.pdf'}]},
 {id:'4',from:'sky@example.org',to:'moon@example.org',subject:'여름 책방',folder:'sent',created:date}
];
const marks=marksFrom({read:['2'],starred:['1','3','4']});
const find=(q,f=[],folder='all')=>mailList(rows,folder,marks,q,f).map(m=>m.id);
test('field scopes combine with plain Korean words and preserve quoted phrases',()=>{
 assert.deepEqual(find('from:"달빛 서점" to:SKY subject:개관 filename:"안내 서류.PDF" 여름'),['1']);
 assert.deepEqual(find('from:moon has:attachment is:read'),['2']);
 assert.deepEqual(find('is:unread has:attachment is:starred'),['1']);
 assert.deepEqual(find('여름 책방'),['2','4']);
 assert.deepEqual(find('subject:"여름 책방" from:sky'),['4']);
 assert.deepEqual(find('from:달빛'.normalize('NFD')),['1']);
 assert.deepEqual(searchParts('from:"달빛 서점" "새 소식" subject:책방'),{from:'달빛 서점',text:'"새 소식"',subject:'책방'});
 assert.deepEqual(tokens('https://example.org'),[['','https://example.org']]);
});
test('local midnight is inclusive at the start, exclusive at the end',()=>{
 assert.deepEqual(find('after:2026-06-04 before:2026-06-05'),['1','4']);
 assert.deepEqual(find('before:2026-06-04'),['2']);
 assert.deepEqual(find('after:bad'),[]);
});
test('combined filters, attachment formats and blocked messages stay scoped',()=>{
 assert.deepEqual(find('', ['files','starred','unread']),['1']);
 assert.deepEqual(find('', ['xlsx'],'files'),['2']);
 assert.deepEqual(find('filename:lights',['pdf'],'files'),[]);
 assert.deepEqual(find('', ['image'],'files'),['1']);
 for(const folder of ['starred','all','files','quarantine','archived','snoozed'])
  for(const q of ['secret','from:hidden','filename:hidden.pdf','private'])assert.deepEqual(find(q,[],folder),[]);
 for(const f of ['starred','all','archived','snoozed','files'])assert.equal(inFolder(rows[2],f,marksFrom({archived:['3'],starred:['3'],snoozed:[['3',date+5000]]}),date),false);
});
test('archiving and snoozing change local views without rewriting mail',()=>{
 const before=JSON.stringify(rows),state=marksFrom();
 const undo=applyChanges(state,[{field:'archived',id:'1',value:true},{field:'snoozed',id:'2',value:date+5000}]);
 assert.equal(inFolder(rows[0],'archived',state,date),true);
 assert.equal(inFolder(rows[0],'inbox',state,date),false);
 assert.equal(inFolder(rows[1],'snoozed',state,date+4999),true);
 assert.equal(inFolder(rows[1],'inbox',state,date+5000),true);
 assert.equal(inFolder(rows[1],'snoozed',state,date+5000),false);
 const copy=marksFrom(JSON.parse(JSON.stringify(markData(state))));
 applyChanges(copy,undo);
 assert.deepEqual(copy,marksFrom());assert.equal(before,JSON.stringify(rows));
});
test('undo checks the expected state and batch input cannot edit the block list',()=>{
 const state=marksFrom();
 const undo=applyChanges(state,[{field:'starred',id:'1',value:true}]);
 state.starred.delete('1');
 assert.throws(()=>applyChanges(state,undo));
 for(const [field,id,value] of [['blocked','test',true],['read','/id',true],['read','id','yes'],['snoozed','id',-1],['constructor','id',true]])
  assert.throws(()=>applyChanges(state,[{field,id,value}]));
});
test('sample actions are disposable and renderer escapes subject, filename and search',()=>{
 const a=demoMailbox(),b=demoMailbox();
 a.flags.read.add('sample-0');assert.ok(!b.flags.read.has('sample-0'));
 assert.equal(folderFrom('#tour/files'),'files');
 assert.equal(folderFrom('#inbox/archived'),'archived');
 for(const r of a.records){assert.match(r.from,/[.]example>$/);assert.ok(r.attachments.every(f=>!f.data))}
 const unsafe='<svg onload="bad">';
 const view=mailboxViews({esc:s=>String(s??'').replaceAll('<','&lt;').replaceAll('"','&quot;'),icon:()=>'',states:{}});
 const v={records:[{...rows[0],subject:unsafe,attachments:[{name:unsafe}]}],flags:marks,db:true,folder:'files',query:'',filter:[],me:{addresses:[],domains:[]},checked:new Set()};
 const html=view.inbox(v)+view.advanced({...v,query:unsafe});
 assert.doesNotMatch(html,/<svg onload/);assert.match(html,/&lt;svg/);
 assert.match(view.inbox({...v,...b,demo:b}),/샘플/);
 assert.doesNotMatch(view.nav({...v,demo:b}),/#compose|#ai|#domains/);
});
