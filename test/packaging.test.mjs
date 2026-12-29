import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,mkdirSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {projectFile,webFiles,sourceFiles,starterNames} from '../scripts/files.mjs';
import {starterZip} from '../scripts/pack.mjs';
test('only explicitly reviewed files can reach a browser or installer',t=>{
 const root=mkdtempSync(join(tmpdir(),'pr-build-'));t.after(()=>rmSync(root,{recursive:true,force:true}));
 mkdirSync(join(root,'public'));writeFileSync(join(root,'public/example.txt'),'unexpected data');
 for(const name of ['public/example.txt','public/.env','session/log','public/../README.md','postroom-data/cloud.json','test/flow.test.mjs'])assert.throws(()=>projectFile(root,name,true));
 symlinkSync('example.txt',join(root,'public/index.html'));assert.throws(()=>projectFile(root,'public/index.html'));
 writeFileSync(join(root,'public/llms.txt'),['-----BEGIN',' PRIVATE KEY-----'].join(''));
 assert.throws(()=>projectFile(root,'public/llms.txt'));
 const paths=[...webFiles,...sourceFiles];assert.equal(new Set(paths).size,paths.length);
 const zip=starterZip(fileURLToPath(new URL('../',import.meta.url)));
 assert.equal(zip.readUInt16LE(zip.length-12),paths.length);
});

test('Srebi ships its launcher, download and offline assets and keeps the original download route',()=>{
 const root=fileURLToPath(new URL('../',import.meta.url));
 const read=file=>projectFile(root,file).toString();
 assert.match(read('public/index.html'),/<title>Srebi /);
 assert.equal(starterNames[0],'srebi-starter.zip');
 assert.ok(starterNames.includes('postroom-starter.zip'));
 const app=read('public/desk/app.js');
 assert.ok(app.includes('href="/downloads/'+starterNames[0]+'"'));
 assert.ok(sourceFiles.includes('Start Srebi.command'));
 assert.ok(app.includes('Start Srebi.command'));
 const mail=read('public/desk/mailbox.js');
 const image=/class="sky" src="([^"]+)"/.exec(mail)[1];
 assert.ok(read('public/sw.js').includes("'/desk/mailbox.js'"));
 assert.ok(webFiles.includes('public'+image));
 assert.ok(read('public/sw.js').includes("'"+image+"'"));
});

import {mailList,mailboxViews,folderFrom,folderLink} from '../public/desk/mailbox.js';
const mail=[
 {id:'1',folder:'inbox',from:'Kim <a@example.org>',body:'hello',created:10,subject:'A',attachments:[{name:'one.pdf'}]},
 {id:'2',folder:'inbox',from:'other@example.org',body:'문서',created:9,subject:'B'},
 {id:'3',folder:'quarantine',from:'test',body:'classified',subject:'secret',created:8,attachments:[{name:'unsafe.zip'}]},
 {id:'4',folder:'sent',to:'other@example.org',subject:'reply',created:7}
];
const flags={starred:new Set(['1','3','4']),read:new Set(['2'])};
test('folder navigation, local marks, search and filters compose without mutating mail',()=>{
 assert.equal(folderFrom(folderLink('sent')),'sent');
 assert.equal(folderFrom('#inbox/constructor'),'inbox');
 assert.equal(folderFrom('#home'),'inbox');
 assert.deepEqual(mailList(mail,'inbox',flags,'ONE.PDF','files').map(m=>m.id),['1']);
 assert.deepEqual(mailList(mail,'inbox',flags,'','unread').map(m=>m.id),['1']);
 assert.deepEqual(mailList(mail,'inbox',flags,'','all',true).map(m=>m.id),['2','1']);
 assert.deepEqual(mailList(mail,'starred',flags).map(m=>m.id),['1','4']);
 assert.equal(mailList(mail,'inbox',flags,'문서')[0].id,'2');
 assert.equal(mail[0].id,'1');
});
test('quarantined content is absent from search, favorites, attachment filters and row markup',()=>{
 const find=q=>mailList(mail,'quarantine',flags,q);
 for(const q of ['secret','unsafe.zip','classified'])assert.equal(find(q).length,0);
 assert.equal(mailList(mail,'quarantine',flags,'','files').length,0);
 assert.equal(find('')[0].hiddenContent,true);
 const ui=mailboxViews({esc:String,icon:()=>'',states:{}});
 const html=ui.messages({records:mail,folder:'quarantine',flags,filter:'all',query:'',db:{},me:{addresses:[]}});
 assert.doesNotMatch(html,/secret|unsafe\.zip|classified|data-star=/);
});

test('GitHub release links cover the desktop builds and recovery kit without an external site',()=>{
 const root=fileURLToPath(new URL('../',import.meta.url));
 const read=name=>projectFile(root,name).toString('utf8');
 const version=JSON.parse(read('package.json')).version;
 const release='https://github.com/rozeta/srebi/releases/download/v'+version+'/';
 const readme=read('README.md');
 for(const asset of ['Srebi-'+version+'-mac-arm64.dmg','Srebi-'+version+'-windows-x64-setup.exe',
  'srebi_'+version+'-1_amd64.deb','srebi-source.zip','srebi-recovery.zip','SHA256SUMS']){
  assert.ok(readme.includes('('+release+asset+')'),asset);
 }
 const list=new Set([...sourceFiles,...webFiles]);
 for(const doc of ['README.md','INSTALL.md','PRIVACY.md','BACKUP.md']){
  const body=read(doc);
  assert.doesNotMatch(body,/https?:\/\/(?:www\.)?srebi\.com\b/i);
  for(const [,url] of body.matchAll(/\]\(([^)]+)\)/g)){
   if(!url.startsWith('https://')&&!url.startsWith('#'))assert.ok(list.has(url.split('#')[0]),url);
  }
 }
 assert.ok(![...list].some(name=>/(srebi-desktop|google-desktop|client_secret.*)\.json$|\.srebi(-key)?$|\.sealed$/.test(name)));
});
