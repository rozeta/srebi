import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,readFileSync,readdirSync,rmSync,mkdirSync,renameSync,existsSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomBytes,createHash} from 'node:crypto';
import {init,releaseVault} from '../selfhost/security/vault.mjs';
import {recovery} from '../selfhost/security/recovery.mjs';
import {backups} from '../selfhost/backup/service.mjs';
import {encodeBackup,readBackup,toEML} from '../public/desk/rescue.js';
import {backupPanel} from '../public/desk/backup-ui.js';
import {googleTarget,digest} from '../selfhost/backup/targets.mjs';
import {consent,exchange,macRegistration} from '../selfhost/backup/google.mjs';
import {realpathSync,chmodSync} from 'node:fs';
import {kit} from '../scripts/rescue-kit.mjs';

const code=randomBytes(32).toString('hex');
const mail={id:'letter',folder:'inbox',created:1234567890123,from:'person@example.test',to:'me@example.test',body:'secret body 한글',
 subject:'안녕',attachments:[{name:'../file.txt',data:'SGk=',scan:'clean'}],authentication:'verified',token:'do-not-export'};
const prefs={read:['letter'],starred:[],archived:[],snoozed:[['letter',120000]],blocked:['blocked.test'],delay:10};
async function fixture(letters=[mail]){
 const parts=[];for await(const chunk of encodeBackup(code,letters,prefs))parts.push(chunk);return Buffer.concat(parts);
}
function env(t){
 const base=mkdtempSync(join(tmpdir(),'srebi-kit-')),root=join(base,'vault'),dir=join(base,'out'),key=join(base,'codes'),k=randomBytes(32);
 t.after(()=>{releaseVault(root);rmSync(base,{recursive:true,force:true})});
 init(root,()=>k);mkdirSync(dir,{mode:0o700});mkdirSync(key,{mode:0o700});recovery(root).put(mail);
 return {base,root,dir,key:join(key,'test.srebi-key')};
}
test('private portable format authenticates all frames, ignores permissions and rejects malformed input',async()=>{
 const data=await fixture([mail,{...mail,id:'second'}]);
 assert.ok(!data.includes('secret body'));
 const letters=[],summary=await readBackup(new Blob([data]),code,m=>letters.push(m));
 assert.equal(summary.count,2);assert.equal(summary.attachments,2);assert.deepEqual(summary.prefs,prefs);
 assert.equal(letters[0].token,undefined);assert.equal(letters[0].authentication,undefined);
 assert.deepEqual(letters[0].attachments,[{name:'../file.txt',data:'SGk='}]);
 const end=pos=>pos+4+data.readUInt32BE(pos);
 const first=end(40),second=end(first),last=end(second);
 for(const damaged of [data.subarray(0,-1),data.subarray(0,last),Buffer.concat([data,Buffer.of(1)]),
  Buffer.concat([data.subarray(0,first),data.subarray(second,last),data.subarray(first,second),data.subarray(last)]),
  Buffer.concat([data.subarray(0,first),data.subarray(second)])]){
  await assert.rejects(readBackup(new Blob([damaged]),code));
 }
 for(const position of [0,28,41,44,second+20,data.length-1]){
  const changed=Buffer.from(data);changed[position]^=1;
  await assert.rejects(readBackup(new Blob([changed]),code));
 }
 await assert.rejects(readBackup(new Blob([data]),randomBytes(32).toString('hex')));
 await assert.rejects(fixture([mail,mail]));await assert.rejects(fixture([{...mail,id:'../escape'}]));
 assert.ok(!toEML(letters[0]).includes('../file'));
});
test('standalone files require no server and never overwrite an existing export',async t=>{
 const {base,key}=env(t),files=kit(),path=join(base,'letter.srebi');
 writeFileSync(path,await fixture());writeFileSync(key,code,{mode:0o600});
 const html=files.get('Srebi-Recovery.html'),js=html.match(/<script type="module">([\s\S]*?)<\/script>/)[1];
 assert.ok(html.includes("'sha256-"+createHash('sha256').update(js).digest('base64')+"'"));
 assert.ok(html.includes("connect-src 'none'"));assert.doesNotMatch(js,/innerHTML|fetch\(|eval\(|localStorage/);
 writeFileSync(join(base,'standalone.mjs'),files.get('restore.mjs'));
 const run=()=>spawnSync(process.execPath,['standalone.mjs',path,key,'new'],{cwd:base,encoding:'utf8'});
 const r=run();assert.equal(r.status,0,r.stderr);assert.doesNotMatch(r.stdout,/secret body/);
 assert.equal(JSON.parse(readFileSync(join(base,'new','00001-inbox.json'))).body,mail.body);
 assert.match(readFileSync(join(base,'new','00001-inbox.eml'),'utf8'),/SGk=/);
 assert.notEqual(run().status,0);
 assert.equal(readdirSync(join(base,'new')).length,3);
});
test('a first empty mailbox waits without a failed attempt and backs up on the next check',async t=>{
 const {base}=env(t),root=join(base,'new-mailbox'),key=randomBytes(32);
 init(root,()=>key);t.after(()=>releaseVault(root));
 let now=1790000000000;
 const options={home:base,clock:()=>now};
 const start=backups(root,options);
 await start.choose('add-folder');
 await start.tick();await start.tick(true);
 const panel=s=>backupPanel({protected:true,cloud:{backup:s.status()}});
 assert.equal(start.status().waitingForMail,true);
 assert.equal(start.status().targets[0].failed,false);
 assert.match(panel(start),/첫 편지 대기 중/);
 assert.doesNotMatch(panel(start),/최근 백업 실패/);
 assert.deepEqual(readdirSync(join(base,'Srebi-Backups')),[]);
 const again=backups(root,options);
 await again.enable(false);assert.doesNotMatch(panel(again),/첫 편지 대기 중/);
 await again.enable(true);
 recovery(root).put(mail);now+=900000;await again.tick();
 assert.equal(again.status().waitingForMail,false);
 assert.equal(again.status().targets[0].versions,1);
 assert.equal(again.status().targets[0].count,1);
 assert.equal(again.status().targets[0].attachments,1);
 // Missing data after success must still be reported. Keep the good copy.
 renameSync(join(root,'recovery'),join(base,'old-recovery'));
 now+=86400000;await again.tick();
 assert.equal(again.status().waitingForMail,false);
 assert.equal(again.status().targets[0].failed,true);
 assert.equal(again.status().targets[0].versions,1);
 assert.match(panel(again),/최근 백업 실패/);
});
test('daily job catches up, pauses, pins its folder and checks older receipts before deletion',async t=>{
 const {root,dir,key}=env(t),start=1790000000000;let now=start;
 const service=backups(root,{clock:()=>now});
 await service.tick();assert.equal(service.status().configured,false);
 await assert.rejects(service.setup({path:dir,codeFile:join(dir,'bad.srebi-key')}));
 await service.setup({path:dir,codeFile:key});service.remember(prefs);
 assert.ok(!readFileSync(join(root,'backup.sealed')).includes(readFileSync(key,'utf8').trim()));
 await service.tick();await service.tick();assert.equal(readdirSync(dir).length,1);
 const first=join(dir,readdirSync(dir)[0]);const unknown=join(dir,'srebi-1790000000000-'+'a'.repeat(32)+'.srebi');
 writeFileSync(unknown,'unowned');
 now+=86400000;await service.enable(false);await service.tick();assert.equal(readdirSync(dir).length,2);
 await service.enable(true);await service.tick();
 const old=join(dir,readdirSync(dir).find(n=>n.includes(String(now))));
 writeFileSync(old,'changed');
 now+=31*86400000;
 await service.tick();assert.ok(!existsSync(first));assert.ok(existsSync(unknown));assert.ok(existsSync(old));assert.equal(service.status().targets[0].cleanup,true);
 const latest=service.status().targets[0];assert.equal(latest.settings,true);
 renameSync(dir,dir+'-original');mkdirSync(dir);now+=86400000;await service.tick();
 assert.equal(service.status().targets[0].failed,true);assert.equal(readdirSync(dir).length,0);
 if(process.platform!=='win32'){
  const symlink=dir+'-link';symlinkSync(dir,symlink);
  await assert.rejects(service.setup({path:symlink}));
 }
});
test('corrupt remote copy cannot advance last success or trigger retention',async t=>{
 const {root,dir,key}=env(t);let now=1790000000000,corrupt=false,retired=false,data;
 const service=backups(root,{clock:()=>now,transport:async()=>({
  put:async src=>{data=readFileSync(src)},get:async (_,path)=>writeFileSync(path,corrupt?data.subarray(1):data),
  retire:async()=>{retired=true}
 })});
 await service.setup({path:dir,codeFile:key});await service.tick();
 const before=service.status().targets[0];assert.equal(before.count,1);
 now+=32*86400000;corrupt=true;await service.tick();
 assert.equal(service.status().targets[0].last,before.last);assert.ok(!retired);assert.ok(service.status().targets[0].failed);
});
test('loopback consent is single scope, checks state and uses PKCE',async()=>{
 let challenge;
 const result=await consent('demo','x@example.test',async url=>{
  const q=new URL(url).searchParams;assert.equal(q.get('scope'),'https://www.googleapis.com/auth/drive.file');
  assert.equal(q.get('code_challenge_method'),'S256');challenge=q.get('code_challenge');
  const redirect=q.get('redirect_uri');assert.ok(redirect.startsWith('http://127.0.0.1:'));
  assert.equal((await fetch(redirect+'?code=bad&state=bad')).status,403);
  await fetch(redirect+'?state='+q.get('state')+'&code=test');
 });
 assert.equal(result.code,'test');assert.equal(createHash('sha256').update(result.code_verifier).digest('base64url'),challenge);
});
test('Google token checks exact permissions, requested account and API origin before file access',async()=>{
 let scope='https://www.googleapis.com/auth/drive',calls=0;
 const send=async u=>{
  calls++;
  return Response.json(String(u).includes('/token')?{token_type:'Bearer',access_token:'test',scope}:{user:{emailAddress:'a@gmail.com'}});
 };
 await assert.rejects(exchange({}, {},'a@gmail.com',send),/scope/);assert.equal(calls,1);
 scope+='.file';
 await assert.rejects(exchange({}, {},'wrong@gmail.com',send),/account/);
 const {request}=await exchange({}, {},'a@gmail.com',send);
 await assert.rejects(request('https://example.test/drive/v3/files'),/endpoint/);
 assert.equal(calls,5);
});
test('simulated Drive session re-reads exact ID and only trashes a matching private version',async t=>{
 const {base}=env(t),file=join(base,'x'),out=join(base,'y'),target={id:'private-test'};
 const data=await fixture();writeFileSync(file,data);
 const item={...await digest(file),name:'encrypted.srebi'};
 let shared=false,wrong=false,trashed=false;
 const request=async (endpoint,options={})=>{
  const u=new URL(endpoint);
  const info={ownedByMe:true,shared,trashed:false,appProperties:{srebi:target.id}};
  if(u.searchParams.has('uploadType'))return new Response(null,{headers:{location:'https://www.googleapis.com/upload/drive/v3/files?upload_id=test'}});
  if(options.method==='PUT'){assert.deepEqual(Buffer.from(await options.body.arrayBuffer()),data);return Response.json({id:'file-1'})}
  if(options.method==='PATCH'){assert.deepEqual(JSON.parse(options.body),{trashed:true});trashed=true;return Response.json({trashed:true})}
  if(u.searchParams.has('alt'))return new Response(data);
  if(u.pathname.endsWith('file-1'))return Response.json({...info,id:'file-1',size:item.bytes,name:item.name,parents:['folder'],sha256Checksum:wrong?'bad':item.sha256});
  return Response.json({...info,id:'folder',mimeType:'application/vnd.google-apps.folder'});
 };
 const dest=await googleTarget(request,target,()=>{});
 await dest.put(file,item);await dest.get(item,out);assert.deepEqual(readFileSync(out),data);
 shared=true;await assert.rejects(dest.get(item,out+'2'),/owner/);
 shared=false;wrong=true;await assert.rejects(dest.retire(item),/changed/);assert.ok(!trashed);
 wrong=false;await dest.retire(item);assert.ok(trashed);
});

test('standard login keeps old receipts, pins account and runs only the selected Drive',async t=>{
 const {root,dir,base,key}=env(t);
 let id='one@example.test',now=1790000000000;
 const files=new Map(),uploads=[];
 const service=backups(root,{home:base,clock:()=>now,
  authorize:async()=>{if(!id)throw Error('denied');return {email:id}},
  install:root=>writeFileSync(join(root,'backup-google-standard.sealed'),'fixture'),
  transport:async(_,target)=>({
   async put(src,item){files.set(item.name,readFileSync(src));uploads.push(target.kind)},
   async get(item,path){writeFileSync(path,files.get(item.name))}
  })
 });
 writeFileSync(join(root,'backup-google.sealed'),'private');
 await service.setup({path:dir,codeFile:key});await service.setup({drive:true});
 await service.tick();
 const initial=service.status();
 id=null;await assert.rejects(service.choose('connect-standard'),/denied/);
 assert.deepEqual(service.status(),initial);
 id='one@example.test';
 await service.choose('connect-standard');await service.tick();await service.tick();
 assert.deepEqual(uploads,['folder','drive','standard']);
 const status=service.status();
 assert.equal(status.targets[1].paused,true);
 assert.equal(status.targets[2].versions,1);
 assert.ok(!JSON.stringify(status).includes(id));
 assert.equal(readFileSync(join(root,'backup-google.sealed'),'utf8'),'private');
 now+=86400000;await service.tick();assert.deepEqual(uploads.slice(3),['folder','standard']);
 await service.choose('use-drive');await service.tick();
 assert.equal(uploads.at(-1),'drive');
 await service.choose('disconnect-standard');assert.equal(service.status().linked,false);
 assert.equal(service.status().personal,true);
 id='wrong@example.test';await assert.rejects(service.choose('connect-standard'),/account/);
 await service.choose('folder-only');await service.tick(true);
 assert.equal(uploads.at(-1),'folder');
 assert.equal(service.status().targets[2].versions,2);
 await assert.rejects(service.choose('use-standard'),/access/);
});
test('first-time setup creates a separate private code and refuses a redirected key folder',async t=>{
 const {root,base,dir}=env(t);
 const service=backups(root,{home:base});
 if(process.platform!=='win32'){
  const redirect=join(base,'Srebi-Recovery-Key');symlinkSync(dir,redirect);
  await assert.rejects(service.choose('add-folder'),/private/);rmSync(redirect);
 }
 await service.choose('add-folder');await service.tick();
 const key=service.status().autoKey;
 assert.match(key,/^recovery-[a-f0-9]{12}\.srebi-key$/);
 await service.choose('add-folder');
 assert.deepEqual(readdirSync(join(base,'Srebi-Recovery-Key')),[key]);
 assert.equal(service.status().targets.length,1);
 const dest=join(base,'Srebi-Backups');
 assert.equal(readdirSync(dest).length,1);
 const archive=readFileSync(join(dest,readdirSync(dest)[0]));
 assert.equal((await readBackup(new Blob([archive]),readFileSync(join(base,'Srebi-Recovery-Key',key),'utf8'))).count,1);
});
test('one-time Google recovery only unlocks this device’s known private copy and exposes no key',async t=>{
 const {base,root}=env(t);
 let saved,tag,folder='test_folder',wrong=false,shared=false,corrupt=false;
 const service=backups(root,{home:base,authorize:async()=>({email:'test@example.test'}),
  install:r=>writeFileSync(join(r,'backup-google-standard.sealed'),'fixture'),
  transport:async(_,target)=>({
   async put(src,item){target.folder=folder;tag=target.id;item.id='file_test';saved={...item,data:readFileSync(src)}},
   async get(item,path){writeFileSync(path,saved.data)}
  }),
  temporary:async()=>async(endpoint,opts={})=>{
   assert.ok(!opts.method||opts.method==='GET');
   const u=new URL(endpoint),owner={ownedByMe:true,shared,trashed:false,appProperties:{srebi:tag}};
   const row={...owner,name:saved.name,size:saved.bytes,id:wrong?'file_other':saved.id,sha256Checksum:saved.sha256,parents:[folder]};
   if(u.searchParams.has('q'))return Response.json({files:[row]});
   if(u.pathname.endsWith(folder))return Response.json({...owner,id:folder,mimeType:'application/vnd.google-apps.folder'});
   if(u.searchParams.has('alt'))return new Response(corrupt?Buffer.alloc(saved.bytes):saved.data);
   return Response.json(row);
  }
 });
 await service.choose('connect-standard');service.remember(prefs);await service.tick();
 await service.recoverGoogle((path,report)=>{
  assert.equal(path,null);assert.deepEqual(Object.keys(report),['info','letters']);
  assert.equal(report.letters[0].body,mail.body);assert.equal(report.info.count,1);
  assert.equal(report.letters[0].token,undefined);assert.deepEqual(report.info.prefs,prefs);
 });
 const manual=path=>assert.deepEqual(readFileSync(path),saved.data);
 wrong=true;await service.recoverGoogle(manual);
 wrong=false;shared=true;await assert.rejects(service.recoverGoogle(manual),/missing/);
 shared=false;corrupt=true;await assert.rejects(service.recoverGoogle(manual),/integrity/);
 corrupt=false;await service.choose('disconnect-standard');await service.recoverGoogle(manual);
 assert.equal(service.status().enabled,false);
 assert.ok(!readdirSync(root).some(f=>f.startsWith('.retrieve-')));
});
test('recovery login requests online access without a preselected account',async()=>{
 const body=await consent('demo',null,async url=>{
  const q=new URL(url).searchParams;
  assert.equal(q.get('access_type'),'online');assert.equal(q.has('login_hint'),false);
  assert.equal(q.get('prompt'),'select_account consent');
  await fetch(q.get('redirect_uri')+'?state='+q.get('state')+'&code=ok');
 },false);
 assert.equal(body.code,'ok');
});

test('Mac source setup only accepts a local, non-redirected bundle with protected directories',{skip:process.platform==='win32'},t=>{
 const base=realpathSync(env(t).base),app=join(base,'Srebi.app'),dir=join(app,'Contents','Resources');
 mkdirSync(dir,{recursive:true,mode:0o755});
 assert.equal(macRegistration(base),join(dir,'srebi-desktop.json'));
 chmodSync(dir,0o777);
 assert.throws(()=>macRegistration(base),/client/);
 chmodSync(dir,0o755);
 symlinkSync(base,join(base,'alias'));
 assert.throws(()=>macRegistration(join(base,'alias')),/client/);
 renameSync(app,join(base,'redirected'));
 symlinkSync(join(base,'redirected'),app);
 assert.throws(()=>macRegistration(base),/client/);
});
test('a different installed Google client cannot replace the distribution identity',t=>{
 const {base}=env(t);
 const file=join(base,'test-registration.json');
 writeFileSync(file,JSON.stringify({installed:{
  project_id:'example-project',client_id:'fixture.apps.googleusercontent.com',client_secret:'dummy-test-value'
 }}),{mode:0o600});
 const program="import {standardReady} from './selfhost/backup/google.mjs';process.exitCode=standardReady()?1:0;";
 const result=spawnSync(process.execPath,['--input-type=module','-e',program],{env:{
  ...process.env,SREBI_DESKTOP:'1',SREBI_PACKAGED_OAUTH:file
 }});
 assert.equal(result.status,0);
});
