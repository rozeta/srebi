'use strict';
const {app,BrowserWindow,Menu,session,dialog,clipboard}=require('electron');
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const {join,dirname,delimiter}=require('node:path');
const {randomBytes}=require('node:crypto');
const {port,origin,isLocal,mayLoad,mayDownload,ready,config}=require('./policy.cjs');
const mac=process.platform==='darwin', win=process.platform==='win32';
app.setName('Srebi');
app.enableSandbox();
if(win)app.setAppUserModelId('org.srebi.Desktop');
const home=app.getPath('home');
const base=win?process.env.LOCALAPPDATA:app.getPath('appData');
const profile=join(base,'Srebi');
app.setPath('userData',profile);
const bundle=app.getAppPath(), runtime=join(process.resourcesPath,'runtime');
const node=join(runtime,win?'node.exe':'node');
const python=win?join(runtime,'python','python.exe'):join(runtime,'python','bin','python3');
const mcp=join(bundle,'scripts','postroom-mcp.mjs');
const data=join(profile,'postroom-data');
const serverArgs=[join(bundle,'selfhost','start.mjs'),...(process.argv.includes('--smtp-only')?['--smtp-only']:[])];
let window,service,companion,startingLegacy=false,stopping=false,connected=false,deadline;
function failed(reason){
 if(stopping)return;
 stopping=true;
 clearTimeout(deadline);
 if(window&&!window.isDestroyed())window.destroy();
 dialog.showErrorBox('Srebi를 열 수 없어요',reason);
 app.quit();
}
function linuxKey(){
 // The Linux wrapping key is not inside the app, its web profile or the mail backup.
 const dir=join(home,'.local','share','srebi-keys'),key=join(dir,'desktop-v1');
 fs.mkdirSync(dir,{recursive:true,mode:0o700});
 const st=fs.lstatSync(dir);
 if(!st.isDirectory()||st.uid!==process.getuid()||(st.mode&0o077))throw Error();
 if(!fs.existsSync(key)){
  if(fs.existsSync(join(data,'vault.info')))throw Error();
  const bytes=randomBytes(32);
  try{fs.writeFileSync(key,bytes,{mode:0o600,flag:'wx',flush:true})}finally{bytes.fill(0)}
 }
 return key;
}
function environment(){
 const env={HOME:home,PORT:String(port),POSTROOM_DATA:data,SREBI_DESKTOP:'1',SREBI_PYTHON:python,
  SREBI_PACKAGED_OAUTH:join(process.resourcesPath,'srebi-desktop.json'),
  PATH:[dirname(node),dirname(python),...(win?[join(process.env.SystemRoot,'System32')]:['/usr/bin','/bin','/usr/sbin','/sbin','/usr/local/bin','/opt/homebrew/bin'])].join(delimiter)};
 for(const k of ['USERPROFILE','SystemRoot','LOCALAPPDATA','APPDATA','ProgramFiles','TMPDIR','TMP','TEMP','LANG','POSTROOM_CLAMSCAN']){
  if(process.env[k])env[k]=process.env[k];
 }

 // Let xdg-open find the user's graphical session when launching Google consent.
 if(!mac&&!win)for(const name of ['DISPLAY','WAYLAND_DISPLAY','XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS','XDG_CURRENT_DESKTOP','XAUTHORITY']){
  if(process.env[name])env[name]=process.env[name];
 }
 if(mac&&fs.existsSync('/etc/ssl/cert.pem'))env.SREBI_CA_FILE='/etc/ssl/cert.pem';
 return env;
}
function backend(){
 const env=environment();
 if(!mac&&!win)env.POSTROOM_VAULT_KEY_FILE=linuxKey();
 service=spawn(node,serverArgs,{cwd:bundle,env,windowsHide:true,stdio:['ignore','ignore','ignore','ipc']});
 const lost=()=>failed('메일 서비스가 종료됐어요. 앱의 설치 위치와 이 기기의 키 접근 권한을 확인해 주세요. 기존 키와 메일함은 지우지 마세요.');
 service.once('error',lost);
 service.once('exit',lost);
 deadline=setTimeout(lost,55000);
 service.once('message',msg=>{
  if(!ready(msg)){
   if(msg?.code==='EADDRINUSE')return failed('다른 프로그램이 4318번 포트를 사용하고 있어요. 실행 중인 Srebi 창을 확인해 주세요.');
   return lost();
  }
  clearTimeout(deadline);
  connected=true;
  createWindow(msg.ticket);
 });
}
// Existing installations keep their enrolled browser and original directory.
// Only the bundled server is executed. No program from a selected folder is run.
async function launchLegacy(){
 if(startingLegacy)return;
 startingLegacy=true;
 const note=(message,detail)=>dialog.showMessageBox(window,{message,detail,buttons:['확인']});
 try{
  if(companion?.connected)return await note('기존 메일함이 실행 중이에요.','등록한 브라우저에서 http://127.0.0.1:4317/#inbox 를 여세요.');
  const busy=await new Promise(resolve=>{
   const conn=require('node:net').connect(4317,'127.0.0.1');
   conn.once('connect',()=>{conn.destroy();resolve(true)});
   conn.once('error',err=>resolve(err.code!=='ECONNREFUSED'));
  });
  if(busy)return await note('4317번 포트가 사용 중이에요.','이미 기존 Srebi를 켜뒀다면 등록한 브라우저를 사용하세요. 다른 프로그램이 이 포트를 사용 중이라면 먼저 확인해 주세요.');
  const pick=await dialog.showOpenDialog(window,{title:'기존 Srebi의 postroom-data 폴더 선택',properties:['openDirectory']});
  if(pick.canceled)return;
  const dir=pick.filePaths[0];
  if(require('node:path').basename(dir)!=='postroom-data'||!fs.lstatSync(dir).isDirectory()||
     fs.realpathSync(dir)===fs.realpathSync(data))throw Error();
  for(const name of ['browser.pub','vault.info','postroom.sqlite']){
   const stat=fs.lstatSync(join(dir,name));
   if(!stat.isFile()||stat.uid!==process.getuid()||stat.nlink!==1)throw Error();
  }
  const ok=await dialog.showMessageBox(window,{message:'기존 브라우저용 메일 서버를 시작할까요?',detail:dir+'\n\n기존 0.8 기본 키체인 설치에서만 사용하세요. 원래 설정에 따라 대기 중인 발송과 수신 확인이 재개돼요. 이 앱을 닫으면 함께 종료돼요.',buttons:['시작','취소'],defaultId:1,cancelId:1});
  if(ok.response!==0)return;
  const env=environment();
  delete env.SREBI_DESKTOP;
  Object.assign(env,{SREBI_COMPANION:'1',PORT:'4317',POSTROOM_DATA:dir});
  const sub=companion=spawn(node,serverArgs,{env,cwd:bundle,stdio:['ignore','ignore','ignore','ipc']});
  sub.once('message',msg=>{
   if(msg.type==='ready'&&!stopping)note('기존 메일함을 시작했어요.','기존에 등록한 브라우저에서 http://127.0.0.1:4317/#inbox 를 여세요.');
  });
  sub.once('error',()=>{});
  sub.once('close',()=>{
   companion=null;
   if(!stopping)note('기존 메일 서버가 종료됐어요.','원래 설치 위치에서 실행 상태와 키체인을 확인하세요.');
  });
 }catch{await note('기존 메일함을 실행할 수 없어요.','원래 등록한 0.8 설치의 postroom-data 폴더를 선택하세요.')}
 finally{startingLegacy=false}
}
function navigate(route){
 if(!window||window.isDestroyed()||!connected)return;
 if(window.isMinimized())window.restore();
 window.show();window.focus();
 if(route)window.loadURL(origin+'/#'+route).catch(()=>{});
}
function copyConfig(format){
 clipboard.writeText(config(node,mcp,format));
 dialog.showMessageBox(window,{type:'info',message:'MCP 설정을 복사했어요.',detail:'사용할 클라이언트의 기존 설정에 postroom 항목을 추가하세요. 메일 접근은 앱에서 별도로 승인해야 해요.'});
}
const go=(label,path,accelerator)=>({label,accelerator,click:()=>navigate(path)});
function menu(){
 const quit={label:'Srebi 종료',accelerator:'CmdOrCtrl+Q',click:()=>app.quit()};
 const about={label:'Srebi 정보',click:()=>app.showAboutPanel()};
 Menu.setApplicationMenu(Menu.buildFromTemplate([
  ...(mac?[{label:'Srebi',submenu:[about,go('설정','settings','CmdOrCtrl+,'),{type:'separator'},{role:'hide'},{role:'hideOthers'},{role:'unhide'},quit]}]:[]),
  {label:'메일',submenu:[go('메일 쓰기','compose','CmdOrCtrl+N'),go('받은편지함','inbox','CmdOrCtrl+1'),go('중요 메일','inbox/starred','CmdOrCtrl+2'),go('보낸편지함','inbox/sent','CmdOrCtrl+3'),go('임시보관함','inbox/draft','CmdOrCtrl+4'),go('격리함','inbox/quarantine','CmdOrCtrl+5'),go('보관함','inbox/archived','CmdOrCtrl+6'),go('나중에 보기','inbox/snoozed','CmdOrCtrl+7'),go('첨부파일','inbox/files','CmdOrCtrl+8'),go('전체 메일','inbox/all','CmdOrCtrl+9'),...(!mac?[go('설정','settings','CmdOrCtrl+,'),quit]:[])]},
  {label:'편집',submenu:[{role:'undo'},{role:'redo'},{type:'separator'},{role:'cut'},{role:'copy'},{role:'paste'},{role:'selectAll'}]},
  {label:'보기',submenu:[{role:'resetZoom'},{role:'zoomIn'},{role:'zoomOut'},{role:'togglefullscreen'}]},
  {label:'AI',submenu:[go('AI 연결 및 권한','ai'),{type:'separator'},{label:'Codex 설정 복사 (TOML)',click:()=>copyConfig('toml')},{label:'MCP 설정 복사 (JSON)',click:()=>copyConfig('json')}]},
  {label:'도움말',submenu:[go('데스크톱 사용 안내','docs'),go('샘플 메일로 둘러보기','tour'),go('일반 이메일 직접 송수신','native'),go('도메인 관리','domains'),go('메일 주소 관리','addresses'),
    ...(mac?[{label:'기존 브라우저 메일 서버 시작…',click:launchLegacy}]:[]),
    {label:'기존 브라우저 메일함 안내',click:async()=>{
     const response=await dialog.showMessageBox(window,{message:'기존 메일함은 등록한 브라우저에서 열어요.',detail:'원래 폴더에서 Srebi를 실행하고 등록한 브라우저에 아래 주소를 붙여넣으세요.\n\nhttp://127.0.0.1:4317/#inbox\n\n앱 전용 메일함과 키는 별도로 보관해요. 기존 메일을 보려면 원래 브라우저 등록을 유지하세요.',buttons:['주소 복사','닫기'],cancelId:1});
     if(response.response===0)clipboard.writeText('http://127.0.0.1:4317/#inbox');
    }},...(!mac?[about]:[])]}
 ]));
}
function createWindow(ticket){
 const ses=session.fromPartition('persist:srebi-mail-v1');
 ses.setPermissionRequestHandler((_,perm,cb)=>cb(false));
 ses.setPermissionCheckHandler(()=>false);
 ses.setDevicePermissionHandler(()=>false);
 ses.webRequest.onBeforeRequest((details,done)=>done({cancel:!mayLoad(details.url)}));
 ses.webRequest.onBeforeSendHeaders((details,done)=>{
  const headers=details.requestHeaders;
  if(isLocal(details.url))headers['X-Srebi-Window']=ticket;
  done({requestHeaders:headers});
 });
 ses.on('will-download',(event,item)=>{
  const url=item.getURL();
  if(!mayDownload(url))event.preventDefault();
 });
 window=new BrowserWindow({
  width:1240,height:844,minWidth:375,minHeight:530,title:'Srebi',show:false,
  icon:join(bundle,'desktop','icon.png'),backgroundColor:'#ffffff',
  webPreferences:{session:ses,webSecurity:true,sandbox:true,contextIsolation:true,nodeIntegration:false,
   nodeIntegrationInWorker:false,webviewTag:false,devTools:false,spellcheck:false,disableDialogs:false,
   allowRunningInsecureContent:false,navigateOnDragDrop:false}
 });
 const wc=window.webContents;
 wc.setWindowOpenHandler(()=>({action:'deny'}));
 wc.on('will-attach-webview',e=>e.preventDefault());
 wc.on('will-navigate',(e,url)=>{if(!isLocal(url)||new URL(url).pathname!=='/')e.preventDefault()});
 wc.on('will-redirect',e=>e.preventDefault());
 wc.on('render-process-gone',()=>failed('메일 창이 예기치 않게 종료됐어요. 앱을 다시 열어 주세요.'));
 window.once('ready-to-show',()=>window.show());
 window.on('closed',()=>{window=null;app.quit()});
 menu();
 window.loadURL(origin+'/#inbox').catch(()=>failed('앱 전용 메일함에 연결할 수 없어요.'));
}
if(!app.requestSingleInstanceLock())app.quit();
else{
 app.on('second-instance',()=>navigate());
 app.on('activate',()=>navigate());
 app.on('before-quit',()=>{
  stopping=true;clearTimeout(deadline);
  for(const child of [service,companion])if(child?.connected)child.disconnect();
 });
 app.on('will-quit',()=>{for(const child of [service,companion])if(child&&child.exitCode===null)child.kill()});
 app.on('window-all-closed',()=>app.quit());
 app.whenReady().then(()=>{
  app.setAboutPanelOptions({applicationName:'Srebi',applicationVersion:app.getVersion(),copyright:'© 2026 Srebi contributors · AGPL-3.0-only'});
  backend();
 }).catch(()=>failed('기기 키와 앱 설치 경로, 저장 폴더 권한을 확인해 주세요.'));
}
