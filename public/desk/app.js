import {restoreBackup,restoreVerified} from './backup-ui.js';
import {verifyFiles} from './maintenance.js';
import {nextStep} from './getting-started.js';
import {library} from './library.js';
import {submissionDigest,fingerprint,conversation,sendWarnings,issue,reliability} from './continuity.js';
import {applyBlock,blockPanel,normalizeDomain} from './block.js';
import {aiPanel} from './ai-panel.js';
import {attachmentPolicy,maxBytes,maxTotal,maxFiles,bytesOf,fileBytes,byteLabel,documentKind,checkedFile} from './attachments.js';
import {proof} from './device.js';
import {filePolicy,incoming,indicators,preview,directAuthenticated,peerAuthenticated} from './filter.js';
import {resilientMailbox} from './vault.js';
import {askPass,settings,download,upload} from './privacy.js';
import {nativePanel} from './native.js';
import {pathPanel} from "./paths.js";
import {labPanel} from "./lab.js";
import {directPanel,offerSPF} from "./direct.js";
import {markData,applyChanges,marksFrom,demoMailbox,fileTypes,shortcutKey,term} from './workspace.js';
import {visible,mailboxViews,folders,folderFrom,folderLink,friendly,glyphs} from './mailbox.js';
const main=document.querySelector("#main");
const shapes={...glyphs,home:'<path d="m3 11 9-8 9 8v10h-6v-7H9v7H3z"/>',globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',at:'<circle cx="12" cy="12" r="4"/><path d="M16 8v6c0 3 5 3 5-2a9 9 0 1 0-4 7"/>',inbox:'<path d="m3 13 3-8h12l3 8v6H3z"/><path d="M3 13h5l2 3h4l2-3h5"/>',plus:'<path d="M12 5v14M5 12h14"/>',book:'<path d="M3 4c4-1 7 0 9 2 3-2 6-3 9-2v15c-3-1-6 0-9 2-3-2-6-3-9-2zM12 6v15"/>',external:'<path d="M14 3h7v7m0-7-10 10M10 5H4v15h15v-6"/>',copy:'<rect x="8" y="8" width="12" height="13" rx="2"/><path d="M15 8V3H3v13h5"/>',lock:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>',write:'<path d="m4 16-1 5 5-1L20 8l-4-4zM13 7l4 4"/>',disk:'<rect x="3" y="4" width="18" height="13" rx="2"/><path d="M7 20h10M12 17v3"/>',check:'<path d="m4 12 5 5L20 6"/>',mail:'<rect x="2" y="5" width="20" height="15" rx="2"/><path d="m2 6 10 8L22 6"/>',link:'<path d="m10 14 4-4m-6 3-1 1a3 3 0 0 0 4 5l3-3m-4-8 3-3a3 3 0 0 1 5 4l-2 2"/>',download:'<path d="M12 3v12m-5-5 5 5 5-5M4 17v4h16v-4"/>',refresh:'<path d="M20 10a8 8 0 1 0-1 8M20 4v6h-6"/>'};
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const icon=(s)=>'<svg class="ui" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round">'+(shapes[s]||"")+'</svg>';
const expandIcons=()=>document.querySelectorAll('i[data-icon]').forEach(e=>e.innerHTML=icon(e.dataset.icon));
let attachmentBusy=false,revealed=null;
let me={domains:[],addresses:[],challenges:[],vault:"",transportReady:false,sharedDomain:""}, folder=folderFrom(location.hash), selected=null, challenge=null, records=[], db, warning="", composing=null, autoSave, timer, query="", syncing=false;
const getRoute=()=>{const r=location.hash.slice(1).split('/')[0];return !r||r==='home'||r==='tour'?'inbox':r};
function toast(s,undo){
 const e=document.querySelector('#notice');e.textContent=s;
 if(undo){
  const btn=document.createElement('button');btn.textContent='실행 취소';
  btn.onclick=async event=>{if(!event.isTrusted)return;btn.disabled=true;try{await undo()}catch(err){toast(err.message)}};
  e.append(btn);
 }
 clearTimeout(timer);timer=setTimeout(()=>e.textContent='',undo?9000:3200);
}
async function api(path,body,binary=false){
 if(db?.locked&&path!=='state')throw Error('메일함이 잠겨 있어요.');
 const url='/api/v1/'+path,method=body===undefined?'GET':'POST',encoded=JSON.stringify(body);
 const headers=await proof(method,url,encoded);
 if(body!==undefined)headers['Content-Type']='application/json';
 if(me.travel&&path!=='state')headers['X-Srebi-Home']=me.vault;
 let r;
 try{r=await fetch(url,{method,headers,body:encoded,cache:'no-store',redirect:'error'})}
 catch(err){if(me.travel)connection(false);throw err}
 if(me.travel&&path!=='local/document'&&path!=='state'){
  if(r.ok)connection(true);
  else if([403,502,504].includes(r.status))connection(false);
 }
 if(binary==='recovery'&&r.ok&&r.headers.get('Content-Type')==='application/json')return await r.json();
 if(binary&&r.ok){
  if(r.headers.get('Content-Type')!=='application/octet-stream')throw Error('원본을 확인할 수 없어요.');
  return await r.blob();
 }
 const d=await r.json().catch(()=>({error:"서버에 연결할 수 없어요."}));if(!r.ok || d.error)throw Object.assign(Error(d.error||"요청 실패"),{status:r.status});return d;
}
let loading='기기 등록 확인 중';
async function openVault(key){
 if(db?.id===key||db?.account===key)return;
 db?.close();
 const timer=setTimeout(()=>{if(!db){warning='브라우저 저장소 연결이 지연되고 있어요. 기존 편지는 그대로 두고 기다리는 중입니다. 다른 Srebi 창이 열려 있다면 닫아 주세요.';paint()}},6500);
 try{db=await resilientMailbox(key,status=>{loading=status;if(getRoute()==='inbox')paint()},()=>{
   if(db&&!db.locked)reload().then(async()=>{await catchUp();if(getRoute()==='inbox')paint()}).catch(e=>toast(e.message));
  });if(warning.startsWith('브라우저 저장소 연결'))warning='';}
 finally{clearTimeout(timer)}
}
window.addEventListener('pagehide',()=>{assistant.stop(false);db?.close()});
window.addEventListener('pageshow',event=>{if(event.persisted)location.reload()});

const savedCopies=new Map();
let copyWarning=false,originals=[];
async function localCopy(m){
 if(!me.protected)return;
 m=await db.expand(m);
 const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(m)));
 const sum=Array.from(new Uint8Array(hash)).join('.');
 if(savedCopies.get(m.id)===sum)return;
 const r=await api('local/recovery',[m]);if(me.cloud)me.cloud.recovery=r.usage;savedCopies.set(m.id,sum);
}
async function put(m){
 await db.put(m);
 try{await localCopy(m)}catch(err){copyWarning=true;if(m.folder==='inbox'||m.folder==='quarantine')throw err;toast(err.message)}
}
async function catchUp(){
 if(!me.protected||!db||db.locked)return;
 for(const m of originals){
  try{await localCopy(m)}catch(err){copyWarning=true;toast(err.message);return}
 }
 copyWarning=false;
}
let prefsTimer,lastPrefs='';
function backupPrefs(){return {...markData(flags),delay:delaySeconds()}}
function queuePrefs(){
 if(demo||me.travel||!me.cloud?.backup?.enabled||!db||db.locked)return;
 clearTimeout(prefsTimer);
 prefsTimer=setTimeout(async()=>{
  if(demo||me.travel||!me.cloud?.backup?.enabled||!db||db.locked)return;
  const prefs=backupPrefs(),key=JSON.stringify(prefs);
  if(lastPrefs===key)return;
  try{me.cloud.backup=await api('local/backup',{action:'prefs',prefs});lastPrefs=key}
  catch{toast('자동 백업에 표시 설정을 저장하지 못했어요.')}
 },500);
}
async function reload(){
 if(db.locked)return;
 const [prefs,all]=await Promise.all([db.marks(),db.all(true)]);
 if(db.locked)return;
 flags=prefs;queuePrefs();
 originals=all.map(m=>m.folder==='inbox'?incoming(m):m).sort((a,b)=>b.created-a.created);
 records=originals.map(m=>applyBlock(m,flags.blocked));
}
function connection(online){
 if(online&&me.offline){
  const notice=document.querySelector('#notice');
  if(notice.textContent.startsWith('내 메일 서버와 연결이 끊겼어요.'))toast('내 서버에 다시 연결했어요.');
  if(warning.startsWith('오프라인이에요.')||warning.startsWith('내 메일 서버와 연결이 끊겼어요.'))warning='';
 }
 me.offline=!online;
 const el=head.querySelector('[data-travel-status]');
 if(el){
  el.textContent=online?'내 서버 연결됨':'내 서버 연결 끊김';
  el.closest('a').className='connection '+(online?'online':'issue');
 }
}
async function sync(){if(syncing||!db||db.locked||!me.addresses.length)return;syncing=true;try{const data=await api("messages");me.cloud=data.cloud;me.allowance=data.allowance;me.manualSenders=data.manualSenders||[];if(data.directDomains){me.directDomains=data.directDomains;me.httpDomains=data.httpDomains||[];me.transportReady=me.bridgeReady||me.manualSenders.length>0||data.directDomains.length>0||me.httpDomains.length>0}const saved=[];
let failure;
for(const m of data.inbox){
 try{await put(incoming(m));saved.push(m.id)}catch(err){failure=err}
}
if(saved.length)await api("messages/ack",{ids:saved});
if(failure){await reload();throw failure}
const updates=new Map(data.sent.map(x=>[x.id,x]));await reload();
for(const m of records){
 const row=updates.get(m.id);if(!row)continue;
 const {receipt,...update}=row;
 if(m.folder==='sent'&&(m.state!==row.state||m.due!==row.due||m.detail!==row.detail||m.deliveryNotice?.code!==row.deliveryNotice?.code))await put({...m,...update});
 if(me.travel&&receipt&&m.folder==='draft'&&!m.imported&&composing?.id!==m.id&&sendingId!==m.id){
  const letter=await db.expand(m);
  if(receipt===await submissionDigest(letter)&&composing?.id!==m.id){
   await put({...letter,...update,folder:'sent'});
   toast('내 서버에서 접수를 확인해 보낸편지함으로 옮겼어요.');
  }
 }
}
await reload();}finally{syncing=false}}
async function refresh(){
 try {
  me=await api("state");
  if(!me.vault)throw Error("로그인 상태를 확인해 주세요.");
  sessionStorage.setItem("postroom-session",JSON.stringify({vault:me.vault,domains:me.domains,addresses:me.addresses,travel:me.travel}));
 } catch(err){
  if(err.status===401||err.status===403)sessionStorage.removeItem("postroom-session");
  const cached=sessionStorage.getItem("postroom-session");
  if(!(err instanceof TypeError)||!cached)throw err;
  Object.assign(me,JSON.parse(cached),{transportReady:false,bridgeReady:false,manualSenders:[],directDomains:[],httpDomains:[],challenges:[]});
  if(me.travel)me.offline=true;
  warning="오프라인이에요. 이 브라우저에 저장한 메일을 볼 수 있어요.";
 }
 await openVault(me.vault);await reload();await catchUp();challenge=me.challenges[0]||null;
}
const crumb=t=>'<div class="crumb">'+icon('home')+'<span>/</span>'+t+'</div>';
const btn=(url,t,i,kind="btn")=>'<a class="'+kind+'" href="#'+url+'">'+(i?icon(i):'')+esc(t)+'</a>';
const title=(h,p,action="")=>'<div class="titleBar"><div><h1>'+h+'</h1><p>'+p+'</p></div>'+action+'</div>';
let peerUI;
const peerReady=()=>Array.isArray(me.peers)&&me.protected&&!db?.locked&&!demo&&getRoute()==='peer';
function peerPage(){
 if(!peerReady())return settingsPage();
 if(peerUI)return peerUI.panel();
 import('./peer.js').then(({peerPanel})=>{
  peerUI??=peerPanel({api,user:()=>me,esc,icon,btn,title,toast,sync,ready:peerReady,compose:peer=>{
   composing=draftNew({from:peer.local,to:peer.remote,transport:'peer',peerPin:peer.pin});
   location.hash='compose';
  }});
  if(peerReady()){paint();peerUI.refresh().catch(e=>toast(e.message))}
 }).catch(()=>toast('기기 간 메일을 열 수 없어요. 로컬 앱 버전을 확인하세요.'));
 return '<div class="empty">기기 간 메일을 여는 중…</div>';
}
const native=nativePanel({api,crumb,title,btn,esc,paint,user:()=>me,cRow:(...args)=>cRow(...args)});
const paths=pathPanel({api,crumb,title,btn,esc,paint,user:()=>me,refresh,cRow:(...args)=>cRow(...args),toast});
const lab=labPanel({esc,api,btn,crumb,title,paint,user:()=>me});
const direct=directPanel({esc,api,btn,crumb,title,cRow:(...args)=>cRow(...args),refresh,paint,toast,user:()=>me});
const setupMail=()=>me.localDirect?'<div class="box routeQuick"><div><h3>이 컴퓨터에서 직접 주고받기</h3><p class="hint">SMTP로 보내고 답장을 받을 수 있는지 확인하세요.</p></div>'+btn("direct","직접 발송 설정","globe","quiet")+btn("native","직접 송수신",null,"textBtn")+'</div>':"";
const manualFor=(address,method)=>!me.travel&&!['peer','hmtp'].includes(method)?me.manualSenders?.find(r=>r.address===address):undefined;
const readyFor=(a,method="smtp")=>method==="hmtp"?!!me.httpDomains?.includes(a?.split("@")[1]):!!(manualFor(a,method)||me.bridgeReady||me.directDomains?.includes(a?.split("@")[1]));

const cRow=(label,value)=>`<div class="dnsrow"><div><small>${esc(label)}</small><br><code>${esc(value)}</code></div><button class="copyIcon" type="button" data-copy="${esc(value)}" aria-label="${esc(label)} 복사">${icon("copy")}</button></div>`;
function domains(){return crumb("도메인")+title("도메인 연결","공개 DNS에서 소유권을 확인한 뒤 주소를 만들 수 있어요.")+`<div class="grid2"><section class="box"><h2>내 도메인 추가</h2><form id="domainForm" class="form"><label>도메인<input name="domain" type="text" required placeholder="yourdomain.com" autocapitalize="none" spellcheck="false"></label><button class="btn">확인값 발급</button></form>${challenge?`<div class="sectionHead"><h2>TXT 레코드 등록</h2><span class="state">인증 대기</span></div><p class="hint">${esc(challenge.domain)}의 DNS에서 TXT 레코드를 추가한 뒤 확인하세요. 기존 MX 레코드는 그대로 두세요.</p>${cRow("이름","_postroom-verification")}${cRow("값",challenge.token)}<small>Cloudflare에서는 해당 도메인 → DNS → Records → Add record에서 TXT를 선택하세요. TTL은 Auto로 두세요. 하위 도메인을 연결할 때는 이름에 해당 하위 도메인까지 붙이세요.</small><div class="rowActions" style="margin-top:15px"><button class="btn" data-act="verify">소유권 확인</button><a class="textBtn" href="https://dash.cloudflare.com/" target="_blank" rel="noopener noreferrer">Cloudflare 열기</a></div>`:''}</section><section class="box"><h2>도메인 현황</h2>${me.domains.map(d=>`<div class="domainRow"><strong>${esc(d)}</strong><span class="state good">인증 완료</span><button class="textBtn" data-dns="${esc(d)}">MX 확인</button></div>`).join("")||'<p class="hint">인증을 마친 도메인이 여기에 표시돼요.</p>'}${me.challenges.map(m=>`<div class="domainRow"><span>${esc(m.domain)}</span><button class="textBtn" data-challenge="${esc(m.domain)}">설정 계속</button></div>`).join("")}${me.domains.length?btn("addresses","주소 만들기","plus","quiet"):''}<div class="callout">소유권 확인은 수신 경로를 바꾸지 않아요. 메일을 받으려면 발급한 주소와 수신용 MX 설정이 필요해요.</div></section></div>`+setupMail();}
function addresses(){const choices=[...new Set([...me.domains,...(me.sharedDomain?[me.sharedDomain]:[])])];return crumb("메일 주소")+title("내 메일 주소","사용할 도메인을 선택하고 원하는 이름을 등록하세요.")+`<div class="grid2"><section class="box"><h2>주소 만들기</h2>${choices.length?`<form class="form" id="addressForm"><label>주소 이름<input name="local" required placeholder="hello" maxlength="64"></label><label>도메인<select name="domain">${choices.map(d=>'<option>'+esc(d)+'</option>').join("")}</select></label><button class="btn">주소 발급</button></form>`:`<p class="hint">먼저 사용하려는 도메인의 소유권을 확인해 주세요. 서비스 공용 주소는 운영 도메인 연결 후 열려요.</p><div style="margin-top:16px">${btn("domains","도메인 연결","plus")}</div>`}</section><section class="box"><h2>발급된 주소</h2>${me.addresses.map(a=>cRow("메일 주소",a)).join("")||'<p class="hint">아직 발급된 주소가 없어요.</p>'}${me.addresses.length?`<p class="callout">${me.transportReady?"발송이 설정된 도메인이 있어요. 각 주소의 상태는 작성 화면에서 확인하세요.":"주소가 등록됐어요. 발송과 수신을 별도로 설정할 수 있어요."}</p>`:''}</section></div>`+setupMail();}
const states={accepted:"상대 서버 수락",rejected:"상대 서버 거절",deferred:"재시도 대기",blocked:"발송 중단",queued:"발송 대기",processing:"서버 처리 중",submitted:"발송 서버 접수",uncertain:"처리 확인 필요",failed:"발송 실패"};
const previousMail=library({api,esc,icon,ready:()=>me.protected&&db&&!db.locked&&getRoute()==='library'&&!demo});
const views=mailboxViews({esc,icon,states});
const mobile=matchMedia('(max-width: 740px)');
const rail=document.getElementById('rail'),head=document.getElementById('head'),work=document.getElementById('workspace'),shade=document.getElementById('shade');
const wide=matchMedia('(min-width: 1040px)');
const checked=new Set();
const isTour=()=>/^#tour(?:\/|$)/.test(location.hash);
let demo=null;
let collapsed=false,filter=[],oldest=false,compact=false;
try{compact=localStorage.getItem('srebi-density')==='dense'}catch{}
try{collapsed=localStorage.getItem('srebi-compact')==='yes'}catch{}
if(isTour())demo={...demoMailbox(),compact,collapsed,oldest};
let flags=marksFrom();
const current=()=>({
 me,route:getRoute(),folder,records:demo?.records||records,flags:demo?.flags||flags,query,filter,oldest,db,loading,syncing,collapsed,locked:!!db?.locked,checked,selected,compact,demo,
 alert:demo?'':copyWarning||me.cloud?.disk?.hold?'복구 공간을 확인해 주세요.':
 issue(me.cloud)?issue(me.cloud):me.cloud?.disk?.low?'저장 공간이 부족해요.':db?.previous==='waiting'?'이전 메일함 연결 대기 중':
 db?.previous==='locked'?'이전 메일함 잠금 해제 필요':db?.previous==='error'?'이전 메일함 연결 확인 필요':
 me.cloud?.enabled&&!me.cloud?.scanner?'첨부 검사기를 찾지 못해 첨부 저장을 차단해요.':''
});
function inbox(){
 const v=current();
 const src=v.records.find(m=>m.id===selected);
 if(selected&&(!src||src.folder==='quarantine'))selected=v.selected=null;
 return views.inbox(v,selected?detail():'');
}
function settingsPage(){
 if(me.travel)return title('이동 메일함',me.offline?'서버 연결이 끊겼어요. 연결이 돌아오면 받은편지함에서 동기화하세요.':'등록한 내 서버와 동기화합니다.')+
  '<section class="box pref"><h2>내 서버와 이 기기</h2><p class="hint">새 편지와 답장은 내 서버에서 받습니다. 노트북은 저장이 끝난 편지만 수신 확인을 보내요. 초안과 보낸 편지는 이 브라우저에 저장합니다. 발송 도중 끊겼다면 같은 초안을 유지하고 받은편지함에서 동기화하세요.</p><p class="hint">도메인과 회선은 내 서버에서 관리하세요. 이 연결에서는 AI 권한과 수신 설정을 변경할 수 없어요.</p></section>'+
  '<section class="box pref"><h2>이 기기의 메일함과 보안</h2>'+settings(db,me,copyWarning)+'</section>'+blockPanel(flags.blocked,esc);
 return title('설정','이 기기의 메일 보관과 연결을 관리하세요.')+
  '<section class="box pref"><h2>메일함과 보안</h2>'+settings(db,me,copyWarning)+'</section>'+
  blockPanel(flags.blocked,esc)+
  '<section class="box pref"><h2>연결 관리</h2>'+[
   ['domains','도메인 관리','globe'],['addresses','메일 주소','at'],
   ...(me.protected?[['trust','메일 점검과 원본 보관','shield'],['ai','AI 연결 및 권한','spark']]:[]),
   ...(Array.isArray(me.peers)?[['peer','기기 간 메일','sync']]:[]),
   ...(me.localDirect?[['direct','직접 발송 설정','send'],['native','일반 이메일 직접 송수신','tray'],...(me.smtpOnly?[]:[['paths','전송 시험','sync']])]:[]),
   ['docs','설치 가이드','book']
  ].map(([path,label,i])=>`<a href="#${path}" class="prefLink">${icon(i)}${label}${icon('right')}</a>`).join('')+'</section>';
}
function drawer(open){
 open=!!open&&mobile.matches;
 shade.hidden=!open;work.inert=open;rail.inert=!open&&mobile.matches;
 document.body.classList.toggle('opened',open);
 if(open)rail.querySelector('[data-act=hideNav]').focus();
}
mobile.addEventListener('change',()=>drawer(false));
function layout(v){
 const scroll=rail.scrollTop;
 document.body.classList.toggle('compact',collapsed);
 rail.innerHTML=views.nav(v);head.innerHTML=views.header(v);
 rail.scrollTop=scroll;rail.inert=mobile.matches&&shade.hidden;
}
function paint(){
 const v=current();
 const pages={peer:peerPage,library:()=>me.protected?previousMail.panel():settingsPage(),trust:()=>me.protected?reliability({me,records,esc,icon,delay:delaySeconds(),notice:current().alert}):settingsPage(),ai:assistant.panel,domains,addresses,inbox,compose,detail,docs,direct,lab,paths,native,settings:settingsPage};
 const r=me.travel&&!['inbox','detail','compose','settings'].includes(v.route)?'settings':Object.hasOwn(pages,v.route)?v.route:'inbox';
 const focus=document.activeElement;
 const listTop=main.dataset.folder===folder?main.querySelector('#messages')?.scrollTop||0:0;
 main.dataset.folder=folder;
 const pane=main.querySelector('.readingPane'),readTop=pane?.scrollTop||0;
 const oldSearch=focus?.id==='search'?[focus.selectionStart,focus.selectionEnd]:null;
 main.className='page-'+(v.locked?'locked':r);
 const content=v.locked?'<section class="empty lockPanel"><span>'+icon('lock')+'</span><h1>잠긴 메일함</h1><p>이 브라우저에 저장된 편지를 보려면 암호를 입력하세요.</p><button class="btn" data-act="unlock">잠금 해제</button></section>':pages[r]();
 layout(v);
 main.innerHTML=(warning?'<div class="errorbox routeError" role="alert">'+esc(warning)+'</div>':'')+content;
 expandIcons();
 const list=main.querySelector('#messages'),reader=main.querySelector('.readingPane');
 if(list)list.scrollTop=listTop;
 if(reader){reader.dataset.letter=selected;if(pane?.dataset.letter===selected)reader.scrollTop=readTop}
 checkPartial();
 const name=r==='inbox'?folders[folder][0]:r==='detail'?'메일 읽기':main.querySelector('h1')?.textContent||'메일';
 document.title=(v.locked?'잠긴 메일함':name)+' · Srebi';
 if(oldSearch&&r==='inbox'&&!v.locked){
  const input=head.querySelector('#search');if(!input)return;input.focus({preventScroll:true});input.setSelectionRange(...oldSearch);
 }
}
function checkPartial(){
 const box=main.querySelector('[data-mixed]');if(box)box.indeterminate=true;
}
function drawRows(reset=true){
 if(reset){
  checked.clear();
  if(selected){selected=null;main.querySelector('.readingPane')?.remove();main.querySelector('.inboxPane')?.classList.remove('split')}
 }
 const container=document.getElementById('results');
 if(container){
  const top=document.getElementById('messages')?.scrollTop||0;
  container.innerHTML=views.results(current());checkPartial();
  if(!reset)document.getElementById('messages').scrollTop=top;
  const count=main.querySelector('#mailCount');if(count)count.textContent=views.countLabel(current(),container.querySelectorAll('.letter').length);
 }
}
function resetList(){query='';filter=[];checked.clear();selected=null}
function canPaintList(){
 return getRoute()==='inbox'&&!demo&&!selected&&!checked.size&&shade.hidden&&!document.querySelector('input:focus,textarea:focus,button:focus-visible,dialog[open],details[open]');
}
document.getElementById('skip').addEventListener('click',e=>{e.preventDefault();main.focus()});
shade.addEventListener('click',()=>{drawer(false);head.querySelector('[data-act=showNav]')?.focus()});
rail.addEventListener('click',e=>{
 const link=e.target.closest('a');
 if(!link)return;
 drawer(false);
 if(link.hash===location.hash&&getRoute()==='inbox'){resetList();paint()}
});
const dialog=document.createElement('dialog');
dialog.className='mailDialog';dialog.setAttribute('aria-labelledby','dialogName');document.body.append(dialog);
dialog.addEventListener('close',()=>{if(!dialog.open)dialog.replaceChildren()});
function showPanel(title,content){
 dialog.innerHTML=`<div class="dialogHead"><h2 id="dialogName">${title}</h2>${views.action('closeDialog','닫기','close')}</div>${content}`;
 dialog.showModal();
}
function commands(){
 const v=current(),mail=getRoute()==='inbox';
 const items=[
  ...(mail&&head.querySelector('#search')?[['메일 검색','find','/','search'],...(folder==='quarantine'?[]:[['상세 검색','tune','','advanced']])]:[]),
  ...(v.demo?[['둘러보기 종료','back','','#inbox']]:[['메일 쓰기','pen','C','#compose'],['샘플 메일로 둘러보기','tray','','#tour']]),
  ...Object.entries(folders).filter(([f])=>!v.demo||!['draft','sent','quarantine'].includes(f)).map(([f,[label,i]])=>[label,i,'',v.demo?views.tourLink(f):folderLink(f)]),
  ...(!v.demo&&me.travel?[['설정','gear','','#settings']]:!v.demo?[['도메인 관리','globe','','#domains'],['메일 주소','at','','#addresses'],['이전 메일 찾기','find','','#library'],['메일 점검','shield','','#trust'],['설정','gear','','#settings'],['사용 가이드','book','','#docs']]:[])
 ];
 showPanel('빠른 작업',`<input id="findAction" type="search" autocomplete="off" placeholder="작업 또는 편지함 찾기" aria-label="작업 검색"><div class="commandList">
  ${items.map(([label,i,key,dest])=>`<button data-go="${dest}">${icon(i)}${label}${key?'<kbd>'+key+'</kbd>':''}</button>`).join('')}
  <p hidden>일치하는 작업이 없어요.</p></div>
  <p class="keyHelp"><kbd>J</kbd><kbd>K</kbd> 메일 이동　<kbd>Enter</kbd> 열기　<kbd>X</kbd> 선택　<kbd>Esc</kbd> 닫기　<kbd>?</kbd> 빠른 작업</p>`);
 dialog.querySelector('input').focus();
}
dialog.addEventListener('input',e=>{
 if(e.target.id!=='findAction')return;
 for(const b of dialog.querySelectorAll('[data-go]'))b.hidden=!b.textContent.toLowerCase().includes(e.target.value.toLowerCase().trim());
 dialog.querySelector('.commandList p').hidden=!!dialog.querySelector('[data-go]:not([hidden])');
});
dialog.addEventListener('keydown',e=>{
 if(e.isComposing||!dialog.querySelector('#findAction'))return;
 const items=[...dialog.querySelectorAll('#findAction,[data-go]:not([hidden])')];
 if(e.key==='Enter'&&e.target===items[0]){e.preventDefault();items[1]?.click()}
 if(['ArrowDown','ArrowUp'].includes(e.key)){
  e.preventDefault();items[(items.indexOf(e.target)+(e.key==='ArrowDown'?1:-1)+items.length)%items.length].focus();
 }
});
function advanced(){showPanel('상세 검색',views.advanced(current()));dialog.querySelector('input').focus()}
dialog.addEventListener('submit',e=>{
 if(e.target.id==='anotherTime'){
  e.preventDefault();
  const field=e.target.elements.when,when=new Date(field.value).getTime();
  if(!Number.isFinite(when)||when<=Date.now()){
   field.setCustomValidity('현재보다 늦은 시간을 선택하세요.');field.reportValidity();field.setCustomValidity('');return;
  }
  if(e.isTrusted){
   dialog.close();organize('later',when,dialog.dataset.one==='yes').catch(err=>toast(err.message));
  }
  return;
 }
 if(e.target.id!=='advanced')return;
 e.preventDefault();
 const data=new FormData(e.target);
 const next=[data.get('text').trim(),...['from','to','subject','filename','after','before'].map(k=>{
  const val=data.get(k).replaceAll('"','').trim();return val?term(k,val):'';
 })].filter(Boolean).join(' ');
 if(next.length>500||data.get('before')&&data.get('after')>=data.get('before')){
  const field=e.target.elements[next.length>500?'text':'before'];
  field.setCustomValidity(next.length>500?'검색 조건은 합쳐서 500자까지 입력하세요.':'종료일은 시작일 이후로 지정하세요.');
  field.reportValidity();field.setCustomValidity('');return;
 }
 if(data.get('all')&&folder!=='all'){
  folder='all';history.replaceState(null,'',demo?views.tourLink(folder):folderLink(folder));filter=[];
 }
 dialog.close();selected=null;checked.clear();query=next;paint();
});
function closePane(){
 const id=selected;selected=null;revealed=null;
 if(getRoute()==='detail')location.hash=folderLink(folder);
 else {paint();focusLetter(id)}
}
function focusLetter(id){
 const target=[...main.querySelectorAll('.openLetter')].find(el=>el.dataset.id===id);
 target?.focus({preventScroll:true});target?.scrollIntoView({block:'nearest'});
}
function togglePick(input){
 if(input.id==='checkAll'){
  checked.clear();
  if(input.checked)for(const m of visible(current()))if(m.folder==='inbox')checked.add(m.id);
 }else if(input.checked)checked.add(input.dataset.pick);
 else checked.delete(input.dataset.pick);
 drawRows(false);
 const next=[...main.querySelectorAll('.pick')].find(el=>el.id===input.id&&el.dataset.pick===input.dataset.pick);
 next?.focus({preventScroll:true});
}
function chooseTime(){
 const tomorrow=new Date();tomorrow.setDate(tomorrow.getDate()+1);tomorrow.setHours(9,0,0,0);
 const option=(label,time)=>`<button data-snooze="${time}">${icon('clock')}${label}<small>${esc(new Date(time).toLocaleString('ko',{month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}))}</small></button>`;
 showPanel('나중에 보기',`<p class="hint">정한 시간이 지나면 받은편지함에 다시 표시돼요. 앱을 닫았다면 다음에 열 때 확인할 수 있어요.</p>
 <div class="commandList">${option('한 시간 후',Date.now()+3600000)}${option('내일 아침',tomorrow.getTime())}</div>
 <form class="form" id="anotherTime"><label>날짜와 시간 직접 선택<input type="datetime-local" name="when" required></label><button class="btn">이 시간에 다시 보기</button></form>`);
}
let updating=false;
async function changeMarks(changes,label,allowUndo=true,close=false){
 const store=db,tour=demo;
 if(!changes.length||!store||store.locked||updating)return;
 updating=true;
 try{
  let undo;
  if(tour)undo=applyChanges(tour.flags,changes);
  else{
   const result=await store.marks('batch',changes);
   if(store!==db||store.locked)return;
   flags=result.state;queuePrefs();undo=result.undo;
   records=originals.map(m=>applyBlock(m,flags.blocked));
  }
  if(tour!==demo)return;
  checked.clear();
  if(close)closePane();else if(['inbox','detail'].includes(getRoute()))paint();
  if(!label)return;
  toast(label,allowUndo&&undo.length?()=>{
   if(store===db&&!store.locked&&tour===demo)return changeMarks(undo,'변경을 취소했어요.',false);
  }:null);
 }finally{updating=false}
}
async function organize(action,when,one){
 const v=current();
 const targets=(one?v.records.filter(m=>m.id===selected):visible(v).filter(m=>checked.has(m.id))).filter(m=>m.folder==='inbox');
 if(!targets.length)return;
 const field=({mark:'read',favorite:'starred',archive:'archived',later:'snoozed'})[action];
 const later=field==='snoozed';
 const remove=targets.every(m=>later?v.flags.snoozed.get(m.id)>Date.now():v.flags[field].has(m.id));
 if(later&&!remove&&!when){chooseTime();dialog.dataset.one=one?'yes':'no';return}
 const value=later?remove?0:when:!remove;
 const changes=targets.map(m=>({field,id:m.id,value}));
 if(!remove&&(later||action==='archive'))for(const m of targets)changes.push({field:later?'archived':'snoozed',id:m.id,value:later?false:0});
 const label={mark:remove?'안 읽음으로 표시했어요.':'읽음으로 표시했어요.',favorite:remove?'중요 표시를 해제했어요.':'중요 메일로 표시했어요.',archive:remove?'받은편지함으로 옮겼어요.':'보관했어요.',later:remove?'받은편지함으로 옮겼어요.':'나중에 보기로 옮겼어요.'}[action];
 await changeMarks(changes,targets.length+'통을 '+label,true,one&&(action!=='favorite'));
}
async function openLetter(b){
 const v=current(),m=v.records.find(x=>x.id===b.dataset.id);
 if(!m||!db||db.locked)return;
 revealed=null;checked.clear();
 if(m.folder==='draft'){
  if(v.demo)return;
  if(m.id===sendingId)return toast('이 메일을 보내는 중이에요.');
  const draft=await db.expand(m);
  if(!db.locked&&b.isConnected){composing=draft;location.hash='compose'}
  return;
 }
 if(m.folder==='inbox'&&!v.flags.read.has(m.id)){
  if(v.demo)v.flags.read.add(m.id);
  else try{await saveMark('read',m.id,true)}catch(err){toast(err.message)}
 }
 if(!b.isConnected||db.locked||demo!==v.demo)return;
 selected=m.id;
 if(!demo&&(m.folder==='quarantine'||!wide.matches)&&getRoute()!=='detail')location.hash='detail';
 else{
  paint();const pane=main.querySelector('.readingPane');
  pane?.focus({preventScroll:true});if(!wide.matches)window.scrollTo(0,0);
  main.querySelector('.letter.active')?.scrollIntoView({block:'nearest'});
 }
}
document.addEventListener('keydown',e=>{
 if(e.defaultPrevented||e.isComposing||document.querySelector('dialog[open]'))return;
 if(e.key==='Escape'&&!shade.hidden){e.preventDefault();shade.click();return}
 if(e.key==='Escape'&&e.target.id==='search'){
  e.preventDefault();
  if(query){e.target.value='';query='';drawRows()}else e.target.blur();
  return;
 }
 if(e.key==='Escape'&&checked.size&&getRoute()==='inbox'){e.preventDefault();checked.clear();drawRows(false);main.focus({preventScroll:true});return}
 if(e.target.closest('input,select,textarea,[contenteditable]')||!shade.hidden||db?.locked||e.altKey)return;
 const key=shortcutKey(e),mod=e.ctrlKey||e.metaKey;
 if(!mod&&key==='?'||mod&&e.shiftKey&&key==='p'){e.preventDefault();commands();return}
 if(key==='escape'&&selected){e.preventDefault();closePane();return}
 if(getRoute()!=='inbox')return;
 if((key==='/'&&!mod)||(mod&&key==='k')){
  e.preventDefault();document.getElementById('search')?.focus();return;
 }
 if(mod||e.shiftKey)return;
 if(key==='x'&&e.isTrusted){
  const row=e.target.closest('.letter'),box=row?.querySelector('.pick');
  if(box){e.preventDefault();box.checked=!box.checked;togglePick(box);focusLetter(box.dataset.pick)}
  return;
 }
 if(key==='c'&&!demo){e.preventDefault();location.hash='compose';return}
 if(['j','k','arrowup','arrowdown'].includes(key)){
  const list=[...main.querySelectorAll('.openLetter')];
  if(!list.length||!wide.matches&&selected)return;
  e.preventDefault();
  const i=list.indexOf(document.activeElement.closest('.openLetter')||main.querySelector('.letter.active .openLetter'));
  list[Math.min(list.length-1,Math.max(0,i+(['j','arrowdown'].includes(key)?1:-1)))].focus();
 }
});
async function saveMark(field,id,value){
 const store=db;
 if(!store||store.locked)return;
 const update=await store.marks(field,id,value);
 if(db===store&&!db.locked){flags=update;queuePrefs()}
}

function defaultFrom(){
 const single=!me.travel&&me.manualSenders?.length===1?me.manualSenders[0].address:null;
 if(!me.manualSenders?.length&&offerSPF(me,{from:me.cloud?.spfMailbox}))return me.cloud.spfMailbox;
 return single&&me.addresses.includes(single)?single:me.addresses[0]||"";
}
function draftNew(data={}){return {id:crypto.randomUUID(),folder:"draft",created:Date.now(),from:defaultFrom(),to:"",subject:"",body:"",attachments:[],...data}}
function fileList(files){
 if(!files?.length)return '';
 const used=files.reduce((n,f)=>n+fileBytes(f),0);
 return '<div class="fileList">'+files.map((f,i)=>'<div><span>'+esc(f.name)+'</span><small>'+byteLabel(fileBytes(f))+'</small><button type="button" class="quiet" aria-label="'+esc(f.name)+' 삭제" data-remove-file="'+i+'">삭제</button></div>').join('')+
 '<small>'+files.length+' / 10개 · '+byteLabel(used)+' / 25 MB</small>'+(used>18000000?'<p class="callout">Cloudflare 수신 주소로 보낼 때는 본문과 인코딩을 포함해 25MiB를 넘으면 거절돼요. 첨부 합계를 18MB 이하로 나누는 편이 좋아요.</p>':'')+'</div>';
}
const readyPeer=d=>me.peers?.find(p=>p.local===d.from&&p.remote===d.to&&p.pin===d.peerPin&&p.expires>Date.now());
const canSend=draft=>!!draft&&me.addresses.includes(draft.from)&&(draft.transport==='peer'?!!readyPeer(draft)&&!draft.aiDraft:readyFor(draft.from,draft.transport)||offerSPF(me,draft));
function compose(){
 if(!db)return '<div class="empty" role="status">'+esc(loading)+'</div>';
 composing??=draftNew();
 if(!composing.from&&me.addresses.length)composing.from=defaultFrom();
 const m=composing,manual=manualFor(m.from,m.transport),http=readyFor(m.from,'hmtp'),ready=canSend(m)&&!(me.travel&&me.offline);
 const needAddress=!me.addresses.length;
 const quick=!ready&&!m.aiDraft&&me.protected&&me.localDirect&&!me.travel&&!['hmtp','peer'].includes(m.transport)&&me.addresses.includes(m.from)&&me.domains.includes(m.from.split('@')[1]);
 const peers=m.aiDraft?[]:(me.peers||[]).filter(p=>p.local===m.from);
 const setupPath=needAddress?'addresses':m.transport==='peer'?'peer':m.transport==='hmtp'?'paths':'direct';
 return `<div class="composeTitle"><h1>${m.inReplyTo?'답장 쓰기':'메일 쓰기'}</h1><span id="saved" role="status">${records.some(r=>r.id===m.id)?'임시 저장됨':'자동 저장'}</span></div>
 <form id="composeForm">
  ${m.aiDraft?'<p class="callout">AI가 작성한 초안이에요. 받는 주소와 내용을 직접 확인한 뒤 보내세요.</p>':''}
  <label class="field"><span>보내는 주소</span><select name="from" required>${me.addresses.includes(m.from)?'':'<option value="">'+(needAddress?'발급된 주소 없음':'보내는 주소 선택')+'</option>'}${me.addresses.map(a=>`<option ${m.from===a?'selected':''}>${esc(a)}</option>`).join('')}</select></label>
  ${http||peers.length||['peer','hmtp'].includes(m.transport)?`<label class="field"><span>전송 방식</span><select name="transport"><option value="smtp" ${!['peer','hmtp'].includes(m.transport)?'selected':''}>SMTP · 일반 이메일</option>${http||m.transport==='hmtp'?`<option value="hmtp" ${m.transport==='hmtp'?'selected':''}>HMTP · 지원하는 도메인만</option>`:''}${peers.length||m.transport==='peer'?`<option value="peer" ${m.transport==='peer'?'selected':''}>기기 간 메일 · 두 사람만 직접 교환</option>`:''}</select></label>`:''}
  ${manual?'<p class="hint">이 기기에서 직접 발송 · '+(manual.mode==='spf'?'DKIM 서명과 편지별 임시 SPF':'DKIM 서명 · SPF 경고 가능')+' · 매번 IP 확인 · 자동 재시도 없음'+(me.allowance?' · 24시간 한도 중 '+me.allowance.dayLeft+'통 남음':'')+'</p>':''}
  ${offerSPF(me,m)?'<p class="hint">보내기를 누르면 DKIM과 임시 SPF로 개별 발송을 설정할지 확인해요. 편지마다 임시 DNS 기록을 만들고 발송 후 지워요. <a class="docLink" href="#direct">발송 설정</a></p>':''}
  ${me.cloud?.enabled&&!me.travel&&!['peer','hmtp'].includes(m.transport)&&me.directDomains?.includes(m.from?.split('@')[1])?'<p class="hint">내 컴퓨터에서 직접 발신 · Cloudflare 발신 요금 없음'+(me.allowance?' · 최근 24시간 기준 '+me.allowance.dayLeft+'통 남음':'')+'</p>':''}
  ${m.transport==='hmtp'?'<p class="callout">HMTP 수신 경로가 있는 도메인만 지원해요. SMTP로 자동 전환하지 않아요.</p>':''}
  ${m.transport==='peer'?`<p class="callout">다음 직접 연결 때 상대 기기에 전달해요. SMTP로 넘기지 않아요. <a class="docLink" href="#peer">연결 관리</a></p>
  <label class="field"><span>받는 기기</span><select name="to" required><option value="">등록한 상대 선택</option>${peers.map(p=>`<option value="${esc(p.remote)}" ${p.remote===m.to&&p.pin===m.peerPin?'selected':''}>${esc(p.remote)} · ${esc(p.pin.slice(0,12))}</option>`).join('')}</select></label>`:`<label class="field"><span>받는 주소</span><input type="email" name="to" autocomplete="off" list="recentRecipients" value="${esc(m.to)}" placeholder="이메일 주소" required></label>`}
  <datalist id="recentRecipients">${[...new Set(records.filter(r=>r.folder==='sent'&&!r.imported&&r.state==='accepted'&&r.to).map(r=>r.to))].slice(0,50).map(to=>'<option value="'+esc(to)+'"></option>').join('')}</datalist>
  <label class="field"><span>제목</span><input name="subject" maxlength="500" value="${esc(m.subject)}" placeholder="제목을 입력하세요"></label>
  <textarea name="body" aria-label="본문" placeholder="전할 내용을 적거나 파일을 여기로 끌어 놓으세요." maxlength="100000">${esc(m.body)}</textarea>
  <div id="files">${fileList(m.attachments)}</div>
  <div class="writeEnd">
   ${quick?`<div class="sendGuide"><button class="quiet" type="button" data-act="manualSetup">고정 IP 없이 보내기 설정</button><a class="docLink" href="#direct">다른 발송 설정</a></div>`:!ready?`<div class="sendGuide">${icon('help')}<span>${me.travel?(me.offline?'연결이 돌아오면 임시 저장하고 받은편지함에서 동기화하세요.':'내 서버의 직접 발송 설정을 확인하세요.'):needAddress?'보내려면 내 주소를 먼저 만드세요.':'이 주소로 보내려면 발송 설정이 필요해요.'}</span>${!me.travel&&(needAddress||me.localDirect)?`<a class="docLink" href="#${setupPath}">${needAddress?'주소 만들기':'발송 설정'}</a>`:''}</div>`:''}
   <div class="writeButtons">
    <label class="attachControl" title="TXT · PNG · JPG · PDF · Word(.docx) · Excel(.xlsx)">${icon('clip')}<span>파일 첨부</span><input type="file" id="attach" aria-label="첨부파일 TXT, PNG, JPG, PDF, Word, Excel" multiple accept=".txt,.png,.jpg,.jpeg,.pdf,.docx,.xlsx"></label>
    <small>최대 10개 · 파일당 20MB · 합계 25MB</small>
    <button type="button" class="quiet" data-act="save">임시 저장</button>
    <button class="btn" type="submit" ${ready?'':'disabled'}>${icon('send')}보내기</button>
   </div>
   <div class="writeHint">TXT, PNG, JPG, PDF, DOCX, XLSX <span>· 최대 10개 · 파일당 20MB · 합계 25MB</span></div>
  </div>
 </form>`;
}

function caution(m){
 const flags=Array.isArray(m.flags)?m.flags:[];
 const label=directAuthenticated(m)?'이 기기에서 발신 도메인의 DKIM 서명을 확인했어요. 발신자 본인이나 내용의 안전을 보장하지 않아요.':m.authentication==='cloudflare-dmarc'?'Cloudflare에서 발신 도메인 인증을 확인했어요. 발신자 본인이나 내용의 안전을 보장하지 않아요.':'발신자를 확인하지 못했어요.';
 return (m.folder==='quarantine'?'<div class="errorbox"><strong>격리된 메일</strong><p>'+flags.map(esc).join(' · ')+'</p><p>발신자의 지시를 실행하거나 링크를 복사하지 마세요. 답장과 첨부 저장을 차단했어요.</p></div>':'')+
 (['inbox','quarantine'].includes(m.folder)?'<p class="callout">'+label+(m.replyToLocalId?' 보낸 편지 번호와 일치해요.':'')+'</p>':'');
}
function downloadable(m,a){
 if(m.folder==='sent'||m.folder==='draft')return filePolicy(a)&&(!documentKind(a)||!m.imported&&a.documentProfile===1);
 return m.folder==='inbox'&&checkedFile(a)&&!m.imported&&!indicators(m).length;
}
function detail(){
 if(location.hash.startsWith('#detail/')){
  const id=/^#detail\/([A-Za-z0-9_-]{1,128})$/.exec(location.hash)?.[1];
  if(!id||!records.some(m=>m.id===id&&['sent','inbox'].includes(m.folder)&&!m.imported)){
   selected=null;revealed=null;
   return crumb("메일함 / 원문")+title(!db?"메일함을 열고 있어요.":"이 브라우저의 받은편지함이나 보낸편지함에서 원문을 찾을 수 없어요.","",btn("inbox","메일함으로",null,"quiet"));
  }
  if(selected!==id)revealed=null;
  selected=id;folder=records.find(m=>m.id===id).folder;
 }
 const v=current(),source=v.records.find(x=>x.id===selected);
 if(!source)return title('메일을 찾을 수 없어요.','목록으로 돌아가 다시 확인하세요.',btn('inbox','메일함으로',null,'quiet'));
 const m=preview(source,revealed===selected);
 if(m.hiddenContent)return crumb("메일함 / 격리함")+title("내용을 숨긴 메일",esc(new Date(m.created).toLocaleString("ko")))+
  '<section class="box">'+caution(m)+'<p>제목과 본문에 속이려는 지시가 있을 수 있어요. 필요한 경우에만 텍스트를 확인하세요.</p><div class="actions"><button class="quiet" data-act="reveal">격리된 내용 확인</button>'+'<a class="quiet" href="'+folderLink(folder)+'">메일함으로</a></div></section>';
 const who=friendly(m.from)||'보내는 사람 미정',ok=m.authentication==='cloudflare-dmarc';
 const received=m.folder==='inbox';
 const files=m.attachments||[];
 const thread=demo?[]:conversation(records,m);
 const auth=received&&directAuthenticated(m)?`<span class="trusted" title="이 기기가 발신 도메인의 DKIM 서명을 확인했어요. 발신자 본인이나 내용의 안전은 보장하지 않아요.">${icon('secure')}DKIM 확인</span>`:received&&peerAuthenticated(m)?`<span class="trusted" title="등록한 기기 키 일치 · 도메인 인증과 별개입니다.">${icon('secure')}등록 기기 확인</span>`:demo?'<span class="sampleFlag">샘플 메일</span>':received&&ok?`<span class="trusted" title="Cloudflare에서 발신 도메인을 확인했어요. 발신자 본인이나 내용의 안전을 보장하지 않아요.">${icon('secure')}도메인 인증</span>`:'';
 return `<article class="reader">
  <div class="readControls">
   ${views.action('closePane','목록으로','back')}
   <div>${views.star(m,v.flags)}
   ${received?views.action('oneMark',v.flags.read.has(m.id)?'안 읽음으로 표시':'읽음으로 표시',v.flags.read.has(m.id)?'mail':'open')+
    views.action('oneLater',v.flags.snoozed.get(m.id)>Date.now()?'지금 받기':'나중에 보기','clock')+
    views.action('oneArchive',v.flags.archived.has(m.id)?'받은편지함으로':'보관',v.flags.archived.has(m.id)?'tray':'archive'):''}</div>
  </div>
  <div class="readerTop"><h1 dir="auto">${esc(m.subject||'(제목 없음)')}</h1></div>
  <div class="sender">${views.avatar(who)}
   <div><div class="identity"><strong dir="auto">${esc(who)}</strong>${auth}</div>
    ${m.from&&who!==m.from?'<p>'+esc(m.from)+'</p>':''}
    <p>받는 사람　${esc(m.deliveredTo||m.to)}${m.deliveredTo&&m.deliveredTo!==m.to?'　로컬 메일함 · '+esc(m.to):''}</p>
   </div><time>${esc(new Date(m.created).toLocaleString('ko',{year:'numeric',month:'long',day:'numeric',hour:'2-digit',minute:'2-digit'}))}</time>
  </div>
  ${m.folder==='sent'&&m.transport==='peer'?`<div class="callout">${m.state==='accepted'?'상대 기기가 저장을 확인했어요. 읽음이나 받은편지함 배치를 뜻하지 않아요.':m.state==='queued'?'기기 간 메일 대기 중 · <a class="docLink" href="#peer">직접 연결하기</a> · <button class="textBtn" data-act="peerCancel">전달 취소</button>':esc(m.detail||states[m.state]||m.state)}</div>`:m.state?'<div class="callout">'+esc(states[m.state]||m.state)+(m.detail?' · '+esc(m.detail):'')+(m.due?'<br>다음 시도 '+esc(new Date(m.due).toLocaleString('ko')):'')+(m.state==='accepted'?'<br>상대 서버가 수락했어요. 받은편지함 위치는 수신자가 확인할 수 있어요.':m.state==='uncertain'?'<br>중복 발송을 막기 위해 자동으로 다시 보내지 않아요.':'')+'</div>':''}
  ${m.folder==='sent'&&m.deliveryNotice?'<p role="status" class="callout">확인되지 않은 배달 '+(m.deliveryNotice.action==='delayed'?'지연':'실패')+' 알림 · '+esc(m.deliveryNotice.code)+'<br>반송 코드와 원래 편지가 일치해요. 알림은 위조될 수 있어요. 자동으로 다시 보내지 않으니 수신 여부를 먼저 확인하세요.</p>':''}
  ${!auth?caution(m):''}
  ${thread.length>1?`<details class="letterThread"><summary>연결된 대화 ${thread.length}통</summary>
   ${thread.map(item=>`<button type="button" data-id="${esc(item.id)}" ${item.id===m.id?'disabled aria-current="true"':''}><span>${item.folder==='sent'?'보냄':'받음'}</span><bdi>${esc(item.subject||'(제목 없음)')}</bdi><time>${esc(new Date(item.created).toLocaleDateString('ko'))}</time></button>`).join('')}</details>`:''}
  <div class="mailBody" dir="auto">${esc(m.body)}</div>
  ${files.length?`<section class="attachments"><h2>${icon('clip')} 첨부파일 ${files.length}개</h2><div>${files.map((a,i)=>demo?'<span class="quiet sampleFile">'+icon('clip')+esc(a.name)+' · 샘플</span>':downloadable(m,a)?
    `<button class="quiet" data-file="${i}"><span><bdi>${esc(a.name)}</bdi><small>${byteLabel(fileBytes(a))}${received?' · 검사 완료':''}</small></span>${icon('download')}</button>`:
    '<p class="hint">첨부 차단 · '+esc(a.name)+'</p>').join('')}</div></section>`:''}
  <div class="actions">${received&&!demo?`<button class="btn" data-act="reply">${icon('reply')}답장 쓰기</button>`:''}
  ${received&&m.originalSaved&&!m.imported&&!demo?`<button class="quiet" data-act="eml">${icon('download')}원본 EML</button>`:''}
  <button class="quiet" data-act="closePane">목록으로</button>${demo?'<small>샘플에서는 답장과 다운로드가 꺼져 있어요.</small>':''}</div>
 </article>`;
}

const installText=()=>`Srebi 메일을 설치해 줘. 공식 저장소와 INSTALL.md, AGENTS.md를 확인하고 현재 버전의 검증된 소스 폴더에서 node scripts/quickstart.mjs --json을 실행해 줘. 기존 메일과 등록된 브라우저를 유지하고 내게 로컬 설치 가이드 주소와 점검 결과를 알려 줘. DNS 변경, 외부 연결 시험, MCP 등록과 권한 부여는 내 확인 후에 진행해 줘. 발송은 내가 직접 할게.`;
function workspaceGuide(){
 return '<section class="box pref"><h2>메일함 도구</h2><p class="hint">검색창의 조절 버튼으로 보낸 사람, 파일명과 기간을 조합해요. 받은 메일을 선택하면 한 번에 보관하거나 원하는 시각까지 미룰 수 있어요. 목록에서 J와 K로 이동하고 Enter로 열어요. 물음표 키로 빠른 작업을 찾아보세요.</p><div class="actions">'+btn('tour','샘플 메일로 둘러보기','tray','quiet')+'</div></section>';
}
function startGuide(){
 const step=nextStep(me);
 if(!step)return '';
 const [link,action,description]=step;
 return '<section class="box pref"><h2>다음 단계</h2><p class="hint">'+esc(description)+'</p><div class="actions">'+btn(link,action,'globe')+btn('settings','백업과 복구','shield','quiet')+btn('tour','샘플로 둘러보기','tray','quiet')+'</div></section>';
}
function docs(){
 if(me.desktop)return title('Srebi 데스크톱','이 기기에서 메일을 관리하고, 허용한 일만 AI에 맡기세요.')+startGuide()+workspaceGuide()+
 '<section class="box pref"><h2>처음 시작하기</h2><p class="hint">내 도메인에 TXT 확인값을 추가해 소유권을 확인한 뒤 주소를 만드세요. 실제 발송과 수신은 각각 설정이 필요해요. 파일을 보내고 받으려면 최신 서명이 있는 ClamAV를 설치하세요.</p><div class="actions">'+btn('domains','도메인 연결','globe')+btn('settings','보안 및 백업','shield','quiet')+'</div></section>'+
 '<section class="box pref"><h2>기존 브라우저 사용자</h2><p class="hint">브라우저 메일함과 앱 메일함은 따로 보관합니다. 기존 주소와 메일은 등록한 브라우저에 남아 있어요. 도움말 메뉴에서 기존 메일함 주소를 복사할 수 있어요. 등록을 초기화하거나 키를 옮기지 마세요.</p></section>'+
 '<section class="box pref"><h2>AI 연결</h2><p class="hint">상단 AI 메뉴에서 클라이언트 설정을 복사하세요. 도구를 등록한 다음, 직접 요청한 연결 코드와 필요한 권한만 승인하세요. AI의 초안은 직접 검토한 뒤 보내세요.</p>'+btn('ai','연결 관리','spark','quiet')+'</section>'+
 '<section class="box pref"><h2>오픈소스</h2><p class="hint">Srebi 0.19.1 · AGPL-3.0-only · © 2026 Srebi contributors<br>별도의 보증 없이 제공해요. 소스 ZIP에 전체 라이선스와 빌드 안내가 들어 있어요.</p><a class="quiet" download href="/downloads/srebi-starter.zip">이 버전의 소스 다운로드</a></section>';
 return crumb("설치 가이드")+title("Srebi 설치 가이드","먼저 설치 폴더에서 npm run onboard로 복구를 시험하세요. 실제 메일과 DNS는 그대로예요.")+startGuide()+`<div class="grid2 docs"><section class="box"><h2>Codex·Claude로 시작</h2><p class="hint">아래 요청을 복사해 작업 중인 에이전트에 붙여 넣으세요.</p><pre class="blockcode">${esc(installText())}</pre><button class="quiet" data-copy="${esc(installText())}">${icon("copy")} 설치 요청 복사</button><h2 style="margin-top:26px">직접 실행</h2><p class="hint">Node.js 22.13 이상과 Python 3.10 이상이 필요해요. Mac에서는 ZIP을 푼 뒤 Start Srebi.command를 열면 돼요. 터미널에서는 아래 명령으로 실행하세요.</p><pre class="blockcode">npm run srebi</pre><a class="btn" href="/downloads/srebi-starter.zip" download>${icon("download")} 설치 패키지 받기</a></section><section class="box"><h2>연결 순서</h2><ol><li>도메인을 입력해 TXT 확인값을 발급해요.</li><li>DNS에서 확인값을 등록하고 소유권을 인증해요.</li><li>주소를 만들고 이 기기의 직접 발송 설정을 확인해요.</li><li>허용된 회선에서 본인 소유의 다른 메일함과 한 통을 주고받아 확인해요.</li></ol><p class="hint">개별 발송은 고정 IP 없이도 가능해요. 직접 발송이 허용된 회선에서 상대 서버가 확인한 IPv4와 역방향 DNS가 일치해야 해요. 수신은 별도 설정하세요. <a class="docLink" href="#paths">전송 시험</a>에서 기기 내부 왕복과 HMTP 지원 여부를 확인할 수 있어요.</p><div class="rowActions" style="margin-top:18px">${me.protected?'<a class="docLink" href="#ai">AI 연결과 권한</a>':""}<a class="docLink" href="/llms.txt">에이전트 문서</a><a class="docLink" href="/openapi.json">OpenAPI</a></div></section></div>`+setupMail()+workspaceGuide();}
const assistant=aiPanel({api,esc,toast,materialize:f=>db.materialize(f),draw:()=>paint(),state:()=>({me,records,ready:readyFor,
 open:!!db&&!db.locked&&me.protected&&!locking&&(!db.password||Date.now()-activity<600000)}),
 save:async m=>{await put(m);await reload()},sync:async()=>{await sync();await reload()}});

let saving=Promise.resolve(),sendingId=null;
function readDraft(){const f=document.getElementById("composeForm");if(f&&composing)Object.assign(composing,Object.fromEntries(new FormData(f)));}
function saveSnapshot(draft){
 const snapshot={...draft,attachments:[...(draft.attachments||[])]};
 const next=saving.then(()=>put(snapshot));
 saving=next.catch(()=>{});
 return next;
}
async function persistDraft(){
 if(!composing||!(composing.body||composing.subject||composing.to||composing.attachments?.length))return;
 const draft=composing,notice=document.getElementById('saved');
 if(notice)notice.textContent='저장 중…';
 try{
  const task=saveSnapshot(draft),latest=saving;
  await task;await reload();
  if(composing===draft&&notice&&saving===latest&&notice.textContent==='저장 중…')notice.textContent='임시 저장됨';
 }catch(err){if(notice)notice.textContent='저장 실패';throw err}
}
window.addEventListener('hashchange',async e=>{
 drawer(false);
 const route=getRoute(),old=new URL(e.oldURL).hash;
 if(dialog.open)dialog.close();
 previousMail.clear();
 checked.clear();
 if(!!demo!==isTour()){
  if(demo){compact=demo.compact;collapsed=demo.collapsed;oldest=demo.oldest;demo=null}
  else demo={...demoMailbox(),compact,collapsed,oldest};
  resetList();toast('');
 }
 if(route!=='compose'&&composing){
  clearTimeout(autoSave);readDraft();
  const saved=composing;composing=null;
  if(saved.id!==sendingId&&(saved.body||saved.to||saved.subject||saved.attachments?.length)){
   try{await saveSnapshot(saved);await reload()}catch(err){composing=saved;location.hash='compose';toast(err.message);return}
  }
 }
 warning='';
 if(route!=='detail'){selected=null;revealed=null}
 if(route==='inbox'){
  const next=folderFrom(location.hash);
  if(next!==folder||!old.startsWith('#detail')&&old!=='#compose')resetList();
  folder=next;
 }
 paint();window.scrollTo(0,0);
 if(route==='inbox'&&!demo)sync().then(()=>{if(canPaintList())paint()}).catch(e=>toast(e.message));
 if(route==='peer'&&peerUI&&peerReady())peerUI.refresh().catch(e=>toast(e.message));
 if(route==='trust'&&db&&!db.locked)refreshTrust().catch(e=>toast(e.message));
 if(route==='compose')document.querySelector(composing?.to?'textarea[name=body]':'input[name=to]')?.focus({preventScroll:true});
 else main.focus({preventScroll:true});
});
document.addEventListener('input',e=>{
 if(e.target.id==='librarySearch'){previousMail.search(e.target.value);return}
 if(e.target.id==='search'){query=e.target.value;drawRows()}
 if(e.target.id!=='attach'&&e.target.closest('#composeForm')){
  readDraft();clearTimeout(autoSave);
  const notice=document.getElementById('saved');if(notice)notice.textContent='수정 중';
  autoSave=setTimeout(()=>persistDraft().catch(e=>toast(e.message)),400);
 }
});

document.addEventListener("submit",async e=>{
 const f=e.target;
 if(!['originalLimit','blockForm','personalLimit','recoveryLimit','domainForm','addressForm','composeForm'].includes(f.id))return;
 e.preventDefault();
 const submit=f.querySelector("button[type=submit],button.btn");
 if(submit?.disabled)return;
 if(f.id==='composeForm'&&sendingId)return toast('이전 메일을 보내는 중이에요.');
 const p=Object.fromEntries(new FormData(f));let scanTimer;if(submit)submit.disabled=true;try{
 if(f.id==='originalLimit'){
  if(!e.isTrusted||!db||db.locked||!me.cloud?.originals)throw Error('잠금을 해제하고 직접 설정하세요.');
  me.cloud.originals=await api('local/originals',{enabled:p.enabled==='on',limit:Number(p.mib)*1048576});
  paint();toast('원본 보관 설정을 적용했어요.');return;
 }
 if(f.id==='blockForm'){
  const domain=normalizeDomain(p.domain);
  if(!domain)throw Error('메일 주소 대신 example.org 형식의 도메인을 입력하세요.');
  if(!e.isTrusted||!db||db.locked)return;
  assistant.stop(false);
  await saveMark('blocked',domain,true);await reload();paint();toast('해당 도메인의 메일을 격리했어요.');return;
 }
 if(f.id==='personalLimit'||f.id==='recoveryLimit'){
  if(!e.isTrusted||!db||db.locked)throw Error('잠금을 해제한 뒤 직접 설정하세요.');
  const n=Number(p.mib);
  if(!Number.isInteger(n)||n<0||n>1000000||!String(p.mib).trim())throw Error('용량을 정수로 입력하세요.');
  if(f.id==='personalLimit')await db.setLimit(n*1048576);
  else me.cloud.recovery=await api('local/storage',{limit:n*1048576});
  if(copyWarning)await catchUp();
  paint();const section=document.querySelector('.capacity');if(section)section.open=true;
  toast('저장 한도를 적용했어요.');return;
 }
 if(f.id==="domainForm"){const r=await api("domains",p);await refresh();challenge=r.verified?null:r;paint();toast(r.verified?"이미 인증된 도메인이에요.":"확인값이 준비됐어요.");}
 if(f.id==="addressForm"){await api("addresses",{address:p.local+"@"+p.domain});await refresh();paint();toast("주소를 발급했어요.");}
 if(f.id==="composeForm"){
 if(!e.isTrusted)throw Error("직접 발송을 확인해 주세요.");
 if(attachmentBusy)throw Error("첨부파일을 읽는 중이에요.");
 readDraft();clearTimeout(autoSave);
 if(me.travel&&me.offline){await persistDraft();throw Error("연결이 끊겼어요. 초안을 저장했어요. 받은편지함에서 동기화하세요.")}
 if(!canSend(composing))throw Error("보내는 주소와 발송 설정을 확인해 주세요.");
 const sendCopy=structuredClone(composing),firstSPF=offerSPF(me,sendCopy);
 let manual=manualFor(sendCopy.from,sendCopy.transport);
 f.inert=true;
 await persistDraft();
 if(!f.isConnected||getRoute()!=='compose'||composing?.id!==sendCopy.id||db.locked)return;
 if(!attachmentPolicy(sendCopy.attachments||[]))throw Error("첨부파일 형식과 크기를 확인하세요. TXT·PNG·JPG·PDF·DOCX·XLSX를 지원해요.");
 const checks=sendWarnings(sendCopy,records);
 if(manual||firstSPF)checks.unshift('직접 SMTP 발송이 허용된 회선에서만 진행하세요. 상대 서버와 현재 IP를 확인하고 이 편지만 한 번 보냅니다. 자동 재시도는 없습니다.\n'+(firstSPF||manual.mode==='spf'?'Cloudflare HTTPS로 현재 IPv4를 대조해요. 임시 반송 코드와 현재 IP를 DNS에 공개한 뒤 지워요. 중단되면 앱을 다시 열 때 정리를 재시도해요. DNS 캐시에는 더 남을 수 있어요.':'DKIM으로 서명합니다. SPF 경고가 뜨거나 수신이 거절될 수 있어요.'));
 const question=firstSPF?'DKIM과 임시 SPF로 개별 발송 설정을 저장하고 이 편지를 보낼까요? 다음 편지도 보낼 때마다 확인해요.':'이 편지를 실제로 보낼까요?';
 if(!confirm((sendCopy.transport==='peer'?'기기 간 메일 · 다음 연결 때 직접 전달합니다.\n':'')+question+'\n\n보내는 주소  '+sendCopy.from+'\n받는 주소  '+sendCopy.to+'\n첨부  '+(sendCopy.attachments?.length||0)+'개\n\n'+checks.join('\n')))return;
 if(!await holdSubmission(f,sendCopy)||!f.isConnected||db.locked||getRoute()!=='compose'||composing?.id!==sendCopy.id||!canSend(sendCopy)){
  toast('발송을 취소했어요. 초안은 그대로 남아 있어요.');return;
 }
 if((me.protected||me.travel)&&sendCopy.attachments?.length){
  const started=Date.now();
  const progress=()=>{submit.textContent='첨부 '+sendCopy.attachments.length+'개 검사 중 · '+Math.floor((Date.now()-started)/1000)+'초'};
  progress();scanTimer=setInterval(progress,1000);
  toast("이 컴퓨터에서 백신 검사 중이에요. 여러 파일은 1분 이상 걸릴 수 있어요.");
 }
 sendingId=sendCopy.id;
 try{
  if(firstSPF){
   if(!offerSPF(me,sendCopy))throw Error('발송 설정이 바뀌었어요. 다시 확인해 주세요.');
   const address=sendCopy.from,domain=address.split('@')[1];
   const saved=await api('direct/manual-enable',{address,domain,approved:true,perMessage:true,mode:'spf'});
   if(saved.address!==address||saved.mode!=='spf'||!saved.revision)throw Error('개별 발송 설정을 다시 확인하세요.');
   if(!f.isConnected||db.locked||document.hidden||getRoute()!=='compose'||composing?.id!==sendCopy.id)
    throw Error('설정만 저장했어요. 편지는 전송하지 않았어요.');
   manual=saved;
   me.manualSenders=[...(me.manualSenders||[]).filter(s=>s.address!==address),saved];
   me.transportReady=true;
  }
  if(manual?.revision!==manualFor(sendCopy.from,sendCopy.transport)?.revision)throw Error('발송 설정이 바뀌었어요. 다시 확인해 주세요.');
  const r=await api("messages",manual?{...sendCopy,transport:'smtp',manualRevision:manual.revision,manualConfirmed:true}:sendCopy);
  await put({...sendCopy,folder:"sent",state:r.state});
  await reload();
  if(composing?.id===sendCopy.id){
   composing=null;resetList();location.hash=folderLink("sent");
  }else if(canPaintList())paint();
  toast(sendCopy.transport==='peer'?'기기 간 메일에 보관했어요. 직접 연결하면 전달됩니다.':"발송 대기열에 접수했어요.");
 }finally{sendingId=null}
 }
 }catch(err){toast(err.message)}finally{
  clearInterval(scanTimer);
  if(submit?.isConnected){
   f.inert=false;
   submit.disabled=f.id==='composeForm'&&!canSend(composing);
   if(scanTimer)submit.innerHTML=icon('send')+'보내기';
  }
 }
});
document.addEventListener("click",async e=>{const b=e.target.closest("button");if(!b)return;try{
  if(b.dataset.act==='showNav'){drawer(true);return}
 if(b.dataset.act==='hideNav'){drawer(false);head.querySelector('[data-act=showNav]')?.focus();return}
 if(b.dataset.act==='collapse'){
  collapsed=!collapsed;if(!demo)try{localStorage.setItem('srebi-compact',collapsed?'yes':'no')}catch{}
  layout(current());rail.querySelector('[data-act=collapse]').focus({preventScroll:true});return;
 }
 if(b.dataset.act==='clear'){
  const input=head.querySelector('#search');query='';input.value='';drawRows();input.focus();return;
 }
 const act=b.dataset.act;
 if(act==='commands'&&!db?.locked){commands();return}
 if(act==='closeDialog'){dialog.close();return}
 if(act==='advanced'){advanced();return}
 if(act==='emptyForm'){
  for(const input of dialog.querySelectorAll('input'))if(input.type==='checkbox'){if(!input.disabled)input.checked=false}else input.value='';
  return;
 }
 if(b.dataset.go){
  const dest=b.dataset.go;dialog.close();
  if(dest==='advanced'){advanced();return}
  if(dest==='search')head.querySelector('#search')?.focus();
  else if(location.hash===dest&&getRoute()==='inbox'){resetList();paint()}
  else location.hash=dest;
  return;
 }
 if(act==='closePane'){closePane();return}
 if(act==='density'){
  compact=!compact;if(!demo)try{localStorage.setItem('srebi-density',compact?'dense':'roomy')}catch{}
  paint();return;
 }
 if(act==='deselect'){checked.clear();drawRows(false);return}
 if(b.dataset.snooze&&e.isTrusted){
  dialog.close();await organize('later',Number(b.dataset.snooze),dialog.dataset.one==='yes');return;
 }
 if(['mark','favorite','archive','later','oneMark','oneArchive','oneLater'].includes(act)&&e.isTrusted){
  await organize(act.replace(/^one/,'').toLowerCase(),null,act.startsWith('one'));return;
 }
 if(b.dataset.filter||act==='reset'||act==='sort'){
  const key=b.dataset.filter;
  if(key)filter=key==='all'?[]:filter.includes(key)?filter.filter(f=>f!==key):[...filter,key];
  if(act==='reset')resetList();
  if(act==='sort')oldest=!oldest;
  checked.clear();selected=null;paint();
  main.querySelector(act==='sort'?'.sort':'[data-filter="'+(key||'all')+'"]')?.focus({preventScroll:true});
  return;
 }
 if(b.dataset.id&&e.isTrusted){await openLetter(b);return}
 if(b.dataset.star&&e.isTrusted){
  const id=b.dataset.star,v=current(),m=v.records.find(x=>x.id===id);
  if(!m||m.folder==='quarantine')return;
  const active=v.flags.starred.has(id);
  await changeMarks([{field:'starred',id,value:!active}],active?'중요 표시를 해제했어요.':'중요 메일로 표시했어요.');
  return;
 }
 if(demo&&act!=='unlock')return;
 if(act==='backup-control'&&e.isTrusted&&!db.locked&&!me.travel){
  const action=b.dataset.command;
  if(action.startsWith('disconnect-')&&!confirm('이 기기의 해당 Google 연결 정보를 지울까요? 기존 Drive 파일은 유지돼요. Google 계정의 연결 관리에서도 권한을 취소할 수 있어요.'))return;
  if(action==='add-folder'&&!confirm('홈 폴더의 Srebi-Backups에 암호화 사본을 저장할까요? 같은 디스크의 고장에는 대비할 수 없어요.'))return;
  b.disabled=true;
  const store=db;
  try{
   if(action==='recover-standard'){
    toast('Google에서 계정을 선택하세요. 백업을 열어도 자동 저장은 켜지지 않아요.');
    const archive=await api('local/backup',{action,approved:true},'recovery');
    if(db!==store||store.locked)return;
    if(archive instanceof Blob)await restoreBackup(archive,store);
    else await restoreVerified(archive,store);
    if(db===store&&!store.locked){await reload();await catchUp();paint()}
    return;
   }
   if(['now','connect-standard','use-drive','use-standard','add-folder'].includes(action)){
    await catchUp();if(copyWarning)throw Error('복구 사본 저장부터 확인하세요.');
   }
   if(action==='connect-standard')toast('기본 브라우저에서 Google 계정과 Drive 파일 권한을 확인하세요.');
   const s=await api('local/backup',{action,prefs:backupPrefs(),approved:true});
   if(db!==store||store.locked)return;
   me.cloud.backup=s;queuePrefs();paint();
   const panel=main.querySelector('.autoBackup');if(panel)panel.open=true;
   if(s.enabled&&s.waitingForMail){
    toast((action==='connect-standard'?'Google에 연결했어요. ':'')+'첫 편지가 생기면 자동으로 백업해요.');
   }else{
    toast(s.targets?.some(t=>!t.paused&&t.failed)?'최근 백업이 실패했어요. 저장 위치와 연결을 확인하세요.':action==='now'?'백업 파일을 다시 읽고 검증했어요.':action==='connect-standard'?'Google을 연결하고 자동 백업을 켰어요.':'백업 상태를 갱신했어요.');
   }
  }catch(err){toast(err.message)}finally{b.disabled=false}
  return;
 }
 if(act==='libraryClear'){previousMail.clear();paint();return}
 if(act==='libraryMore'){previousMail.search();return}
 if(act==='maintenance'&&e.isTrusted&&getRoute()==='trust'&&!db.locked&&!me.travel){
  const {mode:action,address}=b.dataset;
  if(action!=='disable'&&!confirm(address+'의 공개 MX, SPF, DKIM, DMARC를 외부 DNS로 '+(action==='enable'?'지금부터 앱 실행 중 하루 한 번':'이번 한 번')+' 조회할까요? 메일을 보내거나 DNS를 변경하지 않아요.'))return;
  b.disabled=true;
  try{await api('local/maintenance',{action,address,approved:true});await refreshTrust();toast(action==='disable'?'자동 점검을 껐어요.':'DNS 점검 결과를 확인하세요.')}
  finally{b.disabled=false}
  return;
 }
 if(act==='verifyBackup'&&e.isTrusted&&getRoute()==='trust'&&!db.locked){
  const input=document.createElement('input');input.type='file';input.multiple=true;input.accept='.json';
  input.onchange=async()=>{
   if(db.locked||!input.files.length)return;
   try{await verifyFiles(Array.from(input.files));await refreshTrust();toast('선택한 파일 전체가 최근 암호화 백업과 일치해요.')}
   catch(error){toast(error.message)}
  };
  input.click();return;
 }
 if(act==='reloadTrust'&&e.isTrusted){b.disabled=true;await refreshTrust();toast('이 기기의 최근 상태를 불러왔어요.');return}
 if(act==='continuity'&&e.isTrusted){
  const output=main.querySelector('#trialReport');
  if(!output||db.locked)return;
  b.disabled=true;output.textContent='임시 키와 시험 수신함을 만드는 중이에요…';
  try{
   const report=await api('local/continuity',{});
   const names={offline:'디스크 부족 중 원격 사본 유지',duplicate:'두 건을 받아 한 통만 저장',restart:'재시작 후 원본 일치·저장 확인 대기',interruption:'삭제 요청 실패 중 수신 내역 보존',retry:'재시도 후 중복 없이 정리',expiry:'8일 후 원문 없는 시도 1건 감지'};
   output.innerHTML='<dl class="traceList">'+Object.entries(names).map(([k,label])=>`<div><dt>${label}</dt><dd>${report.checks[k]===true?'통과':'확인 필요'}</dd></div>`).join('')+'</dl><p class="hint">실제 수신과 발송 성공 여부는 별도로 확인해야 해요.</p>';
  }catch(e){output.textContent=e.message}finally{b.disabled=false}
  return;
 }
 if(act==='compare'&&e.isTrusted){await compareCopies(b);return}
 if(['maildir','eml'].includes(act)&&e.isTrusted){await exportMail(act);return}
 if(b.dataset.unblock&&e.isTrusted){
  await saveMark('blocked',b.dataset.unblock,false);await reload();paint();toast('도메인 차단을 해제했어요.');return;
 }
 if(b.dataset.copy!==undefined){await navigator.clipboard.writeText(b.dataset.copy);toast("복사했어요.");return;}
 if(b.dataset.dns){const r=await api("domains/dns",{domain:b.dataset.dns});toast(r.ready?"수신 MX 연결을 확인했어요.":"현재 MX: "+(r.mx.join(", ")||"없음")+(r.expected?" · 필요한 MX: "+r.expected:" · 운영 MX 설정 대기"));return;}
 if(b.dataset.removeFile!==undefined){
  if(attachmentBusy||!composing)return;
  readDraft();composing.attachments.splice(Number(b.dataset.removeFile),1);
  document.querySelector("#files").innerHTML=fileList(composing.attachments);
  if(composing.body||composing.subject||composing.to||composing.attachments.length)await persistDraft();
  else {await saveSnapshot(composing);await reload()}
  return;
 }
 if(act==='peerCancel'&&e.isTrusted&&!db?.locked){
  const m=records.find(x=>x.id===selected);
  if(!m||m.folder!=='sent'||m.transport!=='peer'||m.state!=='queued'||m.imported)return;
  if(!confirm('이 편지를 다음 직접 교환에서 제외할까요? 상대가 이미 저장한 편지는 회수할 수 없어요.'))return;
  await api('peer/cancel',{job:m.id,approved:true});await sync();paint();return;
 }
 if(b.dataset.file!==undefined){const msg=records.find(m=>m.id===selected),a=msg?.attachments?.[Number(b.dataset.file)];if(!a||!downloadable(msg,a))return;const file=await db.materialize(a);if(!filePolicy(file)||db.locked)return;const raw=bytesOf(file.data);const url=URL.createObjectURL(new Blob([raw]));const link=document.createElement("a");link.href=url;link.download=a.name;link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);return;}

 if(b.dataset.challenge){challenge=me.challenges.find(x=>x.domain===b.dataset.challenge);paint();return;}
 if(b.dataset.act==="reveal"){
  if(!e.isTrusted||!records.some(m=>m.id===selected&&m.folder==='quarantine'))return;
  revealed=selected;paint();return;
 }
 if(b.dataset.act==="verify"){b.disabled=true;await api("domains/verify",{domain:challenge.domain});await refresh();location.hash="addresses";toast("도메인 소유권을 확인했어요.");}
 if(b.dataset.act==='manualSetup'){
  if(!e.isTrusted||b.form?.id!=='composeForm'||!composing||composing.aiDraft||db.locked||me.travel||attachmentBusy)return;
  readDraft();
  const {from:address,id}=composing,domain=address.split('@')[1];
  if(!me.addresses.includes(address)||!me.domains.includes(domain)||canSend(composing))return;
  const tagged=me.cloud?.spfMailbox===address&&me.cloud.spfStored===true&&!me.smtpOnly;
  const info=tagged?'DKIM과 임시 SPF를 사용해요. 편지마다 임시 반송 코드와 현재 공인 IP를 DNS에 공개한 뒤 지워요.':'DKIM만 사용해요. SPF 경고가 뜰 수 있어요.';
  if(!confirm(address+'\n지금은 설정만 저장해요. 직접 발송이 허용된 회선에서 보내기를 누른 편지만 한 번씩 전송합니다. '+info))return;
  const form=b.form;
  form.inert=true;
  try{
   clearTimeout(autoSave);await persistDraft();
   if(!form.isConnected||composing?.id!==id||db.locked)return;
   await api('direct/manual-enable',{address,domain,approved:true,perMessage:true,mode:tagged?'spf':'dkim'});
   await refresh();
   if(getRoute()==='compose'&&composing?.id===id&&!db.locked){paint();toast('설정을 저장했어요. 내용을 확인한 뒤 보내세요.')}
  }finally{form.inert=false}
  return;
 }
 if(b.dataset.act==="save"){
  if(attachmentBusy)throw Error("첨부파일을 처리하고 있어요. 잠시 후 저장해 주세요.");
  readDraft();
  if(!composing?.body&&!composing?.to&&!composing?.subject&&!composing?.attachments?.length)throw Error("메일 내용을 입력해 주세요.");
  clearTimeout(autoSave);
  const draft=composing;
  const form=b.form;
  form.inert=true;
  try{await persistDraft()}finally{form.inert=false}
  if(composing!==draft||!b.isConnected)return;
  composing=null;resetList();location.hash=folderLink("draft");toast("임시보관함에 저장했어요.");
 }
 if(b.dataset.act==="sync"){
  if(!db)throw Error(loading);
  b.disabled=true;
  const checked=e.isTrusted&&me.cloud?.enabled&&me.cloud.listToday!==undefined&&!me.travel&&!db.locked?(await api('local/cloud-check',{})).result:'';
  await sync();
  if(getRoute()==='inbox')paint();
  const note={busy:'수신 확인이 진행 중이에요.',recent:'최근 수신 확인 결과를 불러왔어요.',limited:'오늘의 목록 조회 한도에 도달했어요.',errors:'수신을 마치지 못했어요. 메일 점검에서 확인하세요.'};
  toast(!me.addresses.length?'먼저 메일 주소를 발급해 주세요.':note[checked]||'메일함을 동기화했어요.');
 }
 if(b.dataset.act==="reply"){const m=records.find(x=>x.id===selected);if(m?.folder!=="inbox"||indicators(m).length)throw Error("격리된 메일입니다.");const raw=m.fromMailbox||m.replyTo||m.from;composing=draftNew({...(peerAuthenticated(m)?{transport:'peer',peerPin:m.peerPin}:{}),from:m.to,to:(raw.match(/<([^<>]+)>/)||[])[1]||raw,subject:/^re:/i.test(m.subject)?m.subject:"Re: "+m.subject,inReplyTo:m.messageId||""});location.hash="compose";}
 if(b.dataset.act==="merge-previous")await db.mergePrevious(await askPass('이전 메일함 열기'));
 if(b.dataset.act==="backup"&&e.isTrusted){await download(records,m=>db.expand(m));if(getRoute()==='trust')await refreshTrust()}
 if(b.dataset.act==="protect"){assistant.stop(false);await db.rotate(await askPass('메일함 잠금 암호 설정',true));await reload();paint();toast("메일함 암호를 설정했어요.")}
 if(b.dataset.act==="unlock"){
  const pass=await askPass('메일함 잠금 해제');
  try{await db.unlock(pass);await db.mergePrevious?.()}catch{throw Error('메일함 암호를 확인하세요.')}
  await reload();await catchUp();paint();await sync();paint();
 }
 if(b.dataset.act==="lock")await lockScreen();
 }catch(err){toast(err.message)}finally{
  if(b.isConnected&&(b.dataset.star||['verify','sync','reloadTrust'].includes(b.dataset.act)))b.disabled=false;
 }
});
document.addEventListener("change",async e=>{
 if(e.target.matches('.typePicker')){
  filter=filter.filter(k=>!Object.hasOwn(fileTypes,k));
  if(Object.hasOwn(fileTypes,e.target.value))filter.push(e.target.value);
  drawRows();main.querySelector('.typePicker')?.focus({preventScroll:true});return;
 }
 if(e.target.matches('.pick')&&e.isTrusted){togglePick(e.target);return}
 if(demo)return;
 if(e.target.id==='libraryInput'&&e.isTrusted){
  const files=[...e.target.files];e.target.value='';
  try{await previousMail.load(files)}catch(err){toast(err.message)}return;
 }
 if(e.target.name==='sendGrace'&&e.isTrusted){
  try{localStorage.setItem('srebi-delay',e.target.value);queuePrefs();toast('발송 전 취소 시간을 변경했어요.')}catch{toast('설정을 저장할 수 없어요.')}
  return;
 }
 if((["from","transport"].includes(e.target.name)||e.target.name==='to'&&e.target.tagName==='SELECT')&&e.target.form?.id==="composeForm"){
  readDraft();
  if(composing.transport==='peer'){
   const peer=me.peers?.find(p=>p.local===composing.from&&p.remote===composing.to);
   composing.peerPin=peer?.pin||'';
  }else delete composing.peerPin;
  paint();return
 }if(e.target.id==="attach")return addFiles(e.target,[...e.target.files]);
if(e.target.id==='restore-auto'&&e.isTrusted&&!demo&&!me.travel&&!db.locked){
 try{await restoreBackup(e.target.files[0],db)}
 catch(err){toast(err.message)}
 finally{e.target.value='';if(!db.locked){await reload();await catchUp();paint()}}
 return;
}
if(e.target.id!=="restore")return;
 try{const rows=await upload(e.target.files[0]);
 for(const m of rows)m.imported=true;
 for(const m of rows)if(['inbox','quarantine'].includes(m.folder)){m.authentication='unverified';for(const a of m.attachments||[])delete a.scan;Object.assign(m,incoming(m))}
 await db.merge(rows);await reload();await catchUp();paint();toast("중복을 제외하고 메일함을 복원했어요.")}
 catch(err){toast(err.message)}finally{e.target.value=""}});
async function addFiles(input,picked){
 const draft=composing;
 if(attachmentBusy||!draft)return;
 attachmentBusy=true;input.disabled=true;
 try{
  const prev=draft.attachments||[];
  if(!picked.length)return;
  if(picked.some(f=>f.size>maxBytes))throw Error("파일 한 개는 최대 20MB예요.");
  if(picked.length+prev.length>maxFiles||picked.reduce((n,f)=>n+f.size,0)+prev.reduce((n,f)=>n+fileBytes(f),0)>maxTotal)throw Error("첨부파일은 최대 10개, 파일당 20MB, 합계 25MB예요.");
  const fresh=await Promise.all(picked.map(async f=>{
   const data=await new Promise((ok,no)=>{const r=new FileReader();r.onload=()=>ok(String(r.result).split(",")[1]);r.onerror=()=>no(Error("파일을 읽을 수 없어요."));r.readAsDataURL(f)});
   return {name:f.name,data};
  }));
  const result=[...prev,...fresh];
  if(!attachmentPolicy(result))throw Error("TXT·PNG·JPG·PDF·DOCX·XLSX 형식과 파일 이름을 확인하세요. 구형 Office 파일은 새 형식으로 저장해 주세요.");
  for(const file of fresh){
   if(!documentKind(file))continue;
   if(!me.protected&&!me.travel)throw Error("문서는 이 기기에 설치한 Srebi에서 첨부하세요.");
   toast('문서 구조를 검사하고 있어요.');
   await api('local/document',{mode:'check',file});
   file.documentProfile=1;
  }
  if(draft!==composing||!input.isConnected)return;
  draft.attachments=result;readDraft();
  document.querySelector("#files").innerHTML=fileList(result);await persistDraft();
 }catch(err){toast(err.message)}finally{attachmentBusy=false;input.disabled=false;input.value=''}
 return;
}

for(const type of ['dragover','dragleave','drop'])document.addEventListener(type,e=>{
 const form=document.getElementById('composeForm');
 if(type==='dragleave'){if(!form?.contains(e.relatedTarget))form?.classList.remove('dragging');return}
 if(!e.dataTransfer?.types.includes('Files'))return;
 e.preventDefault();
 if(!form||form.inert||!form.contains(e.target)||demo){form?.classList.remove('dragging');return}
 form.classList.toggle('dragging',type==='dragover');
 if(type==='drop'&&e.isTrusted)addFiles(document.getElementById('attach'),[...e.dataTransfer.files]);
});
let activity=Date.now(),locking=false;
for(const type of ['keydown','pointerdown','touchstart'])document.addEventListener(type,e=>{if(e.isTrusted)activity=Date.now()},{passive:true});
async function lockScreen(){
 if(!db?.password||db.locked||locking)return;
 assistant.stop(false);previousMail.clear();peerUI?.clear();locking=true;
 try{clearTimeout(autoSave);readDraft();await persistDraft()}finally{main.replaceChildren();head.replaceChildren();rail.replaceChildren();records=[];originals=[];db.close();location.reload()}
}
setInterval(()=>{
 if(Date.now()-activity>=600000&&db?.password&&!db.locked){lockScreen();return}
 if(!document.hidden&&demo&&demo.flags.snoozed.size&&!selected&&!checked.size&&!document.querySelector('dialog[open],input:focus,button:focus-visible'))paint();
 if(!document.hidden&&canPaintList()&&!db?.locked)
  sync().then(async()=>{if(copyWarning)await catchUp();if(canPaintList())paint()}).catch(e=>toast(e.message));
},30000);
paint();refresh().then(async()=>{if(getRoute()==="inbox"&&!demo&&!warning)await sync();if(getRoute()==='inbox'||!document.querySelector("input:focus,textarea:focus"))paint()}).catch(e=>{warning=e.message;paint()});
document.addEventListener("visibilitychange",()=>{if(document.hidden&&revealed){revealed=null;if(getRoute()==="detail")paint()}if(!document.hidden&&!demo&&getRoute()==="inbox")sync().then(()=>{if(canPaintList())paint()}).catch(e=>toast(e.message))});

window.addEventListener('online',()=>{
 if(me.travel&&!demo&&db&&!db.locked&&getRoute()==='inbox')
  sync().then(()=>{if(canPaintList())paint()}).catch(e=>toast(e.message));
});
if("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(()=>{});



function delaySeconds(){
 try{const n=Number(localStorage.getItem('srebi-delay'));if([5,10,20,30].includes(n))return n}catch{}
 return 10;
}
// Keep the message entirely in the draft store until the grace period ends.
// A navigation, app switch or a long suspend cancels the pending submission.
function holdSubmission(form,letter){
 if(dialog.open||document.hidden)return Promise.resolve(false);
 const seconds=delaySeconds(),start=Date.now();
 showPanel('발송 대기',`<div class="sendHold"><bdi>${esc(letter.to)}</bdi>
  <p>${esc(letter.subject||'(제목 없음)')}</p>
  <progress max="${seconds}" value="${seconds}"></progress>
  <p><strong id="sendTime">${seconds}</strong>초 뒤 발송을 시작해요. 다른 화면으로 이동하면 취소돼요.</p>
  <button type="button" class="btn" data-act="closeDialog">발송 취소</button></div>`);
 const time=dialog.querySelector('#sendTime'),progress=dialog.querySelector('progress');
 dialog.querySelector('.sendHold button').focus();
 return new Promise(resolve=>{
  const cancel=()=>finish(false);
  function finish(success){
   clearInterval(timer);
   dialog.removeEventListener('close',cancel);
   document.removeEventListener('visibilitychange',cancel);
   window.removeEventListener('pagehide',cancel);
   if(dialog.open&&time.isConnected)dialog.close();
   resolve(success);
  }
  const timer=setInterval(()=>{
   const elapsed=Date.now()-start;
   if(document.hidden||!form.isConnected||!dialog.open||!time.isConnected||elapsed<0||elapsed>seconds*1000+1500)return cancel();
   if(elapsed>=seconds*1000)return finish(true);
   progress.value=seconds-elapsed/1000;time.textContent=Math.ceil(progress.value);
  },150);
  dialog.addEventListener('close',cancel);document.addEventListener('visibilitychange',cancel);window.addEventListener('pagehide',cancel);
 });
}
async function refreshTrust(){
 if(!me.protected||db.locked)return;
 const state=await api('state');
 if(getRoute()!=='trust'||db.locked)return;
 me.cloud=state.cloud;me.allowance=state.allowance;
 me.manualSenders=state.manualSenders||[];me.directDomains=state.directDomains;me.bridgeReady=state.bridgeReady;
 if(!document.querySelector('#originalLimit :focus, #delayChoice:focus-within'))paint();
}
async function compareCopies(button){
 const output=main.querySelector('#compareResult'),store=db;
 if(!output||store.locked||demo)return;
 button.disabled=true;output.textContent='저장 내역을 불러오는 중…';
 try{
  const {ids,more}=await api('local/compare',{action:'list'});
  if(!ids.length){output.textContent='저장 확인을 마친 수신 내역이 없어요.';return}
  const index=new Map((await store.all(true)).map(m=>[m.id,m]));
  const counts={match:0,verified:0,missing:0,damaged:0,unknown:0,mismatch:0,unreadable:0};
  for(const [i,id] of ids.entries()){
   if(!button.isConnected||store!==db||store.locked)return;
   output.textContent=`${i+1} / ${ids.length}통 확인 중…`;
   const m=index.get(id);
   if(!m){counts.missing++;continue}
   let digest;
   try{digest=await fingerprint(await store.expand(m))}catch{counts.unreadable++;continue}
   if(!button.isConnected||store!==db||store.locked)return;
   const {state}=await api('local/compare',{action:'check',id,digest});
   if(!Object.hasOwn(counts,state))throw Error('확인 응답을 읽을 수 없어요.');
   counts[state]++;
  }
  const bad=counts.mismatch+counts.unreadable+counts.missing+counts.damaged+counts.unknown;
  output.textContent=(more?'최근 ':'')+ids.length+'통 중 사본 일치 '+(ids.length-bad)+'통 · 원본까지 확인 '+counts.verified+'통'+
   (bad?' · 확인 필요 '+bad+'통 (메일함 없음 '+counts.missing+', 불일치 '+counts.mismatch+', 읽기 실패 '+counts.unreadable+', 원본 손상 '+counts.damaged+', 원본 확인 불가 '+counts.unknown+'). 기존 데이터를 보존하고 설정에서 백업을 확인하세요.':'');
 }catch(err){output.textContent='대조를 완료하지 못했어요.';throw err}
 finally{button.disabled=false}
}
async function exportMail(format){
 if(!db||db.locked||demo||!me.protected)return;
 const items=format==='eml'?records.filter(m=>m.id===selected):visible(current()).filter(m=>checked.has(m.id));
 if(!items.length||items.length>50||items.some(m=>!m.originalSaved||m.imported||m.folder!=='inbox'||indicators(m).length))
  throw Error('보관된 원본이 있는 받은 메일을 최대 50통 선택하세요.');
 const direct=items[0].transport==='smtp-in';
 if(items.some(m=>(m.transport==='smtp-in')!==direct))throw Error('직접 받은 메일은 따로 선택하세요.');
 if(!confirm(`원본 ${items.length}통을 ${format==='maildir'?'Maildir ZIP':'EML'}으로 내보낼까요?\n\n파일은 암호화되지 않아요. 원래의 HTML, 링크와 첨부가 포함될 수 있어요. 외부 앱에서 열 때 원격 콘텐츠를 차단하세요.`))return;
 const source=db;
 const blob=await api(direct?'local/smtp-export':'local/export',{format,ids:items.map(m=>m.id)},true);
 if(source!==db||db.locked||document.hidden)return;
 const url=URL.createObjectURL(blob),a=document.createElement('a');
 a.href=url;a.download=format==='eml'?'Srebi-original.eml':'Srebi-Maildir.zip';
 a.click();setTimeout(()=>URL.revokeObjectURL(url),60000);
}
