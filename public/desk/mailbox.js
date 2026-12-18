import {preview} from './filter.js';
import {byteLabel,fileBytes,fileInfo} from './attachments.js';
import {fileMatches,fileTypes,compileSearch,inFolder,isUnread,searchParts} from './workspace.js';
export {inFolder,isUnread};

export const folders={
 inbox:['받은편지함','tray'],starred:['중요 메일','star'],snoozed:['나중에 보기','clock'],sent:['보낸편지함','send'],
 draft:['임시보관함','draft'],archived:['보관함','archive'],quarantine:['격리함','shield'],
 files:['첨부파일','clip'],all:['전체 메일','stack']
};
export const folderLink=f=>f==='inbox'?'#inbox':'#inbox/'+f;
export const folderFrom=hash=>{
 const f=/^#(?:inbox|tour)\/([a-z]+)$/.exec(hash)?.[1];
 return Object.hasOwn(folders,f)?f:'inbox';
};
export const glyphs={
 archive:'<rect x="2" y="4" width="20" height="5" rx="1.5"/><path d="M4 9v9a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9m-11 4h6"/>',
 clock:'<circle cx="12" cy="12" r="9.35"/><path d="M12 6.5v5.6l3.6 2.2"/>',
 stack:'<path d="m2 7 10-5 10 5-10 5zm0 5 10 5 10-5M2 17l10 5 10-5"/>',
 tune:'<path d="M3 7h3m5 0h10M3 17h10m5 0h3"/><circle cx="8.5" cy="7" r="2.5"/><circle cx="15.5" cy="17" r="2.5"/>',
 command:'<path d="M9 9V6a3 3 0 1 0-3 3h12a3 3 0 1 0-3-3v12a3 3 0 1 0 3-3H6a3 3 0 1 0 3 3z"/>',
 expand:'<path d="M14 3h7v7m0-7-8 8M3 14v7h7m-7 0 8-8"/>',
 compact:'<path d="M3 5h18M3 10h18M3 15h18M3 20h18"/>',
 spacious:'<path d="M3 5h18M3 12h18M3 19h18"/>',
 arrow:'<path d="M4 12h16m-6-6 6 6-6 6"/>',
 undo:'<path d="M9 5 3 11l6 6M4 11h10a7 7 0 0 1 7 7"/>',
 tray:'<path d="M3 12.5 6.5 4h11L21 12.5V19a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/><path d="M3 12.5h5l1.5 3h5l1.5-3h5"/>',
 star:'<path d="m12 2.6 3 6.1 6.75.98-4.88 4.77L18 21.2l-6-3.19-6 3.19 1.13-6.75-4.88-4.77L9 8.7z"/>',
 send:'<path d="m2.4 10.3 19-7.7-7.6 19-3-8.5zM10.8 13.1 21 3"/>',
 pen:'<path d="M11 4H6a3 3 0 0 0-3 3v11a3 3 0 0 0 3 3h11a3 3 0 0 0 3-3v-5M17 3a2.65 2.65 0 0 1 4 3.5l-9.3 9.2-4.4 1 1-4.4z"/>',
 draft:'<path d="M14 2.75H6a2 2 0 0 0-2 2v14.5a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zM14 3v6h6M8 13h8m-8 4h5"/>',
 shield:'<path d="m12 2 8.5 3.5V11c0 5-3.5 8.5-8.5 11-5-2.5-8.5-6-8.5-11V5.5zM12 8v4m0 3.25v.2"/>',
 secure:'<path d="m12 2 8.5 3.5V11c0 5-3.5 8.5-8.5 11-5-2.5-8.5-6-8.5-11V5.5zM8 11.5l3 3 5-5.5"/>',
 spark:'<path d="M10 3.5c1.45 6.4 2.3 7.25 8.5 8.5-6.2 1.4-7.05 2.2-8.5 8.5C8.65 14.2 7.8 13.4 1.5 12 7.8 10.75 8.65 9.9 10 3.5ZM19 2v5m-2.5-2.5h5M19 17v4m-2-2h4"/>',
 panel:'<rect x="2.5" y="4" width="19" height="16" rx="3"/><path d="M9 4v16"/>',
 find:'<circle cx="10.7" cy="10.7" r="7.25"/><path d="m16 16 5 5"/>',
 gear:'<path d="M9.5 3 10 1.9h4L14.8 4l2.05 1.2 2.35-.35 2.1 3.65-1.5 1.8v3.2l1.5 1.95-2.15 3.65-2.4-.35-1.95 1.1L14 22h-4l-.8-2.15-2.1-1.2-2.3.35-2.1-3.65 1.55-1.85v-3.1L2.7 8.55l2.1-3.7 2.3.35 2.1-1.25z"/><circle cx="12" cy="12" r="3.45"/>',
 help:'<circle cx="12" cy="12" r="9.25"/><path d="M9.4 9.3a2.68 2.68 0 1 1 4.1 2.35c-1.2.8-1.5 1.1-1.5 2.35m0 2.7v.1"/>',
 close:'<path d="m6 6 12 12M6 18 18 6"/>',
 clip:'<path d="M21 10 11 20a5.5 5.5 0 0 1-7.8-7.8L13 2.8a3.9 3.9 0 1 1 5.5 5.5l-9.6 9.5a2.2 2.2 0 0 1-3.15-3.1L15 5.5"/>',
 down:'<path d="m6.5 9 5.5 5.5L17.5 9"/>',
 right:'<path d="m9 6 6 6-6 6"/>',
 back:'<path d="M21 12H3m7-7-7 7 7 7"/>',
 sort:'<path d="M4 6h12M4 11h8M4 16h4m10-6v10m-3.5-3.5L18 20l3.5-3.5"/>',
 menu:'<path d="M3 5h18M3 12h18M3 19h18"/>',
 reply:'<path d="M9 5 2 11l7 6v-4c7 0 10 2 12.5 6C21 11 17 8.5 9 8.5z"/>',
 cloud:'<path d="M7 18H6a4.5 4.5 0 1 1 .45-9 6.2 6.2 0 0 1 12 .9A4.2 4.2 0 0 1 18 18h-1M9 16l2 2 4-4"/>',
 sync:'<path d="M20.4 10A8.5 8.5 0 0 0 6 6L3.5 9m0-6v6h6m-6 5a8.5 8.5 0 0 0 14.5 4l2.5-3m0 6v-6h-6"/>',
 open:'<path d="M3 9 12 3l9 6v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM3 9l9 6 9-6"/>'
};
const pad=n=>String(n).padStart(2,'0');
export function stamp(ms,now=new Date()){
 const d=new Date(ms);
 if(Number.isNaN(d.getTime()))return '';
 if(now.toDateString()===d.toDateString())return pad(d.getHours())+':'+pad(d.getMinutes());
 return (d.getFullYear()!==now.getFullYear()?d.getFullYear()+'. ':'')+(d.getMonth()+1)+'월 '+d.getDate()+'일';
}
export function mailList(records,folder,flags,query='',filter='all',oldest=false){
 const now=Date.now(),match=compileSearch(query,flags,filter);
 const list=records.filter(m=>inFolder(m,folder,flags,now)).map(m=>preview(m)).filter(match);
 if(folder==='snoozed')list.sort((a,b)=>flags.snoozed.get(a.id)-flags.snoozed.get(b.id));
 return oldest?list.reverse():list;
}
export const visible=v=>mailList(v.records,v.folder,v.flags,v.query,v.filter,v.oldest);
export const friendly=s=>String(s||'').replace(/\s*<[^<>]*>\s*$/,'').replace(/^"|"$/g,'').trim()||String(s||'').replace(/[<>]/g,'');
export function mailboxViews({esc,icon,states}){
 const action=(act,text,i,more='')=>`<button type="button" class="tool" title="${text}" aria-label="${text}" data-act="${act}" ${more}>${icon(i)}</button>`;
 const link=(path,text,i)=>`<a class="tool" href="#${path}" title="${text}" aria-label="${text}">${icon(i)}</a>`;
 const wordmark=`<a href="#home" aria-label="Srebi 홈" class="brand"><img src="/favicon.svg" width="35" height="35" alt=""><span>Srebi</span></a>`;
 const avatar=(name,profile=false)=>{
  const first=Array.from(name||'S')[0];
  return `<span aria-hidden="true" class="avatar ${profile?'profile':'tone'+(first.codePointAt(0)%6)}">${esc(first.toUpperCase())}</span>`;
 };
 function nav({me,route,folder,records,flags,collapsed,alert,locked,demo}){
  const item=(url,label,glyph,current,n)=>`<a class="navItem" href="${url}" title="${label}" aria-label="${label}" ${current?'aria-current="page"':''}>${icon(glyph)}<span>${label}</span>${n?'<b>'+n+'</b>':''}</a>`;
  const company=me.domains[0]||me.addresses[0]?.split('@')[1];
  const folderItem=f=>{
   const n=['inbox','draft','snoozed','quarantine'].includes(f)?records.filter(m=>inFolder(m,f,flags)&&(f!=='inbox'||isUnread(m,flags))).length:0;
   return item(demo?tourLink(f):folderLink(f),...folders[f],['inbox','detail'].includes(route)&&folder===f,n);
  };
  return `<div class="railTop">${wordmark}${action('collapse',collapsed?'메뉴 펼치기':'메뉴 접기','panel','aria-controls="rail"')}${action('hideNav','메뉴 닫기','close')}</div>`+
   (locked?'':`<a class="composeBtn" href="${demo?'#inbox':'#compose'}" aria-label="${demo?'둘러보기 종료':'메일 쓰기'}" title="${demo?'둘러보기 종료':'메일 쓰기'}">${icon(demo?'back':'pen')}<span>${demo?'둘러보기 종료':'메일 쓰기'}</span></a>
   <nav aria-label="편지함">${['inbox','starred','snoozed','sent','draft','archived','quarantine'].filter(f=>!demo||!['draft','sent','quarantine'].includes(f)).map(folderItem).join('')}</nav>
   <nav aria-label="모아보기"><div class="navGroup">모아보기</div>${folderItem('all')}${folderItem('files')}${me.localDirect&&!demo?item('#native','직접 송수신','sync',route==='native'):''}${me.protected&&!demo?item('#library','이전 메일 찾기','find',route==='library'):''}</nav>
   <div class="railBottom">${demo?`<div class="sampleNote">${icon('secure')}<span>샘플 메일함<br>종료하면 초기화돼요.</span></div>`:
    (me.protected?item('#trust','메일 점검','shield',route==='trust',alert?'!':'')+item('#ai','AI 연결','spark',route==='ai'):'')+
    (me.travel?'':item('#docs','사용 가이드','book',route==='docs'))+item('#settings','설정','gear',route==='settings')+
    `<a class="account" href="#${me.travel?'settings':company?'addresses':'domains'}" title="메일 계정 관리">${company?avatar(company,true):'<span class="avatar profile">'+icon('globe')+'</span>'}<span><b>${esc(company||'내 도메인 연결')}</b><small>${me.addresses.length?'메일 주소 '+me.addresses.length+'개':company?'주소 추가':'계정 설정'}</small></span>${icon('right')}</a>`}
   </div>`);
 }
 function header(v){
  const {route,folder,query,me,syncing,locked,demo}=v;
  const mailbox=route==='inbox',s=me.cloud,active=s?.enabled&&s.checked&&!s.errors;
  const hint=!locked&&v.alert?'점검 필요':s?.enabled?s.errors?'수신 재시도 대기':active?'자동 수신 중':'수신 확인 중':'이 기기에 저장';
  const status=demo?'<span class="sampleStatus">'+icon('secure')+'샘플 메일 · 전송 꺼짐</span><a class="exitDemo" href="#inbox">샘플 종료 '+icon('close')+'</a>':
   me.travel?`<a data-travel-link class="connection ${me.offline?'issue':'online'}" href="#settings"><i></i><span data-travel-status>${me.offline?'내 서버 연결 끊김':'내 서버 연결됨'}</span></a>`:
   `<a class="connection ${!locked&&v.alert?'issue':active?'online':s?.errors?'issue':''}" href="${me.protected?'#trust':'#settings'}" title="${active?'최근 확인 '+esc(new Date(s.checked).toLocaleTimeString('ko'))+(s.screened?' · 일반 발신자 허용':' · 지정 발신자만'):hint}"><i></i>${hint}</a>`;
  return action('showNav','메뉴 열기','menu','aria-controls="rail"')+
   (locked?wordmark:`${isWelcome(v)?'<span class="homeTrail">'+icon('tray')+'받은편지함</span>':mailbox&&folder==='quarantine'?'<span class="homeTrail">'+icon('shield')+'격리된 메일은 검색에서 제외돼요</span>':mailbox?`<div class="searchBox">${icon('find')}<input id="search" autocomplete="off" spellcheck="false" maxlength="500" type="search" aria-label="메일 검색" placeholder="${folders[folder][0]}에서 검색" value="${esc(query)}"><kbd>/</kbd>${action('clear','검색어 지우기','close')}${folder==='quarantine'?'':action('advanced','상세 검색','tune')}</div>`:
     `<a href="${folderLink(folder)}" class="back">${icon('back')}${folders[folder][0]}</a>`}
    <div class="headActions">${status}
    ${mailbox&&!demo&&me.addresses.length?action('sync','동기화','sync',syncing?'disabled':''):''}
    ${action('commands','빠른 작업 및 단축키','command')}</div>`);
 }
 const star=(m,flags)=>m.folder==='quarantine'?'':`<button type="button" class="tool star" aria-pressed="${flags.starred.has(m.id)}" data-star="${esc(m.id)}" aria-label="${flags.starred.has(m.id)?'중요 표시 해제':'중요 표시'}" title="${flags.starred.has(m.id)?'중요 표시 해제':'중요 표시'}">${icon('star')}</button>`;
 function row(m,{flags,checked,selected,folder,filter}){
  const inbox=m.folder==='inbox',hidden=!!m.hiddenContent,files=m.attachments||[];
  const name=hidden?'격리된 메일':friendly(inbox?m.from:m.to)||'받는 사람 미정';
  const kind=folder==='files'&&filter.find(key=>Object.hasOwn(fileTypes,key));
  const fileSummary=folder==='files'?files.filter(a=>fileMatches(a,kind)).map(a=>{
   const size=fileInfo(a)||typeof a.data==='string'?byteLabel(fileBytes(a)):'';
   return `<span class="attachmentRow">${icon('clip')}<bdi>${esc(a.name)}</bdi><small>${size}</small></span>`;
  }).join(''):'';
  const title=hidden?m.from:m.subject||'(제목 없음)';
  const excerpt=hidden?'':String(m.body||'').trim().slice(0,145).replace(/\s+/g,' ');
  const unread=isUnread(m,flags),picked=checked?.has(m.id);
  const time=flags.snoozed?.get(m.id),later=inbox&&time>Date.now();
  return `<article class="letter${unread?' unread':''}${picked?' picked':''}${selected===m.id?' active':''}">
    ${inbox?`<input class="pick" type="checkbox" data-pick="${esc(m.id)}" aria-label="${esc(title)} 선택" ${picked?'checked':''}>`:''}
    <button type="button" class="openLetter" data-id="${esc(m.id)}" ${selected===m.id?'aria-current="true"':''}>
     ${hidden?'<span class="avatar warn">'+icon('shield')+'</span>':avatar(name)}
     <span class="letterText">
      <span class="who"><bdi>${esc(name)}</bdi>${unread?'<i aria-label="안 읽음"></i>':''}${m.aiDraft?'<small>AI 초안</small>':!inbox&&!hidden&&['all','files','starred'].includes(folder)?'<small>'+esc(folders[m.folder]?.[0])+'</small>':''}</span>
      <bdi class="subject">${esc(title)}</bdi>
      ${fileSummary||!excerpt?'':' <bdi class="excerpt">'+esc(excerpt)+'</bdi>'}
      ${fileSummary?`<span class="fileSummary">${fileSummary}</span>`:files.length?`<span class="fileTag">${icon('clip')}<bdi>${esc(files[0].name)}</bdi>${files.length>1?' 외 '+(files.length-1)+'개':''}</span>`:''}
     </span>
     <span class="when">${later?icon('clock')+esc(new Date(time).toLocaleString('ko',{month:'numeric',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false})):esc(stamp(m.created))}${m.state?'<small>'+esc(states[m.state]||m.state)+'</small>':''}</span>
    </button><div class="rowActions">${star(m,flags)}</div></article>`;
 }
 const tourLink=f=>f==='inbox'?'#tour':'#tour/'+f;
 const isWelcome=v=>v.db&&!v.locked&&!v.demo&&v.route==='inbox'&&v.folder==='inbox'&&!v.me.addresses.length&&!v.records.some(m=>m.folder!=='draft')&&!v.query;
 function welcome({me}){
  const has=me.domains.length>0;
  const step=(url,glyph,name,hint,done)=>`<a class="step" href="#${url}"><span>${icon(glyph)}</span><div><strong>${name}</strong><p>${hint}</p></div>${done?'<em>'+icon('check')+'인증 완료</em>':icon('right')}</a>`;
  return `<section class="welcome"><div class="landscape"><img class="sky" src="/desk/sky.jpg" alt="" width="2172" height="724">
    <div><h1>${has?'메일 주소를 만들어 보세요':'나만의 메일함을 시작하세요'}</h1>
    <p>${has?'인증한 도메인에 원하는 주소를 추가하세요.':'내 도메인으로 주고받고, 이 기기에 보관하세요.'}</p>
    <div class="actions"><a class="btn" href="#${has?'addresses':'domains'}">${has?'주소 만들기':'도메인 연결'}${icon('arrow')}</a>
    <a class="quiet" href="#tour">샘플 메일로 둘러보기</a></div></div></div>
    <div class="welcomeTitle"><h2>메일함 설정</h2><a href="#docs">${icon('book')}설치 가이드</a></div>
    <div class="steps">
    ${step('domains','globe','도메인 소유권 확인',has?esc(me.domains[0]):'DNS에 확인값을 추가해 내 도메인을 인증해요.',has)}
    ${step('addresses','at','메일 주소 만들기','인증한 도메인으로 사용할 주소를 정해요.')}
    ${step(me.localDirect?'direct':'docs','send','보내기와 받기 설정','발송 조건을 점검하고 수신 방법을 선택해요.')}</div>
    <a class="welcomeFoot" href="#${me.desktop?'docs':'settings'}">${icon(me.desktop?'disk':'secure')}${me.desktop?'기존 브라우저 메일함은 어디에 있나요?':'메일함 잠금과 백업 관리'}${icon('right')}</a>
    </section>`;
 }
 function messages(v,rows=visible(v)){
  const {folder,filter,query,db,loading}=v;
  if(!db)return '<div class="empty" role="status">'+esc(loading)+'</div>';
  if(rows.length)return rows.map(m=>row(m,v)).join('');
  const narrowed=query.trim()||filter?.length&&filter!=='all';
  const [title,desc]=narrowed?['조건에 맞는 메일이 없어요','검색어나 필터를 바꿔 보세요.']:({
   inbox:['받은 메일이 없어요','새로 도착한 메일이 여기에 표시돼요.'],
   draft:['저장된 초안이 없어요','작성 중인 메일은 자동으로 여기에 저장돼요.'],
   sent:['아직 보낸 메일이 없어요','발송한 메일과 전송 상태를 여기서 확인할 수 있어요.'],
   starred:['중요한 메일을 모아 보세요','메일 옆의 별을 누르면 여기에 표시돼요.'],
   archived:['보관한 메일이 없어요','받은편지함을 정리할 때 메일을 선택해 보관하세요.'],
   snoozed:['미뤄 둔 메일이 없어요','나중에 보기를 선택하면 정한 시간에 받은편지함으로 돌아와요.'],
   files:['첨부파일이 없어요','격리함을 제외하고 첨부가 있는 메일을 모아 봐요.'],
   all:['저장된 메일이 없어요','격리함을 제외한 모든 편지가 여기에 모여요.'],
   quarantine:['격리된 메일이 없어요','주의가 필요한 메일은 내용이 가려진 채 이곳에 표시돼요.']
  })[folder];
  return `<div class="empty"><span>${icon(narrowed?'find':folders[folder][1])}</span><h2>${title}</h2><p>${desc}</p>${narrowed?'<button data-act="reset" class="quiet">전체 보기</button>':['draft','sent'].includes(folder)?'<a class="quiet" href="#compose">메일 쓰기</a>':''}</div>`;
 }
 function results(v,rows=visible(v)){
  const allowed=rows.filter(m=>m.folder==='inbox'),picked=allowed.filter(m=>v.checked.has(m.id));
  const n=picked.length,archived=picked.every(m=>v.flags.archived.has(m.id)),read=picked.every(m=>v.flags.read.has(m.id));
  const starred=picked.every(m=>v.flags.starred.has(m.id)),later=picked.every(m=>v.flags.snoozed.get(m.id)>Date.now());
  const tab=(key,label,i)=>`<button data-filter="${key}" aria-pressed="${key==='all'?!v.filter.length:v.filter.includes(key)}">${i?icon(i):''}${label}</button>`;
  const typePicker=v.folder!=='files'?'':`<select class="typePicker" aria-label="파일 종류"><option value="">모든 형식</option>${Object.entries(fileTypes).map(([key,label])=>`<option value="${key}" ${v.filter.includes(key)?'selected':''}>${label}</option>`).join('')}</select>`;
  const filters=`<div class="filters" role="group" aria-label="빠른 필터">${tab('all','전체')}${typePicker}${!['sent','draft','quarantine','files'].includes(v.folder)?tab('unread','안 읽음'):''}${!['starred','quarantine'].includes(v.folder)?tab('starred','중요'):''}${!['files','quarantine'].includes(v.folder)?tab('files','첨부','clip'):''}</div>`;
  return `<div class="bar">
   ${allowed.length?`<input type="checkbox" class="pick" id="checkAll" aria-label="목록의 받은 메일 모두 선택" ${n===allowed.length?'checked':n?'data-mixed':''}>`:''}
   ${n?`<div class="batch"><b>${n}개 선택</b>${action('mark',read?'안 읽음으로 표시':'읽음으로 표시',read?'mail':'open')}${action('favorite',starred?'중요 표시 해제':'중요 표시','star')}${action('later',later?'지금 받기':'나중에 보기',later?'tray':'clock')}${action('archive',archived?'받은편지함으로':'보관',archived?'tray':'archive')}${!v.demo&&picked.every(m=>m.originalSaved&&!m.imported)?action('maildir','Maildir ZIP 저장','download'):''}${action('deselect','선택 취소','close')}</div>`:filters}
   ${n?'':`<button class="sort" data-act="sort" aria-label="정렬 순서 변경" title="정렬 순서 변경">${icon('sort')}<span>${v.folder==='snoozed'?v.oldest?'늦은순':'이른순':v.oldest?'오래된순':'최신순'}</span></button>`}
   </div><div id="messages" aria-live="polite">${messages(v,rows)}</div>`;
 }
 function countLabel(v,total){
  if(v.query.trim()||v.filter.length)return '결과 '+total+'통';
  const unread=v.records.filter(m=>isUnread(m,v.flags)&&inFolder(m,v.folder,v.flags)).length;
  return unread?'안 읽음 '+unread:'전체 '+total;
 }
 function inbox(v,reader=''){
  const alert=v.alert?'<a class="alertLink" href="'+(v.me.cloud?.trace?'#trust':'#settings')+'">'+icon('shield')+esc(v.alert)+icon('right')+'</a>':'';
  if(isWelcome(v))return alert+welcome(v);
  const {folder,compact}=v,rows=visible(v);
  return `${alert}<section class="inboxPane${reader?' split':''}${compact?' dense':''}">
   <div class="mailColumn"><div class="folderHead"><h1>${folders[folder][0]}</h1>
   ${v.demo?'<span class="sampleFlag">샘플</span>':''}
   <small id="mailCount">${countLabel(v,rows.length)}</small>
   ${action('density',compact?'여유 있게 보기':'촘촘하게 보기',compact?'spacious':'compact')}</div>
   <div id="results">${results(v,rows)}</div></div>
   ${reader?'<section class="readingPane" tabindex="-1" aria-label="메일 읽기">'+reader+'</section>':''}
   ${v.demo?'':'<a class="floatWrite" href="#compose" aria-label="메일 쓰기">'+icon('pen')+'</a>'}
   </section>`;
 }
 function advanced(v){
  const parts=searchParts(v.query);
  const field=(name,label,placeholder='',type='text')=>`<label>${label}<input type="${type}" name="${name}" value="${esc(parts[name])}" placeholder="${placeholder}" maxlength="500" autocomplete="off"></label>`;
  return `<form id="advanced" class="form">
   ${field('text','포함할 단어','정확한 구절은 큰따옴표로 묶으세요')}
   <div>${field('from','보낸 사람','이름 또는 주소')}${field('to','받는 사람','이름 또는 주소')}</div>
   <div>${field('subject','제목')}${field('filename','파일명','예) pdf')}</div>
   <div>${field('after','시작일 포함','','date')}${field('before','종료일 제외','','date')}</div>
   <label class="allScope"><input name="all" type="checkbox" ${v.folder==='all'?'checked disabled':''}>전체 메일에서 찾기 · 격리함 제외</label>
   <div class="actions"><button type="button" class="textBtn" data-act="emptyForm">초기화</button><button type="submit" class="btn">${icon('find')}검색</button></div></form>`;
 }
 return {nav,header,inbox,countLabel,results,messages,star,avatar,action,link,advanced,tourLink};
}
