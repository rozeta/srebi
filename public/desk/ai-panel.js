import {answer} from './ai-mail.js';
const labels={search:'받은편지함 제목과 주소 검색',read:'본문 읽기와 관련 문단 검색',text:'검사를 통과한 TXT 내용 읽기',document:'검사한 PDF·Word·Excel 텍스트 읽기',sent:'보낸편지함도 검색',draft:'메일과 답장 초안 작성'};
export function aiPanel({api,materialize,esc,state,draw,toast,save,sync}){
 let active=null,timer,loading=false;
 const visible=()=>location.hash==='#ai';
 const rpc=body=>api('local/ai',body);
 const alive=g=>!!g&&active===g&&Date.now()<g.until&&state().open&&state().me.addresses.includes(g.address);
 function updateForm(){
  const grant=document.querySelector('[data-ai="grant"]');
  if(!grant)return;
  const read=document.querySelector('[data-permission="read"]');
  for(const option of document.querySelectorAll('[data-permission="text"],[data-permission="document"]')){
   option.disabled=!read.checked;
   if(option.disabled)option.checked=false;
  }
  grant.disabled=loading||!/^[A-Fa-f0-9]{12}$/.test(document.getElementById('aiCode').value.trim())||
   !state().me.addresses.includes(document.getElementById('aiAddress').value);
 }
 for(const type of ['input','change'])document.addEventListener(type,e=>{
  if(e.target.closest('.aiGrant'))updateForm();
 });
 function indicate(){document.querySelector('#agentStatus').hidden=!active}
 function stop(redraw=true){
  const g=active;active=null;clearTimeout(timer);indicate();
  if(g)rpc({action:'revoke',id:g.id,lease:g.lease}).catch(()=>{});
  if(redraw&&visible())draw();
 }
 async function watch(g){
  const request=(action,extra={})=>rpc({action,id:g.id,lease:g.lease,...extra});
  try{
   while(alive(g)){
    const packet=await request('wait');
    if(!alive(g)||packet.closed)break;
    if(!packet.request)continue;
    const call=packet.request;
    let result;
    try{
     if(['postroom_search','postroom_context','postroom_delivery'].includes(call.name))await sync();
     if(!alive(g))break;
     result=await answer(call,g,{records:state().records,reviewUrl:location.origin+'/#ai',alive:()=>alive(g),
      materialize,extract:file=>api('local/document',{file,mode:'read'}),
      ready:state().ready(g.address),save:async m=>{
       if(!alive(g))throw Error();
       await save(m);toast('AI 초안을 저장했어요. AI 연결 화면에서 검토하세요.');
      }});
    }catch{result={ok:false,error:'mailbox_unavailable'}}
    if(!alive(g))break;
    g.last=call.name;g.count++;
    if(visible())draw();
    const resp=await request('answer',{requestId:call.id,result});
    if(resp.closed)break;
   }
  }catch{/* A browser or service restart requires fresh approval. */}
  if(active===g){stop();toast('AI 연결이 종료됐어요.')}
 }
 async function approve(){
  if(loading||active||!state().open)return;
  const id=document.getElementById('aiCode').value.trim().toUpperCase();
  if(!/^[A-F0-9]{12}$/.test(id))return toast('AI에 표시된 코드 12자리를 입력하세요.');
  const address=document.getElementById('aiAddress').value;
  if(!state().me.addresses.includes(address))return toast('허용할 주소를 선택하세요.');
  const scopes=['search',...Array.from(document.querySelectorAll('[data-permission]:checked'),e=>e.dataset.permission)];
  if(scopes.some(k=>k==='text'||k==='document')&&!scopes.includes('read'))return toast('첨부 내용을 허용하려면 본문 읽기도 선택하세요.');
  loading=true;updateForm();
  try{
   const r=await rpc({action:'grant',id,address,scopes});
   if(!r.lease)return toast('만료된 코드이거나 다른 창에서 이미 연결했어요.');
   const g={id,address,scopes,lease:r.lease,until:r.until,drafts:new Set(),count:0};
   active=g;
   if(!alive(g)||!visible()){stop(false);return}
   timer=setTimeout(()=>{if(active===g)stop()},Math.max(0,g.until-Date.now()));
   indicate();draw();watch(g);
  }finally{loading=false;updateForm()}
 }
 document.addEventListener('click',e=>{
  const b=e.target.closest('[data-ai]');
  if(!b||!e.isTrusted)return;
  if(b.dataset.ai==='stop')stop();
  if(b.dataset.ai==='grant')approve().catch(()=>toast('로컬 Srebi 연결을 확인하세요.'));
 });
 function panel(){
  const {me,records,open}=state();
  const top='<div class="crumb">메일함 / AI 연결</div><div class="titleBar"><h1>AI 연결</h1><a class="quiet" href="#inbox">메일함으로</a></div>';
  if(!me.protected||!open)return top+'<section class="box">이 기기에서 Srebi를 실행하고 등록된 브라우저의 잠금을 해제하세요.</section>';
  const pending=records.filter(m=>m.aiDraft&&m.folder==='draft');
  const drafts='<section class="box"><h2>검토할 초안</h2><p class="hint">받는 주소와 내용을 확인한 뒤 직접 보내세요. 임시보관함에서도 열 수 있어요.</p>'+
   (pending.length?pending.map(m=>'<button class="msgRow" data-id="'+esc(m.id)+'"><span><strong>'+esc(m.subject)+'</strong><small>'+esc(m.to)+'</small></span><small>검토하기 →</small></button>').join(''):'<p>기다리는 초안이 없어요.</p>')+'</section>';
  const step=(label,cmd)=>'<div class="aiCmd"><span class="hint">'+label+'</span><button aria-label="'+label+' 명령 복사" data-copy="'+cmd+'">복사</button></div><pre class="blockcode">'+cmd+'</pre>';
  const help=me.desktop?'<section class="box"><h2>AI 클라이언트 설정</h2><p class="hint">앱 상단의 AI 메뉴에서 Codex 설정 또는 MCP 설정을 복사하세요. 사용하려는 클라이언트에 postroom 항목을 추가하고 다시 여세요. 같은 이름이 있다면 기존 등록을 덮어쓰지 마세요.</p><pre class="blockcode">Srebi의 postroom_connect를 호출하고 승인 코드를 보여 줘. 내가 허용할 때까지 기다려.</pre><p class="hint">앱을 열어 둔 채 이 창에서 직접 승인하세요. 승인은 최대 15분간 유지돼요.</p></section>':'<section class="box"><h2>내 AI에서 연결하기</h2><p>처음 한 번만 Srebi 폴더에서 내 앱에 맞는 명령 하나를 실행하세요.</p>'+
   step('Codex','npm run ai -- install codex')+step('Claude Code','npm run ai -- install claude')+
   step('다른 로컬 MCP 앱용 JSON 생성','node scripts/ai.mjs config json')+
   '<p>AI 앱을 다시 열고 아래 문장을 보내세요. 이 탭은 열어 두세요.</p><pre class="blockcode">Srebi의 postroom_connect를 호출하고 승인 코드를 보여 줘. 내가 허용할 때까지 기다려.</pre>'+
   '<button class="quiet" data-copy="Srebi의 postroom_connect를 호출하고 승인 코드를 보여 줘. 내가 허용할 때까지 기다려.">요청 문장 복사</button></section>';
  const activeBox=active?'<section class="box"><h2>연결 중 · '+esc(active.address)+'</h2><p>'+esc(active.scopes.map(k=>labels[k]).join(' · '))+'</p><p>종료 예정 '+esc(new Date(active.until).toLocaleTimeString('ko'))+' · 처리 '+active.count+'건</p><p class="hint">'+esc(active.last||'첫 요청을 기다리고 있어요.')+'</p><button class="quiet" data-ai="stop">지금 연결 끊기</button></section>':'';
  const approval='<section class="box aiGrant"><h2>한 번에 한 사서함만</h2><p>직접 요청한 AI의 코드만 3분 안에 입력하세요. 연결마다 최대 80회 요청하고 초안 5개까지 만들 수 있어요.</p>'+
   '<label>연결 코드<input id="aiCode" autocomplete="off" placeholder="12자리 영문·숫자" maxlength="12" spellcheck="false"></label>'+
   '<label>허용할 주소<select id="aiAddress" autocomplete="off"><option disabled selected value="">사서함을 선택하세요</option>'+me.addresses.map(a=>'<option>'+esc(a)+'</option>').join('')+'</select></label>'+
   '<p class="hint">기본으로 받은편지함의 제목과 주소를 검색하고 날짜와 첨부 개수를 확인할 수 있어요. 필요한 권한만 추가하세요.</p>'+
   Object.entries(labels).slice(1).map(([key,v])=>{
    const needsRead=key==='text'||key==='document';
    return '<label class="aiCheck"><input type="checkbox" autocomplete="off" data-permission="'+key+'"'+(needsRead?' disabled':'')+'>'+v+(needsRead?' · 본문 권한 필요':'')+'</label>';
   }).join('')+
   '<p class="callout">허용한 결과가 연결한 AI 업체로 전달될 수 있어요. 격리함·개인키·원본 파일은 공유하지 않아요. 탭을 닫거나 새로고침하거나 잠그면 다시 연결해야 해요.</p>'+
   (me.addresses.length?'<button class="btn" data-ai="grant" disabled>15분간 허용</button>':'<a href="#addresses">먼저 주소 발급하기</a>')+'</section>';
  return top+'<div class="grid2 aiGrid">'+(active?activeBox+drafts:help+approval)+'</div>'+(!active&&pending.length?drafts:'');
 }
 return {panel,stop};
}
