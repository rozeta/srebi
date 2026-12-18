// Direct, explicitly paired mail. An imported card can never supply a network target.
export function peerPanel({api,user,esc,icon,btn,title,compose,toast,ready,sync}){
 const request=(op,body={})=>api('peer/'+op,body);
 let pastedCard='',trial=null,busy=false,session=null,own=null,other=null,local='',current='',interfaces=[],ip='',bind='',busyPoll=false;
 const short=p=>p.slice(0,10)+'…'+p.slice(-8);
 const label=()=>({waiting:'상대 연결 대기 중',connecting:'기기 확인 중',connected:'직접 교환 중',interrupted:'연결 중단 · 다음 연결 때 확인',ended:'상대와 연결 종료',expired:'5분 경과 · 연결 종료',stopped:'교환 종료'})[session?.state];
 const live=()=>session&&['waiting','connecting','connected'].includes(session.state);
 const action=(op,text,style='quiet',attr='')=>`<button type="button" data-peer="${op}" class="${style}" ${busy?'disabled':''} ${attr}>${text}</button>`;
 const opt=(value,text,selected)=>`<option value="${esc(value)}" ${value===selected?'selected':''}>${esc(text)}</option>`;
 const status=()=>session?`<div class="peerStatus" role="status"><strong>${esc(label())}</strong>
 <span>전달 ${session.stats.sent}통 · 수신 ${session.stats.received}통 ${live()?(' · '+Math.max(0,Math.ceil((session.until-Date.now())/1000))+'초 남음'):''}</span>
 ${live()?action('stop','지금 종료'):''}</div>`:'';
 function contacts(){
  const me=user(),contacts=me.peers||[];
  if(!contacts.length)return '';
  const chosen=contacts.find(c=>c.id===(live()?session.id:current))||contacts[0];current=chosen.id;
  return `<section class="box peerContacts">
   <div class="peerFlex"><h2>연결한 메일 주소</h2>${action('refresh',icon('refresh')+' 상태 확인')}</div>
   <label class="peerLabel">상대 선택<select id="peerContact" ${live()?'disabled':''}>${contacts.map(c=>opt(c.id,c.local+' ↔ '+c.remote,current)).join('')}</select></label>
   <div class="peerFlex"><span>∙ 대기 중 <strong id="peerWaiting">${chosen.waiting}통</strong>　기기 지문 ${short(chosen.pin)}</span>${action('write','메일 쓰기','btn')}</div>
   <div id="peerStatus">${status()}</div>
   ${live()?'':`<div class="peerPair">
    <div><h3>연결을 받는 쪽</h3><p>이 기기의 주소 하나에서 최장 5분 기다려요.</p>
     ${interfaces.length?`<select id="peerBind" aria-label="이 기기의 IP">${interfaces.map(a=>opt(a,a,bind)).join('')}</select>${action('wait','5분간 기다리기')}`:action('interfaces','이 기기 IP 보기')}</div>
    <div><h3>먼저 접속하는 쪽</h3><p>상대가 알려 준 IP 하나에 직접 연결해요.</p>
     <input id="peerIP" aria-label="연결할 상대 IP" placeholder="상대 IPv4 또는 IPv6" value="${esc(ip)}" autocomplete="off">
     ${action('connect','지금 연결')}</div></div>
    <div class="peerFlex"><p class="hint">양쪽 모두 보낼 수 있어요. TCP 48483을 허용한 네트워크에서만 이용하세요.</p>${action('remove','등록 해제','textBtn')}</div>`}
  </section>`;
 }
 function registration(){
  const me=user();
  if(!me.addresses?.length)return `<section class="box"><h2>두 기기에서 사용하려면</h2><p class="hint">각자 소유한 도메인을 확인하고 메일 주소를 만든 뒤 기기 카드를 교환하세요. MX 변경은 필요 없어요.</p>
   <div class="actions">${btn(me.domains.length?'addresses':'domains',me.domains.length?'주소 만들기':'내 도메인 연결','globe','quiet')}</div></section>`;
  if(!me.addresses.includes(local))local=me.addresses[0];
  return `<section class="box peerRegister"><h2>새 상대 등록</h2>
    <p class="hint">두 사람 모두 카드를 만들어 서로 전달하세요. 카드에는 주소와 공개 인증서가 담겨요. 기기 지문은 통화 등 별도 경로로 대조하세요.</p>
    <div class="peerPair"><div><label class="peerLabel">내 메일 주소<select id="peerLocal">${me.addresses.map(a=>opt(a,a,local)).join('')}</select></label>
     ${own?`<textarea readonly aria-label="내 카드" id="peerCode">${esc(own.card)}</textarea>
      <code>${own.pin}</code>${action('copy',icon('copy')+' 내 카드 복사')}`:action('card','내 카드 준비')}</div>
     <div><label class="peerLabel">받은 카드<textarea id="peerPaste" maxlength="4800" placeholder="srebi1:…" spellcheck="false">${esc(pastedCard)}</textarea></label>
     ${other?`<b>${esc(other.remote)}</b><code>${other.pin}</code>${action('pair','지문 대조 후 등록','btn')}`:action('inspect','상대 지문 확인')}</div></div>
    </section>`;
 }
 function panel(){
  if(!Array.isArray(user().peers))return '<div class="empty">로컬 Srebi에서 사용할 수 있어요.</div>';
  return `<div class="peerDesk">${title('기기 간 메일','두 사람이 각자의 컴퓨터로 메일과 답장을 직접 교환해요.')}
   <section class="peerLab">
    <div class="peerLead"><span class="peerKicker">${icon('secure')} 중계 서버 없음 · 실험 기능</span>
    <h2>한쪽만 연결을 받아도<br>메일은 양쪽으로 오갑니다</h2>
    <p>상대가 꺼져 있으면 편지는 내 컴퓨터에 남아요. 두 기기가 직접 연결되면 대기 중인 편지를 서로 전달해요.</p>
    ${action('trial',busy?'잠시만 기다려 주세요':trial?'왕복 다시 시험':'내 기기에서 왕복 시험','btn')}</div>
    <div class="peerPath" aria-label="최초 발송자가 연결을 기다리고 수신자가 연결을 시작합니다">
     <div>${icon('disk')}<b>보낸 사람</b><small>연결 대기</small></div>
     <section><small>메일</small><i></i><i></i><small>답장</small></section>
     <div>${icon('disk')}<b>받는 사람</b><small>접속 시작</small></div>
     <strong>${trial?esc(trial.protocol)+' · 기기 내부 검증 완료':'하나의 암호화 연결'}</strong></div>
   </section>
   ${trial?`<section class="box peerResult" aria-live="polite"><div class="peerFlex"><h2>메일과 답장을 확인했어요</h2><span>내부 시험 · 외부 전송 없음</span></div>
   <div class="peerFacts">${[['오프라인 대기',trial.queuedOffline?'1통':'실패'],['받은편지함',trial.delivered+'통'],['재접속 중복',trial.duplicates+'통'],['답장 연결',trial.replyStored+'통']].map(([k,v])=>`<div>${k}<b>${v}</b></div>`).join('')}</div>
   <p>저장 직후 연결을 끊고 재시작했어요. 원문을 다시 받지 않고 저장 확인을 마친 뒤 답장이 같은 연결로 돌아왔어요.</p>
   <div class="actions">${action('original','원본 EML 저장')+action('reply','답장 EML 저장')}</div></section>`:''}
   ${contacts()}${registration()}
   <section class="box"><h2>어디까지 되나요?</h2><p class="hint">두 기기 모두 이 방식을 지원하고 같은 네트워크나 직접 도달할 수 있는 IP로 연결돼야 해요. 둘 다 외부에서 연결할 수 없다면 원격 교환이 안 돼요. Gmail 등 일반 메일은 기존 SMTP와 수신 MX 설정을 사용해요. 자동 전환과 제3자 중계는 없어요.</p></section>
  </div>`;
 }
 function paint(){
  const node=document.querySelector('.peerDesk');
  if(node&&ready())node.outerHTML=panel();
 }
 async function refresh(){
  if(busyPoll||!ready())return;
  busyPoll=true;
  try{
   const r=await request('status');
   if(!ready())return;
   const changed=!!live()!==['waiting','connected','connecting'].includes(r.session?.state)||session?.id!==r.session?.id;
   session=r.session;user().peers=r.peers;
   if(changed)paint();
   const statusBox=document.getElementById('peerStatus'),count=document.getElementById('peerWaiting');
   if(statusBox)statusBox.innerHTML=status();
   if(count)count.textContent=(r.peers.find(c=>c.id===current)?.waiting||0)+'통';
   if(session?.stats?.received||session?.stats?.sent)await sync();
  }finally{busyPoll=false}
 }
 async function act(op,target){
  if(!ready()||busy)return;
  const peer=user().peers.find(x=>x.id===current);
  const pasted=document.querySelector('#peerPaste')?.value.trim();
  const value=document.querySelector('#peerIP')?.value.trim()||'';
  if(op==='write'&&peer)return compose(peer);
  if(op==='original'||op==='reply'){
   const a=document.createElement('a');
   a.href=URL.createObjectURL(new Blob([Uint8Array.from(atob(trial[op]),c=>c.charCodeAt(0))],{type:'message/rfc822'}));
   a.download='srebi-'+op+'.eml';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);return;
  }
  if(op==='copy'){
   const field=document.querySelector('#peerCode');field.select();
   try{await navigator.clipboard.writeText(field.value);toast('내 카드를 복사했어요.')}catch{toast('선택된 카드를 직접 복사하세요.')}
   return;
  }
  busy=true;target.disabled=true;
  for(const field of document.querySelectorAll('.peerDesk :is(input,select,textarea)'))field.disabled=true;
  try{
   if(op==='trial'){target.textContent='두 메일함 연결 중…';trial=await request('trial')}
   if(op==='card')own=await request('card',{local});
   if(op==='inspect')other={...await request('inspect',{card:pasted}),card:pasted};
   if(op==='pair'&&other){
    if(!own)throw Error('내 카드를 먼저 준비하세요.');
    if(pasted!==other.card)throw Error('바뀐 카드를 다시 확인하세요.');
    if(!confirm(other.remote+'의 기기 지문을 별도 경로로 확인했나요?\n\n'+other.pin+'\n\n이 기기와만 직접 교환을 허용합니다.'))return;
    current=(await request('pair',{local,card:other.card,pin:other.pin,approved:true})).id;other=null;pastedCard='';
   }
   if(op==='remove'&&peer){
    if(!confirm(peer.remote+'의 등록을 해제하고 직접 교환 대기 메일을 중지할까요?'))return;
    await request('remove',{id:current,approved:true});current='';ip='';await sync();
   }
   if(op==='interfaces'){
    interfaces=(await request('interfaces')).addresses;bind=interfaces[0];
    if(!bind)throw Error('사용할 수 있는 기기 IP가 없어요.');
   }
   if(op==='connect'||op==='wait'){
    const addr=op==='wait'?document.querySelector('#peerBind').value:value;
    if(!addr||!peer)throw Error('IP와 상대 주소를 확인하세요.');
    if(!confirm((op==='wait'?'이 기기에서 지정 상대의 접속을 기다립니다.':'상대 기기로 직접 연결합니다.')+'\n\n'+peer.remote+'\n'+addr+' · TCP 48483\n\n허가된 회선에서만 실행하세요. 최대 5분간 이 상대에게 직접 보내기로 지정한 메일을 교환합니다. 창을 닫아도 제한 시간까지 계속될 수 있어요.'))return;
    session=await request(op,{id:peer.id,ip:addr,pin:peer.pin,approved:true});
   }
   if(op==='stop')await request('stop');
   await refresh();
  }catch(e){toast(e.message)}
  finally{busy=false;target.disabled=false;paint()}
 }
 document.addEventListener('click',e=>{
  const t=e.target.closest('[data-peer]');
  if(t&&e.isTrusted&&ready())act(t.dataset.peer,t).catch(e=>toast(e.message));
 });
 document.addEventListener('input',e=>{
  if(e.target.id==='peerIP')ip=e.target.value;
  if(e.target.id==='peerPaste')pastedCard=e.target.value;
  if(e.target.id==='peerPaste'&&other){
   other=null;
   const t=document.querySelector('[data-peer=pair]');
   if(t){t.dataset.peer='inspect';t.textContent='상대 지문 다시 확인'}
  }
 });
 document.addEventListener('change',e=>{
  if(busy||!ready())return;
  if(e.target.id==='peerLocal'){local=e.target.value;own=null;other=null;pastedCard='';paint()}
  if(e.target.id==='peerContact'){current=e.target.value;ip='';paint()}
  if(e.target.id==='peerBind')bind=e.target.value;
 });
 setInterval(()=>{if(ready()&&!busy&&!document.hidden)refresh().catch(()=>{})},3500);
 return {panel,refresh,clear(){pastedCard='';own=null;other=null;interfaces=[];ip='';current='';session=null}};
}
