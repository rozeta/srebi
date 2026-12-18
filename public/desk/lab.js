export function labPanel({api,crumb,title,btn,esc,paint,user}){
  let data=null,busy=false,error='';
  async function run(action){
    if(busy)return;
    busy=true;error='';
    try{data=await api('direct/lab',{action})}
    catch(e){error=e.message}
    finally{busy=false;if(location.hash==='#lab')paint()}
  }
  document.addEventListener('click',e=>{
    const b=e.target.closest('[data-lab]');
    if(!b||busy)return;
    for(const other of document.querySelectorAll('[data-lab]'))other.disabled=true;
    run(b.dataset.lab);
  });
  const button=(a,label,enabled=true,kind='quiet')=>'<button class="'+kind+'" data-lab="'+a+'" '+(enabled&&!busy?'':'disabled')+'>'+label+'</button>';
  return function lab(){
    const top=crumb('직접 발송 / 회선 실험')+title('내 회선에서 보낼 수 있을까?','통신사가 도메인 서명을 확인한 뒤 한시적으로 발송을 허용하는 과정을 시험해 보세요.',btn('native','개인 메일 서버','globe','quiet'));
    if(!user().localDirect)return top+'<p class="callout">로컬 버전의 직접 발송 모드에서 사용할 수 있어요.</p>';
    if(!data&&!busy&&!error)run('status');
    if(!data)return top+'<p class="callout">'+esc(error||'실험용 키를 준비하고 있어요.')+'</p>';
    const {state,valid,used,canReplay,events}=data;
    const metric=(label,v)=>'<span><small>'+label+'</small><strong>'+esc(v)+'</strong></span>';
    return top+'<div class="labHead"><div class="labBadge">모의 실험</div><p>실제 IP와 DNS는 바뀌지 않아요. 외부 연결 없이 이 기기에서만 실행돼요.</p></div>'+
      '<div class="grid2 directGrid"><section class="box"><h2>통신사 승인</h2><div class="labNumbers">'+metric('회선 상태',state)+metric('사용한 연결',used+' / 2')+metric('허가 기간','1시간')+'</div>'+
      '<p class="hint">인증 전에 연결을 시도해 보세요. 다음으로 회선을 인증하고 다시 연결해 보세요. 하루에 두 번까지 허용하는 예시예요.</p>'+
      '<div class="actions">'+button('verify','회선 인증',!valid,'btn')+button('connect','연결 1회 시험')+'</div>'+
      '<div class="labMore"><h3>조건을 바꿔 보세요</h3><div class="actions">'+button('replay','같은 서명 재사용',canReplay)+button('expire','기한 만료',valid)+button('revoke','허가 회수',valid)+'</div></div>'+
      '<p class="hint">허가가 만료되거나 회수되면 새로운 연결이 차단돼요. 다시 승인해도 이미 사용한 횟수는 유지돼요.</p></section>'+
      '<section class="box"><div class="lineHeading"><h2>실험 기록</h2>'+button('reset','처음부터',true,'textBtn')+'</div><div aria-live="polite">'+
      (error?'<p class="errorbox">'+esc(error)+'</p>':'')+events.map(e=>'<div class="labLog"><span class="labDot '+e.result+'"></span><span>'+esc(e.label)+'</span></div>').join('')+
      '</div><details class="helpLine"><summary>어떤 정보를 주고받나요?</summary><p>가상 통신사가 일회용 값을 발급해요. 이 기기가 실험용 키로 정해진 확인문에 서명하면 통신사가 DNS 공개키와 가입 회선을 대조해요. 개인키와 실제 메일 내용은 사용하지 않아요.</p><p>승인 후에도 Gmail 같은 수신사가 각 메일의 수락 여부와 스팸 분류를 결정해요. 이 방식은 통신사의 도입이 필요해요.</p></details></section></div>';
  };
}
