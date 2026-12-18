export function pathPanel({api,crumb,title,btn,esc,paint,user,refresh,cRow,toast}){
  let demo=null,wait='',error='',result=null,chosen='',setup=null,query='',interfaces=null;
  const button=(action,label,style='quiet')=>'<button type="button" class="'+style+'" data-path="'+action+'" '+(wait?'disabled':'')+'>'+esc(label)+'</button>';
  const tag=(txt,on)=>'<span class="state '+(on?'good':'')+'">'+esc(txt)+'</span>';
  function protocols(){
    const rows=[['SMTP','IPv4 · STARTTLS','smtp4'],['SMTP','IPv6 · STARTTLS','smtp6'],['HMTP','HTTP/2 · TLS 1.3','state']];
    return '<div class="prRoutes">'+rows.map(([name,mode,id])=>{
      const ok=demo?.[id]==='accepted';
      return '<div class="prRow"><span class="signal '+(ok?'lit':'')+'"></span><strong>'+name+'</strong><span>'+mode+'</span>'+
        tag(wait==='trial'?'시험 중':!demo?'대기':ok?'로컬 수락':'확인 필요',ok)+'</div>';
    }).join('')+'</div>';
  }
  function proof(){
    return '<section class="box"><div class="lineHeading"><h2>한 통을 세 경로로 보내기</h2>'+tag('기기 내부',false)+'</div>'+
      '<p class="hint">이 컴퓨터 안에서 수신 서버를 열고 같은 편지를 보냅니다. 외부 메일이나 내 계정은 사용하지 않아요.</p>'+
      protocols()+'<div class="actions">'+button('trial',wait==='trial'?'전송 중…':demo?'다시 시험하기':'전송 시험 시작','btn')+
      (demo?button('eml','받은 원본 저장')+button('reply','답장 원본 저장'):'')+'</div>'+
      (demo?'<div class="receiptNote"><h3>'+esc(demo.subject)+'</h3><p>HMTP로 같은 편지를 '+demo.attempts+'번 전송해 Maildir에 '+demo.count+'통 저장했어요. 서명 뒤 내용이 바뀐 요청은 거절했어요.'+(demo.receiptVerified?' 미리 등록한 공개키로 저장 확인 서명도 검증했어요.':'')+'</p><p>첨부파일 · '+esc(demo.attachment)+'</p><h3>SMTP 답장 도착</h3><p>“'+esc(demo.reply.body)+'”</p><p>일반 메일 클라이언트가 답장한 편지를 시험용 받은편지함에서 확인했어요.</p><details><summary>발송 원문 해시 보기</summary><code>'+esc(demo.hash)+'</code></details></div>':'')+
      '<p class="routeNote hint">이 시험은 외부 25번 포트나 실제 받은편지함 도착 여부를 확인하지 않아요.</p></section>';
  }
  function dns(){
    const labels={listed:'메일 서버 등록됨',absent:'공개 기록 없음',advertised:'경로 등록됨',unknown:'조회 불가',unsupported:'지원 범위 밖',none:'공개 MX 없음'};
    return '<section class="box"><h2>받는 곳은 무엇을 지원할까?</h2><p class="hint">받는 주소에서 @ 뒤의 도메인만 입력하세요. DNS에 수신 경로만 물어봐요. 상대 서버에 접속하거나 메일을 보내지 않아요.</p>'+
      '<form class="routeLookup" id="routeLookup"><input name="domain" required aria-label="수신 도메인" placeholder="gmail.com" value="'+esc(query)+'" autocomplete="off" autocapitalize="none"><button type="submit" class="quiet" '+(wait?'disabled':'')+'>DNS 확인</button></form>'+
      (result?'<div class="directCheck"><strong>MX</strong><span>'+esc(labels[result.mx])+'</span></div><div class="directCheck"><strong>HMTP</strong><span>'+esc(labels[result.service])+(result.host?' · '+esc(result.host):'')+'</span></div><p class="hint">공개 기록으로는 실제 수락이나 스팸 여부를 알 수 없어요.</p>':'')+
      '<div class="routeNote"><h3>이 기기의 주소</h3><p class="hint">'+(interfaces?'공인 IPv4 '+interfaces.publicIPv4+'개 · 공인 IPv6 '+interfaces.publicIPv6+'개<br>공유기 밖의 주소와 통신사 허용 여부는 별도 확인이 필요해요.':'네트워크 장치에 붙은 공인 IP 개수를 확인해요.')+'</p>'+
      button('interfaces','기기 확인','textBtn')+'</div></section>';
  }
  function configuration(){
    const me=user();
    if(!me.domains.includes(chosen)){chosen=me.domains[0]||'';setup=null}
    return '<section class="box pathSetup"><div class="lineHeading"><h2>실제 메일 발송</h2>'+tag(chosen?'도메인 인증됨':'도메인 인증 필요',!!chosen)+'</div><div class="grid2 directGrid"><div><h3>일반 이메일 · SMTP</h3><p class="hint">상대가 Srebi를 쓰지 않아도 돼요. 개별 발송은 직접 SMTP를 허용하는 회선에서 매번 IPv4와 DNS를 확인해요. 고정 IP는 서버용 고정 회선 설정에서 필요해요.</p><div class="actions">'+btn('direct','SMTP 설정','globe','quiet')+'</div></div>'+
      '<div><h3>서명한 HTTPS · HMTP 실험판</h3><p class="hint">상대 메일 서버가 HMTP를 지원할 때만 사용할 수 있어요. Srebi는 이 방식에서 고정 IP를 요구하지 않아요. 미지원이나 거절 시 SMTP로 다시 보내지 않아요.</p>'+
      (!chosen?'<div class="actions">'+btn('domains','내 도메인 연결','plus','quiet')+'</div>':
      '<label class="routeSelect">발신 도메인<select id="httpDomain" '+(wait?'disabled':'')+'>'+me.domains.map(d=>'<option '+(chosen===d?'selected':'')+'>'+esc(d)+'</option>').join('')+'</select></label>'+
      '<div class="actions">'+button('http-plan','공개키 준비')+(me.httpDomains?.includes(chosen)?button('http-disable','HMTP 끄기'):'')+'</div>'+
      (setup?.rr?.length?'<div class="routeNote"><p class="hint">기존 메일 수신 설정은 유지하세요. 아래 두 공개키를 TXT에 게시한 뒤 확인하세요. 같은 이름이 이미 있으면 먼저 비교하세요.</p>'+
        setup.rr.map((r,i)=>cRow('TXT · '+(setup.states?.[i]==='ok'?'확인됨 · ':'')+r.name,r.value)).join('')+
        '<div class="actions">'+button('http-check','DNS 검증')+(setup.states?.length===2&&setup.states.every(x=>x==='ok')&&!setup.enabled?button('http-enable','HMTP 켜기','btn'):'')+(setup.enabled?btn('compose','메일 쓰기','write'):'')+'</div></div>':''))
      +'</div></div></section>';
  }
  function panel(){
    const top=crumb('전송 시험')+title('이메일 전송 시험','기기 안에서 먼저 보내 보고, 실제 수신 도메인의 경로를 확인하세요.',btn('home','워크스페이스','home','quiet'));
    if(!user().localDirect)return top+'<p class="callout">로컬 직접 발송 모드에서 열 수 있어요.</p>';
    return top+(error?'<p class="errorbox" role="alert">'+esc(error)+'</p>':'')+'<div class="grid2 directGrid pathGrid" aria-live="polite">'+proof()+dns()+'</div>'+configuration()+
      '<div class="routeQuick"><p class="hint">통신사 허가 방식을 실험하려면 별도의 모의 환경을 열어 보세요.</p>'+btn('native','개인 메일 서버',null,'textBtn')+btn('lab','회선 실험',null,'textBtn')+'</div>';
  }
  async function run(name){
    if(wait)return;
    if((name==='eml'||name==='reply')&&demo){
      const bytes=Uint8Array.from(atob(name==='reply'?demo.reply.eml:demo.eml),x=>x.charCodeAt(0));
      const url=URL.createObjectURL(new Blob([bytes],{type:'message/rfc822'}));
      const a=document.createElement('a');a.href=url;a.download=name==='reply'?'Srebi-reply.eml':'Srebi-received.eml';a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);return;
    }
    if(name==='http-disable'&&!confirm('HMTP 발송을 끄고 대기 중인 HMTP 메일을 취소할까요?'))return;
    if(name==='http-enable'&&!confirm('지원하는 도메인에 직접 HMTP로 보내는 기능을 켤까요? 이 단계에서 실제 메일은 보내지 않아요.'))return;
    wait=name;error='';
    const field=document.querySelector('#routeLookup input');
    if(field&&field.value!==query){query=field.value;result=null}
    if(name==='trial')demo=null;
    paint();
    try{
      if(name==='trial')demo=await api('direct/trial',{});
      else if(name==='interfaces')interfaces=await api('direct/interfaces',{});
      else if(name==='advertised')result=await api('direct/advertised',{recipientDomain:query,consent:true});
      else{
        setup=await api('direct/'+name,{domain:chosen,approved:name==='http-enable'});
        if(name==='http-enable'||name==='http-disable')await refresh();
      }
    }catch(e){error=e.message;toast(error)}
    finally{wait='';if(location.hash==='#paths')paint()}
  }
  document.addEventListener('click',e=>{const b=e.target.closest('[data-path]');if(b)run(b.dataset.path)});
  document.addEventListener('submit',e=>{if(e.target.id==='routeLookup'){e.preventDefault();result=null;run('advertised')}});
  document.addEventListener('change',e=>{if(e.target.id==='httpDomain'){chosen=e.target.value;setup=null;paint()}});
  return panel;
}
