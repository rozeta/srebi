export function nativePanel({api,crumb,title,btn,esc,paint,user,cRow}){
  let result=null,busy='',error='',domain='',request=null,proof=null,ask='',isp='',since=0;
  const act=(action,text,style='quiet')=>'<button type="button" class="'+style+'" data-native="'+action+'" '+(busy?'disabled':'')+'>'+esc(text)+'</button>';
  const log=(a,b)=>'<div class="nativeRow"><span>'+esc(a)+'</span><strong>'+esc(b)+'</strong></div>';
  let status=null,guide='',travelGuide='',wan=null,originResult=null;
  function originPanel(){
    const r=originResult,waiting=busy==='origin';
    return '<section class="box nativeTest originPanel" aria-labelledby="originTitle"><div>'+
     '<div class="lineHeading"><h2 id="originTitle">집 컴퓨터 없이 주고받기</h2><span class="state">연구용</span></div>'+
     '<p>내 기기가 꺼져 있으면 상대방의 메일 서버가 편지를 보관해요. 다시 접속하면 그 서버에서 직접 가져와요.</p>'+
     '<p class="hint">상대방은 평소 메일 앱을 써요. 상대 서버에는 새 기능이 필요해요. 이 시험은 기기 안에서 실행하며 Gmail이나 네이버에는 연결하지 않아요.</p>'+
     '<div class="actions">'+act('origin',waiting?'프로그램을 껐다가 받는 중…':r?'다시 확인하기':'집 컴퓨터 없이 시험','btn')+
     (r?act('originSave','시험 기록 저장'):'')+'</div></div>'+
     '<div class="originFlow" aria-live="polite" '+(r?'id="originResult"':'')+'>'+
     (r?'<strong>기기 내부 왕복 시험 통과</strong>'+
       log('내 기기의 외부 수신 포트',r.mobileListeners+'개')+log('처음 연락한 발신자','2명의 편지 저장')+
       log('상대 메일함에 도착',r.partnerMaildir+'통 · '+r.attachment)+
       log('내 기기 종료 중 보낸 답장','재실행 후 수신')+log('서명 확인',r.dkimVerified+'통 · DKIM 일치')+
       '<small>미리 지정한 시험 서버 한 곳의 결과예요. 다른 메일 서버의 지원 여부는 확인되지 않았어요.</small>':
       '<strong>상대편 메일 서버 한 곳으로 시험해요</strong><ol><li>내 기기가 꺼져 있을 때 상대편이 먼저 메일을 보내요.</li><li>내 기기를 켜서 메일을 받고 첨부파일과 함께 회신해요.</li><li>다시 끄고, 상대편이 답장한 뒤에 켜서 확인해요.</li></ol>'+
       '<small>집 서버와 별도 중계 서비스 없이 진행해요.</small>')+
     '</div></section>';
  }
  function homeSetup(){
    const hints={public:'공유기에 보이는 공인 IPv4',private:'상위 공유기 또는 통신사 사설망 확인 필요',shared:'공유 주소 대역 · 상위 네트워크 확인 필요',reserved:'일반 공인 주소가 아니에요.',unknown:'응답 미확인 · 회선 차단을 뜻하지 않아요.',unavailable:'지원되는 Mac 기본 공유기를 찾지 못했어요.'};
    return '<div class="routeNote"><h3>고정 IP가 없는 집에서</h3><p class="hint">단독 유동 공인 IPv4와 TCP 25 양방향 허용이 필요해요. Mac에서 기본 공유기에 주소만 물어볼 수 있어요. 포트는 열지 않아요.</p>'+
      '<div class="actions">'+act('gateway','공유기 주소 조회')+'</div>'+
      (wan?'<p class="hint" role="status">'+esc(hints[wan.state])+(wan.ip?' · '+esc(wan.ip)+'<br>단독 할당과 통신사 허용은 별도 확인이 필요해요.':'')+'</p>':'')+
      '<p class="hint">도메인 관리에서 별도 하위 도메인을 인증한 뒤 발송 설정에서 유동 공인 IPv4를 선택하세요.</p></div>';
  }
  function guideView(){
    return '<div class="actions">'+act('guide',guide?'가이드 접기':'수신 설정 가이드')+'</div>'+
     (guide?'<div class="smtpGuide" tabindex="0">'+esc(guide)+'</div>':'');
  }
  function evidence(){
    const r=result;
    return '<section class="box nativeTest"><div class="lineHeading"><h2>일반 메일과 왕복 시험</h2><span class="state '+(r?'good':'')+'">'+(r?'시험 통과':'기기 내부')+'</span></div>'+
      '<p class="hint">상대편은 일반 메일 도구만 사용해요. 임시 주소와 시험용 DNS를 쓰며 외부 메일은 보내지 않아요.</p>'+
      '<div class="nativeLetter"><small>내 컴퓨터　→　reader@receiver.test</small><strong>기존 이메일로 보냅니다.</strong><p>hello.txt · 5 B</p></div>'+
      '<div class="nativeLetter second"><small>상대편　→　owner@'+(r?.rollover?'home.':'')+'sender.test</small><strong>'+(r?esc(r.reply):'답장 대기 중')+'</strong><p>'+(r?'원래 편지와 연결됨':'SMTP · 일반 답장')+'</p></div>'+
      '<div class="actions">'+act('run',busy==='run'?'왕복 확인 중…':r?'다시 시험하기':'왕복 시험 시작','btn')+act('home',busy==='home'?'IP 변경 확인 중…':'유동 IP 변경 시험')+(r?act('save','결과 저장'):'')+'</div>'+
      '<div class="routeNote"><h3>집 밖에서 메일 쓰기</h3><p class="hint">내 서버가 메일을 받고, 노트북은 내 서버에만 연결해요. 집에 SMTP 수신이 가능한 기기가 필요해요. 여기서는 임시 서버와 클라이언트로 연결이 끊기는 상황을 재현합니다.</p>'+
      '<div class="actions">'+act('travel',busy==='travel'?'다시 연결하는 중…':'이동 중 연결 끊김 시험') +act('travelGuide',travelGuide?'설정 가이드 접기':'이동 메일함 설정')+'</div>'+(travelGuide?'<div class="smtpGuide" tabindex="0">'+esc(travelGuide)+'</div>':'')+'</div>'+
      '<div aria-live="polite">'+(r?'<div class="routeNote" id="standardResult">'+(r.travel?log('노트북 연결 중단','그동안 새 편지와 답장 수신')+log('다시 연결','보관한 편지 동기화')+log('접수 확인 유실','한 통만 대기열에 등록')+log('복구 공간 부족','수신 대기분 보존')+log('미등록 기기와 재사용 서명','거부 확인'):'')+(r.rollover?log('주소 변경 감지','메일 전송 전 중지')+log('이전 DNS로 재개','차단 확인')+log('새 IP 주소 확인','같은 편지로 재개')+'<p class="hint">공인 주소·DNS 변경은 모의 상황이에요. 실제 공유기와 DNS 설정은 그대로예요.</p>':'')+log('상대 서버 수락',r.sent+' · '+r.tls)+
      log('새 편지와 답장',r.aligned+'통 · DKIM 확인')+log('위조·변조 메일',r.quarantined+'통 격리')+
      log('중복 답장',r.duplicatesRemoved+'통 제외')+log('암호화 복구 사본',r.encryptedCopies+'통')+log('EML · Maildir 내보내기',r.exportedOriginals+'통')+
      '<p class="hint">인터넷 수신과 Gmail의 받은편지함 배치는 별도로 확인해야 해요.</p></div>':'')+'</div></section>';
  }
  function report(){
    const s=status;
    if(!s||s.domain!==domain)return '';
    const dns=s.dns;
    const path={'null-mx':'메일 수신 거부 공지',implicit:'MX 없음 · 도메인 주소 사용',dedicated:'내 서버만 지정',mixed:'다른 서버도 지정됨',elsewhere:'다른 서버로 전달','no-mx':'내 호스트로 오는 MX 없음',unknown:'조회 실패'};
    const address={unknown:'조회 실패',alias:'CNAME 확인 필요',missing:'IP 미등록',private:'공인 주소 필요','no-plan':'발신 IP 설정 전',mismatch:'발신 IP와 다름',matches:'발신 IP 일치'};
    return '<div class="routeNote" id="standardStatus">'+log('등록 주소',s.addresses+'개')+log('직접 발송',s.sending?'설정 켜짐':'꺼짐')+
      log('기기의 공인 주소','IPv4 '+s.public4+'개 · IPv6 '+s.public6+'개')+
      (!s.public4&&!s.public6?'<p class="hint">공유기 뒤라면 단독 공인 IP와 이 기기로 들어오는 TCP 25 연결을 확인하세요.</p>':'')+
      log('수신 프로그램',s.listener==='recent'?(s.dkim?'최근 실행 · DKIM 검사':'최근 실행 · 미인증 격리'):'실행 미확인')+
      (dns?log('DNS 수신 경로',path[dns.path])+log(s.host,address[dns.address])+
      (dns.mx.length?'<p class="hint">수신 서버　'+esc(dns.mx.map(n=>n||'.').join(' · '))+'</p>':''):'')+
      log('외부에서 실제 수신','별도 시험 필요')+'</div>';
  }
  function setup(){
    const me=user(),n=me.domains.length;
    const options=me.domains.map(d=>'<option '+(domain===d?'selected':'')+'>'+esc(d)+'</option>').join('');
    return '<section class="box nativeReady"><h2>내 도메인 연결</h2><p class="hint">상대는 Gmail이나 네이버에서 평소처럼 메일을 보내고 답장하면 돼요.</p>'+
      '<div class="routeNote"><h3>1. 도메인과 주소</h3>'+
      (n?'<label class="routeSelect">내 도메인<select id="lineDomain" '+(busy?'disabled':'')+'>'+options+'</select></label>':'<p class="hint">도메인 소유권을 TXT로 확인하고 주소를 만드세요.</p>')+
      (n?'<div class="actions">'+act('status','기기 점검')+act('dns','DNS 조회')+'</div><p class="hint">DNS 조회는 현재 수신 서버와 IP 등록 상태만 읽어요.</p>'+report()+btn('addresses','내 메일 주소','at','textBtn'):btn('domains','도메인 연결','globe','quiet'))+'</div>'+
      homeSetup()+'<div class="routeNote"><h3>2. 직접 발송</h3><p class="hint">발신 IP, 역방향 DNS와 외부 TCP 25 허용 여부를 확인하세요.</p>'+
      (domain&&me.directDomains?.includes(domain)?'<p class="state good">발송 설정 켜짐</p>':'')+btn('direct','발송 설정 열기',null,'textBtn')+'</div>'+
      '<div class="routeNote"><h3>3. 이 컴퓨터에서 받기</h3><p class="hint">받을 주소와 인증서를 준비하고 내장 SMTP 수신기를 별도로 실행하세요. 외부 TCP 25 연결과 MX 설정이 필요해요. 웹을 켜기만 해서는 수신 포트가 열리지 않아요.</p>'+
      guideView()+'</div>'+
      (domain&&domain.length<210?'<details class="helpLine"><summary>기존 메일을 유지하면서 시험하기</summary><p>사용하지 않는 하위 도메인(예: <b>'+esc('mail.'+domain)+'</b>)을 별도로 인증하고 그 도메인의 주소를 만드세요. 메일 호스트도 같은 이름으로 설정할 수 있어요. 기존 도메인의 MX와 발신 정책은 유지하세요.</p>'+btn('domains','도메인 관리','globe','textBtn')+'</details>':'')+
      '<details class="helpLine"><summary>회선별로 어떤 차이가 있나요?</summary><p>일본의 예시예요. 계약 조건과 IPv4·IPv6에 따라 달라요.</p>'+
      '<p><a class="docLink" href="https://faq.asahi-net.jp/faq_detail.html?id=2520" target="_blank" rel="noopener noreferrer">ASAHI넷</a>은 유동 IP에서 자택 서버의 직접 발송을 제한해요.</p>'+
      '<p><a class="docLink" href="https://faq.interlink.or.jp/faq2/View/FileStore/pdf/1030/PREMIUM.pdf" target="_blank" rel="noopener noreferrer">ZOOT PREMIUM</a>은 고정 IPv4의 발신 TCP 25를 차단하지 않는다고 명시하지만 IPv6는 차단 대상이에요.</p>'+
      '<p>이 예시는 Srebi 제휴나 내 회선 승인을 의미하지 않아요.</p></details></section>';
  }
  function partner(){
    return '<section class="box nativePartner"><div class="lineHeading"><h2>통신사에 도메인 서명권 증명하기</h2><span class="state">참여 사업자 전용</span></div>'+
      '<p class="hint">연동 기능을 설치한 통신사에서 일회용 요청을 받았을 때만 사용하세요. 공개된 제휴 통신사는 없어요. 이 기기가 서명해도 실제 회선은 통신사가 허용해야 해요.</p>'+
      (domain?'<div class="actions">'+act('request','회선 신청 정보 만들기')+'</div>':'')+
      (request?'<div class="grid2 directGrid"><div>'+cRow('신청 정보 · 통신사 포털에서 제출',JSON.stringify(request))+
      '<p class="hint">통신사에서 받은 요청만 넣으세요. 서명할 수 있는 내용은 도메인, 호스트, 지정 IP, 발급자, 일회용 번호와 만료 시각으로 제한돼요.</p></div>'+
      '<div class="form"><label>통신사 도메인<input id="lineISP" value="'+esc(isp)+'" placeholder="isp.example" autocomplete="off"></label>'+
      '<label>통신사가 발급한 JSON<textarea id="lineChallenge" maxlength="4096" placeholder="일회용 요청을 붙여 넣으세요.">'+esc(ask)+'</textarea></label>'+
      '<div class="actions">'+act('sign','요청 확인 후 서명','btn')+'</div>'+(proof?cRow('일회용 응답 · 통신사 포털에서 제출',JSON.stringify(proof)):'')+'</div></div>':'')+
      '<div class="routeQuick">'+btn('lab','회선 승인 모의 실험',null,'textBtn')+btn('paths','IPv6 및 HTTPS 시험',null,'textBtn')+'</div></section>';
  }
  const render=()=>{
    if(!user().domains.includes(domain)){domain=user().domains[0]||'';request=proof=null;ask=isp=''}
    const top=crumb('직접 송수신')+title('일반 이메일 직접 송수신',user().smtpOnly?'SMTP 전용 모드 · 실제 메일은 내 컴퓨터가 직접 주고받아요.':'내 컴퓨터가 상대방의 메일 서버와 직접 주고받아요. 상대방에게 추가 설치가 필요 없어요.',btn('home','워크스페이스','home','quiet'));
    if(!user().localDirect)return top+'<p class="callout">직접 발송이 켜진 로컬 앱에서 사용할 수 있어요.</p>';
    return top+(error?'<div class="errorbox" role="alert">'+esc(error)+'</div>':'')+originPanel()+'<div class="grid2 directGrid nativeGrid">'+setup()+evidence()+'</div>'+(user().smtpOnly?'':'<details class="helpLine"><summary>선택 실험 · 통신사 연동</summary>'+partner()+'</details>');
  };
  document.addEventListener('change',e=>{if(e.target.id==='lineDomain'){domain=e.target.value;status=proof=request=null;ask=isp=error='';paint()}});
  document.addEventListener('input',e=>{
    if(e.target.id==='lineISP'||e.target.id==='lineChallenge'){
      if(e.target.id==='lineISP')isp=e.target.value;else ask=e.target.value;
      if(proof){proof=null;document.querySelector('.nativePartner .form .dnsrow')?.remove()}
    }
  });
  document.addEventListener('click',async e=>{
    const b=e.target.closest('[data-native]');if(!b||busy)return;
    const name=b.dataset.native;
    const exportData=name==='originSave'?originResult:name==='save'?result:null;
    if(exportData){
      const a=document.createElement('a'),u=URL.createObjectURL(new Blob([JSON.stringify(exportData,null,2)],{type:'application/json'}));
      a.href=u;a.download=name==='originSave'?'Srebi-origin-test.json':'Srebi-local-test.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),2000);return;
    }
    busy=name;error='';
    try{
      if(name==='origin'){
        if(Date.now()-since<5000)throw Error('잠시 후 다시 시험해 주세요.');
        since=Date.now();originResult=null;paint();
        originResult=await api('direct/origin-trial',{});
      }else if(name==='travelGuide'){
        if(travelGuide)travelGuide='';
        else{
          const r=await fetch('/docs/travel.txt',{redirect:'error',cache:'no-store'});
          if(!r.ok)throw Error('이동 메일함 가이드를 열지 못했어요.');
          travelGuide=await r.text();
        }
      }else if(name==='guide'){
        if(guide)guide='';
        else{
          const r=await fetch('/docs/inbox.txt',{redirect:'error',cache:'no-store'});
          if(!r.ok)throw Error('수신 가이드를 열지 못했어요.');
          guide=await r.text();
        }
      }else if(name==='gateway'){
        if(!e.isTrusted||!confirm('이 Mac의 기본 공유기에 외부 IPv4 주소만 한 번 조회할까요? 설정 변경은 없어요.'))return;
        wan=await api('direct/gateway',{consent:true});
      }else if(name==='run'||name==='home'||name==='travel'){
        if(Date.now()-since<5000)throw Error('잠시 후 다시 시험해 주세요.');
        since=Date.now();result=null;paint();result=await api(name==='travel'?'direct/travel-trial':name==='home'?'direct/home-trial':'direct/standard-trial',{});
      }else if(name==='status'||name==='dns'){
        paint();status=await api('direct/standard-status',{domain,dns:name==='dns'});
      }else if(name==='request'){
        proof=request=null;ask=isp='';paint();request=await api('direct/line-request',{domain});
      }else if(name==='sign'){
        proof=null;
        let c;try{c=JSON.parse(ask)}catch{throw Error('통신사의 JSON 형식을 확인해 주세요.')}
        if(!c||c.isp!==isp.trim().toLowerCase()||!request||!['domain','host','ip','selector'].every(k=>c[k]===request[k])||!Number.isSafeInteger(c.until)||c.until<Date.now())
          throw Error('통신사 이름, 만료 시간 또는 회선 신청 정보가 맞지 않아요.');
        if(!confirm(c.isp+'에서 발급한 요청인가요?\n'+domain+' · '+c.ip+' · TCP 25 발신 허가 신청\n기기에서 일회용 응답만 만들어요.'))return;
        const previous=ask;paint();
        const answer=await api('direct/line-proof',{domain,isp:c.isp,challenge:c,approved:true});
        if(ask===previous&&isp.trim().toLowerCase()===c.isp)proof=answer;
      }
    }catch(err){error=err.message}
    finally{busy='';if(location.hash==='#native'){paint();if(error)document.querySelector('.errorbox')?.scrollIntoView({block:'center'})}}
  });
  return render;
}
