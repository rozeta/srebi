import {gmailReport} from "./receipt.js";
// This is an offer in the local compose screen. It does not imply an active
// route or make a sender available to API clients or agent drafts.
export function offerSPF(me,draft){
 const address=draft?.from,domain=address?.split('@')[1];
 return !!(address&&domain&&me.protected&&me.localDirect&&!me.travel&&!me.smtpOnly&&!me.bridgeReady&&
   !draft.aiDraft&&!draft.imported&&(draft.transport==null||draft.transport==='smtp')&&
   me.cloud?.enabled&&me.cloud.spfStored===true&&me.cloud.spfMailbox===address&&
   me.addresses?.includes(address)&&me.domains?.includes(domain)&&!me.directDomains?.includes(domain)&&
   !me.manualSenders?.some(s=>s.address===address));
}
// Web UI for a single-user direct sender. No third-party scripts or remote analytics.
export function directPanel({esc,api,btn,crumb,title,cRow,refresh,paint,toast,user}) {
  let receiver='';
  const destinations=['gmail.com','naver.com','outlook.com','yahoo.com'];
  let chosen='',host='',ip='',enabled=false,report=null,probe=null,pending='',error='',changed=0;
  let home=false,configured=false,update='',until=0,loading=false;
  const hasParent=()=>user().domains.includes(chosen.split('.').slice(1).join('.'));
  function reset(d){
    home=configured=false;update='';until=0;
    chosen=d;host='mail.'+d;ip='';report=null;probe=null;pending='';error='';enabled=false;
    loading=true;const n=++changed;
    api('direct/status',{domain:d}).then(r=>{
      if(n!==changed)return;
      loading=false;
      host=r.host;ip=r.ip;enabled=r.enabled;
      configured=!!ip;home=r.profile==='home';until=r.until||0;
      if(location.hash!=='#direct')return;
      // Merely opening a saved route must not trigger a DNS lookup.
      paint();
    }).catch(e=>{if(n===changed){loading=false;error=e.message;if(location.hash==='#direct')paint()}});
  }
  function support(){
    const en=host||'mail.'+chosen;
    const addr=ip||'미확인';
    const kr='개인 메일 서버를 운영하려고 합니다. 제 계약에서 전용 고정 공인 IPv4 또는 IPv6 할당, 외부 메일 서버로 나가는 TCP 25번과 외부에서 들어오는 TCP 25번, 역방향 DNS(PTR) 설정이 허용되는지 확인 부탁드립니다.\n도메인 '+chosen+'\n희망 호스트명 '+en+'\n공인 IP '+addr+'\n제한이 있다면 정식 신청 절차와 비용을 알려주세요.';
    const jp='自宅で個人用メールサーバーを運用したいです。現在の契約で専用の固定グローバルIPv4またはIPv6、外部宛てのTCP 25番送信、外部からのTCP 25番受信、逆引きDNS（PTR）の設定は可能でしょうか。\nドメイン '+chosen+'\n希望ホスト名 '+en+'\nIP '+(ip||'未確認')+'\n制限がある場合は正式な申請方法と費用をご案内ください。';
    if(home)return '<details class="helpLine"><summary>유동 IP 회선 문의 문구</summary>'+cRow('한국어','이 회선의 유동 공인 IPv4는 단독으로 할당되나요? 메일 서버 운영과 TCP 25 송수신이 허용되는지, 역방향 DNS 및 직접 발신 정책을 알려주세요.')+cRow('日本語','この回線の動的グローバルIPv4は専用ですか。メールサーバーの運用、TCP 25番の送受信、逆引きDNSおよび直接送信のポリシーについて教えてください。')+'</details>';
    return '<details class="helpLine"><summary>통신사에 문의하기</summary><p class="hint">공식 고객센터에 전달할 문구예요. 자동으로 전송하지 않아요.</p>'+cRow('한국어',kr)+cRow('日本語',jp)+'</details>';
  }
  const action=(id,label,style='quiet')=>'<button type="button" class="'+style+'" data-direct="'+id+'" '+(pending?'disabled':'')+'>'+label+'</button>';
  function probeView(){
    if(pending==='probe')return '<p class="callout">선택한 서버 연결과 발신 IP를 확인하고 있어요…</p>';
    if(!probe)return '';
    if(probe.state!=='connected')return '<p class="errorbox">연결을 확인하지 못했어요. '+esc(probe.detail)+'<br>이 결과만으로 통신사 차단 여부는 알 수 없어요.</p>';
    const ptr=probe.ptr||{},different=ptr.state==='different-ip';
    const missingIP={
      silent:'이 서버는 발신 IP를 회신하지 않았어요. 공유기 뒤에서는 이 연결의 공인 IP를 확정할 수 없어요. 메일 거절이나 회선 차단을 의미하지 않아요.',
      ambiguous:'서버가 여러 주소를 회신해 발신 IP를 확정할 수 없어요.',
      invalid:'서버가 회신한 주소를 확인할 수 없어요.'
    };
    const note={
      confirmed:home?'역방향 DNS가 일치해요. 유동 IP 직접 발송 허용 여부는 통신사에서 확인하세요.':'기존 역방향 이름을 쓸 수 있어요. 직접 발송이 허용된 전용 고정 IP인지 확인하세요.',
      missing:'역방향 이름이 없어요. 통신사에 이 IP의 PTR 설정을 문의하세요.',
      unconfirmed:'역방향 이름에서 같은 IP를 확인하지 못했어요. 통신사에 DNS 설정을 문의하세요.',
      unknown:'DNS 응답을 확인하지 못했어요. 잠시 후 다시 검사하세요.',
      'different-ip':'입력한 IP와 상대 서버에 보인 IP가 달라요. 설정과 회선을 확인하세요.',
      unobserved:missingIP[probe.evidence]||'상대 서버 응답에서 공인 IP를 확인하지 못했어요. 통신사가 할당한 주소를 확인하세요.'
    };
    const row=(label,value,ok)=>'<div class="directCheck"><strong>'+label+'</strong><span class="'+(ok?'yes':'info')+'">'+esc(value)+'</span></div>';
    return '<section class="lineResult"><h2>회선 검사 결과</h2>'+
      row(esc(receiver),'암호화 연결 성공',true)+row(probe.evidence==='interface'?'기기 공인 IP':'발신 IP',probe.observed||'미확인',!!probe.observed&&!different)+
      row('PTR',ptr.name?ptr.name+' · IP 일치':ptr.state==='missing'?'없음':'미확인',ptr.state==='confirmed')+
      '<p>'+esc(note[ptr.state]||'역방향 DNS를 검사하지 않았어요.')+'</p>'+
      '<p class="hint">메일 수락과 받은편지함 도착 여부는 실제 발송 후 확인할 수 있어요.</p></section>';
  }
  function evidence(){
    return '<details class="helpLine"><summary>Gmail이 본 인증 결과 확인</summary><p class="hint">본인 Gmail에 도착한 테스트 메일의 더보기 메뉴에서 메일 다운로드를 선택하세요. 그 원본만 이 브라우저에서 읽어요. 파일을 전송하거나 저장하지 않아요.</p><input id="inspectMail" type="file" accept=".eml,message/rfc822" aria-label="Gmail 테스트 원본"><div id="mailResults" aria-live="polite"></div><p class="hint">원본에 기록된 값만 표시해요. 파일은 변조될 수 있어요. 스팸 분류는 Gmail에서 확인하세요.</p></details>';
  }
  document.addEventListener('change',async e=>{
    if(e.target.id!=='inspectMail'||!e.target.files.length||!report)return;
    const out=document.querySelector('#mailResults');
    try{
      const parsed=gmailReport(await e.target.files[0].slice(0,131076).text(),{...report.config,selector:report.selector});
      out.innerHTML=Object.entries(parsed).map(([k,v])=>'<div class="directCheck"><strong>'+esc(k)+'</strong><span class="'+(['PASS','일치'].includes(v)?'yes':'info')+'">'+esc(v)+'</span></div>').join('');
    }catch(err){out.textContent=err.message}
  });
  function records(){
    if(!report&&home)return probeView()||'<div class="routeNote"><h2>IP가 바뀌어도 같은 메일 주소</h2><p class="hint">수신 서버 이름은 유지하고 DNS의 A 레코드 한 개만 새 IP로 갱신해요. 이 앱은 변경안을 만들고 실제 적용은 소유자가 별도로 승인해요.</p>'+
      '<div class="directCheck"><strong>주소 예시</strong><span>'+esc('me@'+chosen)+'</span></div>'+
      '<div class="directCheck"><strong>수신 서버</strong><span>'+esc('mail.'+chosen)+'</span></div>'+
      '<p class="hint">기존 도메인과 새 하위 도메인을 둘 다 인증하세요. 집 공유기의 25번 포트는 수신기까지 연결돼야 해요. 이전 IP로 향하는 메일이 생길 수 있어 중요한 메일은 시험 주소로 받지 마세요.</p></div>';
    if(!report)return probeView()||'<div class="directPlaceholder"><span class="letterMark">＠</span><h2>IP를 몰라도 시작할 수 있어요</h2><p>IP를 비워 두고 회선을 검사하면 선택한 서버가 알려주는 IPv4 주소와 역방향 DNS를 확인해요. IPv6로 검사하려면 이 기기에 할당된 공인 IPv6를 입력하세요.</p></div>';
    const status=(name,description,r)=>'<div class="directCheck"><strong>'+esc(name)+'</strong><span class="'+(r?.state==='ok'?'yes':'info')+'">'+esc(r?.hint||description)+'</span></div>';
    return probeView()+'<div class="lineHeading"><h2>DNS 확인</h2><span class="state '+(report.dnsReady?'good':'')+'">'+(report.checks?report.checks.filter(r=>r.state==='ok').length+' / '+report.checks.length:'준비됨')+'</span></div>'+
      (report.checks||[]).map(r=>status(r.name,'',r)).join('')+
      '<details class="helpLine" '+(report.dnsReady?'':'open')+'><summary>등록할 값 보기</summary><p class="hint">A 또는 AAAA 레코드는 DNS 전용으로 등록하세요. 기존 SPF가 있으면 같은 레코드에 병합하고 기존 DMARC 정책을 유지하세요. 수신용 MX는 변경하지 않아요.</p>'+
      report.rr.map(r=>cRow(r.type+'  ·  '+r.name,r.value)).join('')+(report.confirmed?cRow('검증된 역방향 이름 · 변경 불필요',report.confirmed):cRow('PTR  ·  통신사에 요청',report.ptr.name+' → '+report.ptr.value))+
      (update?'<details open><summary>다음 주소로 변경 · RFC 2136</summary><p class="hint">이전 주소가 맞을 때만 사용할 수 있는 변경안이에요. 아직 DNS에 적용하지 않았어요.</p>'+cRow('DNS 관리자 검토용',update)+'</details>':'')+
      (report.zone?'<details><summary>누락된 레코드만 복사</summary>'+cRow('추가 전 기존 DNS와 비교하세요.',report.zone)+'</details>':'')+'</details>'+
      '<div class="actions">'+action('check','DNS 다시 확인')+'</div>'+
      (home&&report.dnsReady&&!enabled?'<label class="confirmLine"><input id="approvedLine" type="checkbox"> 이 유동 IP에서 통신사가 직접 메일 서버 운영과 TCP 25 송수신을 허용해요.</label>'+
       '<label class="confirmLine"><input id="homeOwn" type="checkbox"> '+esc(ip)+'는 지금 이 회선에만 할당된 공인 주소예요.</label>'+
       '<label class="routeSelect">발송 허용 기간<select id="homeHours"><option value="1">1시간</option><option value="6">6시간</option><option value="24">24시간</option></select></label>'+
       '<p class="hint">승인하면 보류된 메일도 다시 시도해요. 주소가 바뀌거나 시간이 지나면 확인이 필요해요.</p>'+action('enable','확인한 주소에서만 발송 켜기','btn'):'')+
      (!home&&report.dnsReady&&!enabled?'<label class="confirmLine"><input id="approvedLine" type="checkbox"> 내 통신사가 이 고정 IP에서 직접 메일을 보내는 것을 허용합니다.</label>'+action('enable','이 기기에서 발송 켜기','btn'):'')+
      (!home&&enabled?'<p class="callout">직접 발송이 켜져 있어요. 보낼 때마다 DNS를 다시 확인해요. 끄면 대기 중인 발송이 취소돼요. 이미 전송 중인 메일은 취소할 수 없어요.</p><div class="actions">'+btn('compose','메일 쓰기','write')+action('disable','발송 끄기')+'</div>':'')+
      evidence()+'<p class="hint routeNote">현재 수신 MX · '+esc(report.inbound?.join(', ')||'미확인')+'<br>직접 수신하려면 별도로 수신 서버가 작동해야 해요.</p>';
  }
  let linkAddress='',renewing=false,linkError='';
  function credentialControls(me,address,active){
    if(me.cloud?.spfMailbox!==address||me.smtpOnly)return '';
    if(active)return me.cloud.spfKind==='zone'?'<p class="hint">기존 토큰은 이 도메인의 모든 DNS를 바꿀 수 있어요. 제한형 Worker로 전환하려면 개별 발송을 끄고 selfhost/gate/README.md를 확인하세요.</p>':'';
    if(me.cloud.spfKind==='gate')return '<p class="hint">이 기기에는 서명 키만 있어요. 별도 Worker가 임시 A 레코드 한 건을 관리합니다.</p>';
    if(me.cloud.spfKind!=='zone')return '<p class="hint">DNS 쓰기 권한 없이 DKIM으로 시작할 수 있어요. 임시 SPF를 쓰려면 설치 폴더의 selfhost/gate/README.md를 따라 제한형 Worker를 연결하세요.</p>';
    if(linkAddress!==address)return '<button type="button" class="quiet" data-dns-link="'+esc(address)+'" '+(pending?'disabled':'')+'>DNS 토큰 관리</button>';
    return '<div class="form"><p class="hint">'+esc(address)+' · '+(renewing?'저장된 토큰을 교체합니다.':'이 기기의 보호 저장소에 토큰을 암호화합니다.')+
      ' Cloudflare 사용자 API 토큰은 '+esc(chosen)+' 한 곳의 DNS 편집으로 제한하세요. 토큰은 이 도메인의 모든 DNS 기록을 변경할 수 있어요.</p>'+
      '<label>Cloudflare DNS 토큰<input id="dnsCredential" type="password" maxlength="250" autocomplete="off" autocapitalize="none" spellcheck="false" '+(pending?'disabled':'')+'></label>'+
      '<p class="hint">연결할 때는 수신 설정과 SPF를 읽어서 확인해요. 발송은 따로 선택하고 편지마다 확인해야 해요.</p>'+
      (linkError?'<p role="alert" class="errorbox">'+esc(linkError)+'</p>':'')+
      '<div class="actions"><button type="button" class="btn" data-save-dns="'+esc(address)+'" '+(pending?'disabled':'')+'>'+(pending?'권한 확인 중…':renewing?'토큰 교체 후 암호화 저장':'토큰 암호화 저장')+'</button>'+
      '<button type="button" class="quiet" data-close-dns '+(pending?'disabled':'')+'>닫기</button></div></div>';
  }
  async function manageCredential(button){
    if(pending||location.hash!=='#direct')return;
    const me=user(),address=button.dataset.dnsLink||button.dataset.saveDns;
    if(button.hasAttribute('data-close-dns')){linkAddress=linkError='';paint();return}
    if(!me.protected||me.travel||me.smtpOnly||address!==me.cloud?.spfMailbox||!address?.endsWith('@'+chosen))return;
    if(button.dataset.dnsLink){
      try{
        pending='checking';
        const status=await api('direct/manual-status',{address,domain:chosen});
        if(status.mode||location.hash!=='#direct'||!address.endsWith('@'+chosen))return;
        linkAddress=address;renewing=status.spfAvailable===true;linkError='';
        me.cloud.spfStored=renewing;
      }catch(e){toast(e.message)}
      finally{pending='';if(location.hash==='#direct')paint()}
      return;
    }
    const field=document.getElementById('dnsCredential');
    if(!field||address!==linkAddress)return;
    let token=field.value.trim();field.value='';
    if(!/^[A-Za-z0-9_-]{20,250}$/.test(token)){linkError='토큰 형식을 확인해 주세요.';paint();return}
    pending='dns-link';linkError='';paint();
    try{
      const result=await api('local/spf-link',{address,token,approved:true,replace:renewing});
      if(result.connected&&result.address===address){
        me.cloud.spfStored=true;
        linkAddress='';toast('DNS 토큰을 암호화했어요. 임시 SPF 연결을 선택하세요.');
      }
    }catch(e){linkError=e.status===409?e.message:'DNS 연결에 실패했어요. 다시 확인하세요.'}
    finally{token='';pending='';if(location.hash==='#direct')paint()}
  }
  document.addEventListener('click',e=>{
    const b=e.target.closest('[data-dns-link],[data-save-dns],[data-close-dns]');
    if(b&&e.isTrusted){e.preventDefault();manageCredential(b)}
  });
  window.addEventListener('hashchange',()=>{linkAddress=linkError=''});
  function individual(me){
    const addresses=me.addresses?.filter(a=>a.endsWith('@'+chosen))||[];
    if(!me.protected||me.travel||!addresses.length||enabled)return '';
    return '<section class="box"><h2>고정 IP 없이 보내기</h2>'+
      '<p class="hint">직접 발송이 허용된 회선에서 사용하세요. 보낼 때마다 현재 IPv4, 역방향 DNS와 서명을 확인해요. 확인에 실패하면 멈추고 자동으로 다시 보내지 않아요.</p>'+
      addresses.map(address=>{
        const active=me.manualSenders?.find(x=>x.address===address);
        const spf=!me.smtpOnly&&me.cloud?.spfMailbox===address&&me.cloud.spfStored===true;
        const item=(mode,text)=>'<button type="button" class="'+(mode===(spf?'spf':'dkim')?'btn':'quiet')+'" data-individual="'+mode+'" data-mailbox="'+esc(address)+'" '+(pending?'disabled':'')+'>'+text+'</button>';
        const label=active?(active.mode==='spf'?'DKIM + 임시 SPF':'DKIM · SPF 경고 가능'):spf?(me.cloud.spfKind==='gate'?'제한형 SPF 연결됨':'기존 도메인 전체 DNS 권한'):'';
        return '<div class="lineHeading"><strong>'+esc(address)+'</strong>'+(label?'<span class="state good">'+label+'</span>':'')+'</div><div class="actions">'+
         (active?btn('compose','메일 쓰기','write')+item('off','개별 발송 끄기'):(spf?item('spf','임시 SPF 연결'):'')+item('dkim','DKIM으로 보내기 설정'))+
         '</div>'+credentialControls(me,address,active);
      }).join('')+'<p class="hint">DKIM만 쓰면 SPF 경고가 뜰 수 있어요. 임시 SPF에는 별도로 Cloudflare DNS 설정과 반송 주소 준비가 필요해요.</p></section>';
  }
  async function configureIndividual(button){
    if(pending||location.hash!=='#direct')return;
    const {mailbox:address,individual:mode}=button.dataset,domain=chosen;
    const off=mode==='off',spf=mode==='spf';
    if(!window.confirm(address+'\\n'+(off?'대기 중인 개별 발송도 중지할까요? 이미 시작한 전송은 취소되지 않을 수 있어요.':
      '앞으로 직접 확인한 편지만 한 번씩 보내도록 설정할까요? 지금 전송되는 메일은 없어요.\\n'+(spf?'발송마다 임시 반송 주소와 현재 공인 IP를 DNS에 공개한 뒤 삭제합니다.':'이 기기에서 DKIM으로 서명해요. SPF 경고가 뜨거나 상대가 거절할 수 있어요.'))))return;
    pending='individual';paint();
    try{
      await api('direct/manual-'+(off?'disable':'enable'),{address,domain,mode,approved:true,perMessage:true});
      await refresh();toast(off?'개별 발송을 껐어요.':'메일 쓰기에서 보낼 수 있어요.');
    }catch(e){toast(e.message)}
    finally{pending='';if(location.hash==='#direct')paint()}
  }
  document.addEventListener('click',e=>{
    const a=e.target.closest('[data-individual]');
    if(a&&e.isTrusted){e.preventDefault();configureIndividual(a)}
  });
  function view(){
    const me=user(),header=crumb('직접 발송')+title('이 컴퓨터에서 보내기','내 도메인으로 서명하고 상대 메일 서버에 직접 전달해요.',me.localDirect?btn('native','직접 송수신',null,'quiet'):'');
    if(!me.localDirect)return header+'<section class="box">로컬 버전에서 브리지 발송을 사용하지 않을 때 열 수 있어요.</section>';
    if(!me.domains.length)return header+'<section class="box"><h2>내 도메인을 먼저 연결하세요</h2><p class="hint">DNS 소유권을 확인한 도메인만 발신자로 설정할 수 있어요.</p><div class="actions">'+btn('domains','도메인 연결','plus')+'</div></section>';
    if(!me.domains.includes(chosen))reset(me.domains[0]);
    if(loading)return header+'<div class="box" role="status">기기에 저장된 설정을 확인하고 있어요…</div>';
    return header+individual(me)+'<div class="grid2 directGrid"><section class="box"><div class="lineHeading"><h2>서버용 발송 회선</h2><span class="state '+(enabled?'good':'')+'">'+(enabled?'발송 켜짐':'설정 중')+'</span></div>'+
      '<form class="form" id="directForm"><label>내 도메인<select name="domain" '+(pending?'disabled':'')+'>'+me.domains.map(d=>'<option '+(chosen===d?'selected':'')+'>'+esc(d)+'</option>').join('')+'</select></label>'+
      '<label>회선 방식<select name="profile" '+(configured||pending?'disabled':'')+'><option value="fixed" '+(!home?'selected':'')+'>고정 공인 IP</option><option value="home" '+(home?'selected':'')+'>유동 공인 IPv4 · 시험용</option></select></label>'+
      (home&&!hasParent()?'<p class="callout">기존 주소는 유지해요. 먼저 사용하지 않는 하위 도메인(예: '+esc('home.'+chosen)+')을 따로 인증하세요.</p>'+btn('domains','하위 도메인 인증하기',null,'quiet'):'')+
      '<label>메일 호스트<input autocomplete="off" name="host" value="'+esc(host)+'" '+(home||enabled||pending?'readonly':'')+' required></label>'+
      '<label>'+(home?'공유기에 할당된 현재 공인 IPv4':'회선의 고정 공인 IPv4 또는 IPv6')+'<input name="ip" autocomplete="off" spellcheck="false" value="'+esc(ip)+'" placeholder="모르면 비워 두고 회선부터 검사하세요" '+(enabled||pending?'readonly':'')+' required></label>'+
      '<label>회선 검사 대상<select name="receiver" '+(pending?'disabled':'')+'><option value="">수신처 한 곳 선택</option>'+destinations.map(d=>'<option value="'+d+'" '+(receiver===d?'selected':'')+'>'+d+'</option>').join('')+'</select></label>'+
      '<p class="hint">검사를 누르면 선택한 서버 한 곳의 25번 포트에 연결하고 DNS를 조회해요. 상대에게 호스트명과 IP가 보이며 메일은 보내지 않아요.</p>'+
      '<div>'+action('probe','발송 회선 검사')+'</div>'+
      (configured&&!report?action('check','저장한 DNS 설정 확인'):'')+
      (enabled?'':'<button class="btn" type="submit" '+(pending||home&&!hasParent()?'disabled':'')+'>키 만들고 DNS 확인</button>')+'</form>'+
      (enabled&&home?'<p class="hint">현재 주소 발송 기한 · '+esc(new Date(until).toLocaleString('ko-KR'))+'</p><div class="actions">'+action('pause','보류하고 IP 변경')+action('disable','끄고 발송 취소')+'</div>':'')+
      (enabled&&!home&&!report?'<div class="actions">'+action('disable','발송 끄기')+'</div>':'')+
      '<div aria-live="polite">'+(error?'<p class="errorbox">'+esc(error)+'</p>':'')+(pending&&pending!=='probe'?'<p class="callout">설정 확인 중…</p>':'')+'</div>'+support()+'</section>'+
      '<section class="box" aria-live="polite">'+records()+'</section></div>';
  }
  async function act(task){
    if(pending)return;
    if(task==='probe'&&!destinations.includes(receiver)){toast('회선 검사 대상 한 곳을 선택하세요.');return}
    if(task==='enable'&&!document.querySelector('#approvedLine')?.checked){toast('통신사의 직접 발송 허용 여부를 확인하세요.');return}
    if(task==='enable'&&home&&!document.querySelector('#homeOwn')?.checked){toast('공유기의 현재 공인 IP와 단독 사용 여부를 확인하세요.');return}
    if(task==='pause'&&!window.confirm('전송 대기 중인 편지를 보존하고 유동 IP 발송을 중지할까요?'))return;
    if(task==='disable'&&!window.confirm('대기 중인 직접 발송도 중지할까요?'))return;
    ++changed;pending=task;error='';
    if(task==='probe')probe=null;
    const data={domain:chosen,ip,host,profile:home?'home':'fixed'};
    if(home&&task==='probe'&&ip.includes(':')){pending='';toast('유동 회선은 IPv4 전용이에요.');return}
    if(task==='enable'&&home)Object.assign(data,{dedicated:true,authorized25:true,confirmIP:ip,hours:Number(document.getElementById('homeHours').value)});
    paint();
    try{
      if(task==='probe'){
        probe=await api('direct/probe',{...data,receiver,consent:true,checkPtr:true,family:ip.includes(':')?6:4});
        if(!ip&&probe.state==='connected'&&probe.observed&&!enabled){ip=probe.observed;report=null}
      }else if(task==='pause'){
        await api('direct/home-pause',{...data,approved:true});enabled=false;report=probe=null;until=0;await refresh();
      }else if(task==='disable'){
        await api('direct/disable',data);enabled=false;await refresh();
      }else{
        if(task==='plan'){
          report=await api('direct/plan',data);configured=true;update=report.updateRequest||'';
        }
        report=await api('direct/'+(task==='enable'?'enable':'check'),{...data,approved:task==='enable'});
        ip=report.config.ip;enabled=report.enabled;until=report.until||0;if(enabled)update='';
        if(task==='enable')await refresh();
      }
    }catch(e){error=e.message}
    finally{pending='';if(location.hash==='#direct')paint()}
  }
  document.addEventListener('submit',e=>{if(e.target.id==='directForm'){e.preventDefault();act('plan')}});
  document.addEventListener('click',e=>{const a=e.target.closest('[data-direct]');if(a){e.preventDefault();act(a.dataset.direct)}});
  document.addEventListener('change',e=>{
    if(e.target.form?.id!=='directForm')return;
    if(e.target.name==='receiver'){
      receiver=destinations.includes(e.target.value)?e.target.value:'';
      probe=null;error='';paint();return;
    }
    if(e.target.name==='domain'){reset(e.target.value);paint()}
    else if(e.target.name==='profile'&&!configured){
      home=e.target.value==='home';host='mail.'+chosen;report=probe=null;error=update='';++changed;paint();
    }else if(!enabled){
      const data=new FormData(e.target.form);
      probe=null;update='';ip=String(data.get('ip')).trim();host=String(data.get('host')).trim().toLowerCase();++changed;
      if(report&&(ip!==report.config.ip||host!==report.config.host))report=null;
      const side=document.querySelector('.directGrid > section:last-child');if(side)side.innerHTML=records();
      const help=document.querySelector('.directGrid > section:first-child > .helpLine');if(help)help.outerHTML=support();
    }
  });
  return view;
}
