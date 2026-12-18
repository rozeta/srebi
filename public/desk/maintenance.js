// Store only checksums of encrypted files in this browser. Do not upload them.
const key='srebi.backup.v1',day=86400000;
const hash=async blob=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await blob.arrayBuffer())),b=>b.toString(16).padStart(2,'0')).join('');
export function backupState(){
 try{return JSON.parse(localStorage.getItem(key))||{}}catch{return {}}
}
export async function recordPart(blob,session,index,total){
 const digest=await hash(blob);
 const state=backupState();
 const parts=state.session===session?state.parts:{};
 parts[index]={size:blob.size,digest};
 localStorage.setItem(key,JSON.stringify({session,parts,total,requested:Date.now()}));
}
export async function verifyFiles(files){
 const state=backupState(),expected=Object.values(state.parts||{});
 if(!state.total||files.length!==state.total||expected.length!==state.total)throw Error('최근 백업을 모두 내려받고 전체 파일을 함께 선택해 주세요.');
 for(const file of files){
  if(file.size>96000000||!expected.some(p=>p.size===file.size))throw Error('백업 파일 크기가 달라요.');
  const digest=await hash(file);
  const i=expected.findIndex(p=>p.size===file.size&&p.digest===digest);
  if(i<0)throw Error('최근에 만든 백업과 일치하지 않아요. 다른 파일이나 손상 여부를 확인하세요.');
  expected.splice(i,1);
 }
 const current=backupState();
 if(current.session!==state.session||current.requested!==state.requested)throw Error('백업이 변경됐어요. 다시 확인해 주세요.');
 localStorage.setItem(key,JSON.stringify({...state,verified:Date.now()}));
}
export function warning(s,now=Date.now()){
 const m=s?.maintenance;
 if(!m)return '';
 if(m.cleanup)return '임시 SPF 정리 대기 건을 확인하세요.';
 if(s.recovery?.limit&&s.recovery.used>=s.recovery.limit*.9)return '복구 사본 저장 공간을 90% 이상 사용했어요.';
 if(['expired','invalid','soon'].includes(m.certificate?.state))return '직접 수신용 TLS 인증서를 확인하세요.';
 if(m.mailboxes.some(a=>a.report&&Object.values(a.report).some(v=>!['ok','no-key'].includes(v))))return '메일 점검에서 DNS 경고를 확인하세요.';
 if(m.mailboxes.some(a=>a.enabled&&(!a.report||now-a.checked>day*2)))return 'DNS 점검 결과를 확인할 수 없어요.';
 return '';
}
const labels={ok:'확인',missing:'없음',unknown:'조회 불가',review:'설정 확인','no-key':'기기 키 없음'};
export function maintenancePanel(s,esc){
 const m=s?.maintenance;
 if(!m)return '';
 const b=backupState(),cert=m.certificate;
 const stamp=ts=>ts?esc(new Date(ts).toLocaleString('ko-KR')):'기록 없음';
 const certText=({off:'로컬 SMTP 인증서 미설정 · Cloudflare 수신에는 불필요',expired:'만료됨',invalid:'기간·파일·호스트 확인 필요',soon:'갱신 준비',ok:'기간과 호스트 확인'})[cert.state];
 const backupText=!b.verified?'저장 파일 대조 전':Date.now()-b.requested>=30*day?'30일 이상 경과 · 새 백업 권장':Date.now()-b.requested>=7*day?'7일 이상 경과 · 백업 권장':'저장 파일 대조 완료';
 const status=s.disk?.hold?'저장 중단 수준':s.disk?.low?'512 MiB 미만':'512 MiB 이상';
 const quota=s.recovery?.limit?' · 복구 사본 한도 '+Math.ceil(s.recovery.used/s.recovery.limit*100)+'% 사용':'';
 return '<section class="box tracePanel"><h2>예방 점검</h2><dl class="traceList">'+
  '<div><dt>남은 디스크</dt><dd>'+status+quota+'</dd></div>'+
  '<div><dt>직접 수신 TLS</dt><dd>'+certText+(cert.days>=0?' · 만료까지 '+Number(cert.days)+'일':'')+'</dd></div>'+
  '<div><dt>임시 SPF</dt><dd>15분 이상 정리 대기 '+Number(m.cleanup)+'건</dd></div>'+
  '<div><dt>암호화 백업</dt><dd>'+backupText+' · 생성 '+stamp(b.requested)+' · 대조 '+stamp(b.verified)+'</dd></div></dl>'+
  '<div class="actions"><button class="quiet" data-act="backup">암호화 백업 만들기</button><button class="quiet" data-act="verifyBackup">저장 파일 대조</button></div>'+
  '<p class="hint">이 브라우저에서 최근 만든 백업 전체를 선택하세요. 파일을 보내지 않고 암호화된 바이트만 비교해요. 암호와 실제 복원 가능 여부는 별도로 확인하세요.</p>'+
  m.mailboxes.map(a=>'<h3>'+esc(a.address)+'</h3><p class="hint">'+(a.enabled?'앱 실행 중 하루 한 번':'자동 점검 꺼짐')+' · 최근 조회 '+stamp(a.checked)+'</p>'+
   (a.report?'<p>'+['mx','spf','dkim','dmarc'].map(k=>k.toUpperCase()+' '+(labels[a.report[k]]||'미확인')).join(' · ')+'</p>':'')+
   '<div class="actions">'+['check',a.enabled?'disable':'enable'].map(action=>'<button class="quiet" data-act="maintenance" data-mode="'+action+'" data-address="'+esc(a.address)+'">'+({check:'지금 DNS 점검',enable:'매일 점검 켜기',disable:'매일 점검 끄기'})[action]+'</button>').join('')+'</div>').join('')+
  '<p class="hint">인증한 도메인의 공개 DNS 기본 구성만 확인해요. 메일 전송이나 설정 변경은 없어요. 결과만으로 실제 배달이나 위조 방지를 보장할 수 없어요.</p></section>';
}
