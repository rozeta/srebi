import {readBackup} from './rescue.js';
import {valid} from './vault.js';
import {normalizeDomain} from './block.js';

export function backupPanel(me){
 const state=me.cloud?.backup;
 if(me.travel||!me.protected||!state)return '';
 const targets=state.targets||[],folder=targets.some(t=>t.kind==='folder');
 const active=targets.find(t=>!t.paused&&t.kind!=='folder')?.kind;
 const action=(name,label,primary=false)=>'<button type="button" class="'+(primary?'btn':'quiet')+'" data-act="backup-control" data-command="'+name+'">'+label+'</button>';
 const busy=state.busy||state.linking;
 const desc=state.damaged?'기기 보관함을 확인하세요.':state.linking?'Google 로그인 중':state.busy?'검증 중':!state.configured?'연결 전':!state.enabled?'일시 정지':state.waitingForMail?'첫 편지 대기 중':'매일 자동 백업';
 const title={standard:'일반 · Google Drive',drive:'독립 · 개인용 Drive',folder:'독립 · 지정 폴더'};
 const rows=targets.map(t=>'<p><strong>'+title[t.kind]+'</strong>　'+
  (t.paused?'중지됨 · ':'')+(t.last?new Date(t.last).toLocaleString('ko')+' · '+Number(t.count)+'통 · 첨부 '+Number(t.attachments)+'개 · '+Number(t.versions)+'개 버전':'첫 백업 대기')+
  (t.last&&!t.settings?' · 표시 설정 없음':'')+(!t.paused&&t.failed?' · 최근 백업 실패':'')+(t.cleanup?' · 만료본 정리 보류':'')+'</p>').join('');
 const key=/^recovery-[a-f0-9]{12}\.srebi-key$/.test(state.autoKey)?'<p><strong>복구 코드 파일</strong>　홈 폴더의 Srebi-Recovery-Key/'+state.autoKey+'을 별도 USB에 보관하세요.</p>':'';
 return '<details class="backup autoBackup"><summary>자동 백업과 재해 복구 · '+desc+'</summary>'+rows+key+
 (state.enabled&&state.waitingForMail?'<p>아직 백업할 편지가 없어요. 앱이 켜져 있으면 15분마다 확인하고 첫 편지가 생기면 백업해요.</p>':'')+
 '<div class="actions">'+action('refresh','상태 확인')+
 (busy||!targets.some(t=>!t.paused)?'':state.enabled?action('pause','일시 정지')+action('now','지금 백업'):action('resume','자동 백업 재개'))+'</div>'+
 (busy||state.damaged?'':'<div class="backupModes"><section><strong>일반 모드</strong>'+
 '<p>Google 로그인 후 내 Drive에 암호화해 저장해요. 계정 주소와 앱에서 만든 파일 또는 직접 허용한 파일에만 접근해요. Gmail은 읽지 않아요.</p>'+
 (state.standardReady?'<div class="actions">'+(state.linked?(active==='standard'?'':action('use-standard','일반 모드로 전환'))+action('connect-standard','다시 로그인'):action('connect-standard','Google 계정으로 연결',true))+'</div>':'<p>일반 모드에는 공식 설치 파일이 필요해요. Mac에서 소스로 실행 중이면 INSTALL.md의 Mac 설정을 확인하세요. 폴더 백업은 바로 시작할 수 있어요.</p>')+
 (state.linked?action('disconnect-standard','일반 모드 연결 해제'):'')+'</section>'+
 '<section><strong>독립 모드</strong><p>내 폴더에 직접 보관해요. 개인용 Google 앱이나 USB를 쓰려면 BACKUP.md를 참고하세요.</p><div class="actions">'+
 (!folder?action('add-folder','홈 폴더에 백업 시작'):active?action('folder-only','폴더만 사용'):'')+
 (state.personal?(active!=='drive'?action('use-drive','개인용 Drive로 전환'):'')+action('disconnect-drive','개인용 연결 해제'):'')+'</div></section></div>')+
 '<p class="hint">앱을 실행하면 하루 한 번 편지, 첨부와 최근 표시를 암호화해요. Drive는 한 모드만 사용하며 지정 폴더는 유지해요. 새 백업을 검증한 뒤 30일이 지난 관리 대상만 정리해요. Drive에서는 휴지통으로 옮겨요.</p>'+
 '<strong>복구</strong><p>복구 코드는 Drive와 별도로 보관하세요. 새 기기, 연결 해제 후 또는 32 MiB를 초과하는 백업에는 코드가 필요해요. 받은 편지는 격리하며 발신 권한과 개인키는 복원하지 않아요.</p><div class="actions">'+
 (state.standardReady&&!busy?action('recover-standard','Google에서 최신 백업 열기'):'')+
 '<label class="quiet">자동 백업에서 복원<input type="file" id="restore-auto" accept=".srebi" hidden></label>'+
 '<a class="quiet" href="/downloads/srebi-recovery.zip" download>독립 복구 도구 저장</a></div></details>';
}
function keyDialog(){
 return new Promise((ok,no)=>{
  const d=document.createElement('dialog');d.className='guardDialog';
  d.innerHTML='<form class="guardForm"><h2>복구 코드 확인</h2><p>Google 비밀번호는 입력하지 마세요. 코드 파일과 직접 입력 중 하나만 사용하세요.</p><label>코드 파일<input type="file" accept=".srebi-key,.txt"></label><label>또는 64자리 복구 코드<input type="password" maxlength="128" autocomplete="off"></label><div class="actions"><button class="quiet" type="button">취소</button><button type="submit" class="btn">백업 검증</button></div></form>';
  document.body.append(d);d.querySelector('button').onclick=()=>d.close();
  d.onclose=()=>{d.remove();no(Error('복원을 취소했어요.'))};
  d.querySelector('form').onsubmit=async e=>{
   e.stopPropagation();e.preventDefault();if(!e.isTrusted)return;
   const [file,field]=d.querySelectorAll('input'),f=file.files[0];
   if(!!f===!!field.value||f?.size>256){no(Error('코드 파일 또는 64자리 코드를 확인하세요.'));d.close();return}
   try{ok(f?await f.text():field.value)}catch{no(Error('코드 파일을 확인하세요.'))}finally{field.value='';d.close()}
  };
  d.showModal();
 });
}
export async function restoreBackup(file,store){
 if(!file)return;
 const code=await keyDialog();
 let info;
 try{info=await readBackup(file,code,m=>{if(!valid(m))throw Error()})}
 catch{throw Error('복구 코드와 파일을 확인하세요. 메일함은 변경하지 않았어요.')}
 return mergeBackup(info,store,visit=>readBackup(file,code,visit));
}
export function restoreVerified({info,letters},store){
 if(!Array.isArray(letters)||letters.length!==info?.count||!letters.every(m=>valid(m)))throw Error('백업을 확인하세요.');
 return mergeBackup(info,store,async visit=>{for(const m of letters)await visit(m)});
}
function confirmMerge(info){
 return new Promise(resolve=>{
  const d=document.createElement('dialog');d.className='guardDialog';
  d.innerHTML='<div class="guardForm"><h2>백업 검증 완료</h2><p></p><p>기존 편지는 그대로 두고 없는 편지만 추가해요. 복원한 받은 편지는 격리함에 들어가요.</p><div class="actions"><button type="button" class="quiet" autofocus>닫기</button><button type="button" class="btn">없는 편지만 복원</button></div></div>';
  d.querySelector('p').textContent=new Date(info.created).toLocaleString('ko')+' · 편지 '+info.count+'통 · 첨부 '+info.attachments+'개';
  const [cancel,ok]=d.querySelectorAll('button');
  cancel.onclick=()=>d.close();ok.onclick=e=>{if(e.isTrusted)d.close('restore')};
  d.onclose=()=>{d.remove();resolve(d.returnValue==='restore')};
  document.body.append(d);d.showModal();
 });
}
async function mergeBackup(info,store,each){
 if(store.locked||!await confirmMerge(info)||store.locked)return;
 const existing=new Set((await store.all(true)).map(m=>m.id)),added=new Set();
 await each(async m=>{
  if(store.locked)throw Error('메일함이 잠겼어요.');
  if(existing.has(m.id))return;
  if(['inbox','quarantine'].includes(m.folder)){
   m.folder='quarantine';m.flags=['복원한 편지 · 인증 확인 필요'];
  }
  m.authentication='unverified';m.imported=true;m.restored=true;
  await store.merge([m]);added.add(m.id);
 });
 const p=info.prefs;
 if(!added.size||!p||store.locked||!confirm('추가한 편지의 표시, 도메인 차단 목록과 발송 취소 시간도 적용할까요? 기존 차단 목록은 유지해요.'))return;
 const changes=[];
 for(const k of ['read','starred','archived'])for(const id of p[k])if(added.has(id))changes.push({id,field:k,value:true});
 for(const [id,value] of p.snoozed)if(added.has(id))changes.push({id,field:'snoozed',value});
 if(changes.length)await store.marks('batch',changes);
 for(const d of p.blocked)if(normalizeDomain(d)===d)await store.marks('blocked',d,true);
 if(p.delay)localStorage.setItem('srebi-delay',String(p.delay));
}
