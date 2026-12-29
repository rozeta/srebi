import {backupPanel} from './backup-ui.js';
import {recordPart} from './maintenance.js';
import {backup,restore} from './vault.js';
import {fileBytes} from './attachments.js';
export function askPass(title,repeat=false){
 return new Promise((ok,no)=>{
  const modal=document.createElement('dialog');modal.className='guardDialog';
  modal.innerHTML='<form class="guardForm"><h2></h2><p class="hint">12자 이상의 긴 암호를 입력하세요. 잊어버린 암호는 복구할 수 없어요.</p><label>암호<input type="password" autocomplete="'+(repeat?'new-password':'current-password')+'" required minlength="12" maxlength="256"></label>'+(repeat?'<label>암호 다시 입력<input type="password" autocomplete="new-password" required minlength="12" maxlength="256"></label>':'')+'<p class="errorbox" hidden>두 암호가 달라요.</p><div class="actions"><button class="quiet" type="button">취소</button><button class="btn" type="submit">확인</button></div></form>';
  modal.querySelector('h2').textContent=title;document.body.append(modal);
  modal.querySelector('button').onclick=()=>modal.close();
  modal.onclose=()=>{modal.remove();no(Error('취소했어요.'))};
  modal.querySelector('form').onsubmit=e=>{
   e.preventDefault();e.stopPropagation();
   const [a,b]=modal.querySelectorAll('input');
   if(b&&a.value!==b.value){modal.querySelector('.errorbox').hidden=false;return}
   ok(a.value);a.value='';if(b)b.value='';modal.close();
  };modal.showModal();
 });
}
function capacity(db,copy,travel,s){
 const box=(s,backup)=>{
  const mib=1048576,mb=n=>(n/mib).toLocaleString('ko',{maximumFractionDigits:2})+' MiB';
  const hint=backup?'이 컴퓨터의 암호화 복구 사본 · '+s.count+'통':'브라우저 저장소 · 중복 첨부 '+mb(s.saved)+' 절약';
  return '<form class="capacityForm" id="'+(backup?'recoveryLimit':'personalLimit')+'"><div><strong>'+(backup?'복구 사본':'개인 메일함')+'</strong><p>'+mb(s.used)+' 사용 / '+(s.limit?mb(s.limit):'기기 한도')+'</p><small>'+hint+'</small></div>'+
   '<label>한도 (MiB)<input type="number" required step="1" min="'+(backup?1:0)+'" max="1000000" name="mib" value="'+s.limit/mib+'"></label><button type="submit" class="quiet">적용</button></form>';
 };
 return !db?.usage?'':'<details class="backup capacity"><summary>저장 공간과 용량 설정</summary>'+box(db.usage,false)+(copy?box(copy,true):'')+
  '<p class="hint">개인 메일함에 0을 입력하면 브라우저가 허용하는 만큼 사용해요. 두 저장소는 파일을 각각 한 번씩 보관해요. 표시된 용량은 암호화된 데이터 기준이며 실제 디스크 사용량과 차이가 있어요. 한도에 도달하면 새 저장을 보류하고 기존 메일은 유지해요. '+(travel?'수신 대기분은 내 서버에 남습니다.':s?.enabled?'Cloudflare의 새 수신 대기분은 최대 '+(s.offlineDays===30?30:7)+'일 후 만료돼요.':'')+'</p></details>';
}
export function settings(db,me,copyWarning){
 const s=me.cloud,latest=s?.checked?new Date(s.checked).toLocaleTimeString('ko'):'첫 확인 대기';
 const notice=db?.previous==='waiting'?'<p class="callout">이전 메일함 연결을 기다리며 새 편지를 받고 있어요. 다른 Srebi 창을 닫으면 이전 편지와 초안을 자동으로 합쳐요. 이전 저장소에는 새 잠금 암호가 적용되지 않아요. 사이트 데이터를 지우지 마세요.</p>':db?.previous==='locked'?'<button class="quiet" data-act="merge-previous">이전 메일함 암호로 합치기</button>':db?.previous==='error'?'<p class="errorbox">이전 메일함을 열지 못했어요. 다른 창을 닫고 새로고침하세요. 기존 데이터는 삭제하지 않았어요.</p>':'';
 const disk=copyWarning||s?.disk?.hold?'<p class="errorbox">복구 사본을 저장할 수 없어요. 디스크 여유 공간과 저장소를 확인하세요.</p>':s?.disk?.low?'<p class="callout">디스크 여유 공간이 512MB 미만이에요. 64MB 미만이 되면 새 메일 가져오기를 보류해요.</p>':'';
 return disk+notice+'<div class="syncInfo"><span>'+(db?(db.password?'암호 잠금 사용 중':'이 브라우저에서 자동 열림'):'저장소 여는 중')+'</span>'+
 (s?.enabled?'<span>'+(s.errors?'수신 재시도 대기':'자동 수신 · '+latest)+(s.screened?' · 일반 발신자 허용':' · 지정 발신자만')+' · 최대 '+(s.offlineDays===30?30:7)+'일 보관</span>':'')+
 (s?.enabled?'<span>'+(s.scanner?'첨부 검사 · TXT, PNG, JPG, PDF, DOCX, XLSX':'첨부 검사기 없음 · 수신 첨부 차단')+'</span>':'')+
 (db?.password?'<button class="quiet" data-act="lock">지금 잠금</button>':'')+
 '</div>'+backupPanel(me)+capacity(db,s?.recovery,me.travel,s)+'<details class="backup"><summary>암호 설정과 백업·복원</summary><p class="hint">메일함을 이 브라우저에서 암호화해요. 별도 암호는 현재 브라우저 메일함에만 적용돼요. 설정하면 새로 열 때와 10분간 활동이 없을 때 잠겨요. 아래 수동 백업에는 읽음·별표 같은 표시와 개인키가 포함되지 않아요. 자동 백업을 켜면 표시 설정도 암호화해 저장해요. '+(me.travel?'새로 받은 편지의 복구 사본은 내 서버에서 암호화해요. 초안과 보낸 편지는 여기서 별도로 백업하세요.':'로컬 앱은 편지와 초안의 복구 사본도 이 컴퓨터에 별도로 암호화해요. 메일함 암호와 별개로 운영체제 계정에서 복구할 수 있어요.')+'</p><div class="actions"><button class="quiet" data-act="protect">'+(db?.password?'암호 변경':'잠금 암호 설정')+'</button><button class="quiet" data-act="backup">암호화 백업</button><label class="quiet">파일에서 복원<input type="file" id="restore" accept="application/json" hidden></label></div></details>';
}
export function backupParts(records){
 const groups=[];let group=[],size=0;
 for(const m of records){
  const weight=new TextEncoder().encode(JSON.stringify({...m,attachments:[]})).length+
   (m.attachments||[]).reduce((n,f)=>n+4*Math.ceil(fileBytes(f)/3)+2048,0)+4;
  if(group.length&&(size+weight>42000000||group.length>=50000)){groups.push(group);size=0;group=[]}
  group.push(m);size+=weight;
 }
 if(group.length||!groups.length)groups.push(group);
 return groups;
}
export async function download(records,expand){
 const password=await askPass('백업 파일 암호 설정',true),groups=backupParts(records);
 const session=crypto.randomUUID();
 const name='srebi-'+new Date().toISOString().replace(/[^0-9]/g,'').slice(0,14);
 async function part(i){
  const rows=[];
  for(const m of groups[i])rows.push(await expand(m));
  const archive=await backup(rows,password);
  const checked=await restore(archive,password);
  if(JSON.stringify(checked)!==JSON.stringify(rows))throw Error('백업 대조에 실패했어요.');
  const blob=new Blob([JSON.stringify(archive)],{type:'application/json'});
  const u=URL.createObjectURL(blob);
  const a=document.createElement('a');a.href=u;a.download=name+'-'+(i+1)+'-of-'+groups.length+'.encrypted.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),10000);
  await recordPart(blob,session,i,groups.length);
 }
 if(groups.length===1)return part(0);
 const modal=document.createElement('dialog');modal.className='guardDialog';
 modal.innerHTML='<div class="guardForm"><h2>나눠서 백업하기</h2><p>번호별로 모두 내려받으세요. 복원할 때는 같은 암호로 각 파일을 차례로 여세요.</p><div class="actions"></div><p role="status"></p><button class="quiet">닫기</button></div>';
 modal.querySelector('button').onclick=()=>modal.close();
 modal.onclose=()=>modal.remove();
 for(const [i,group] of groups.entries()){
  const button=document.createElement('button');button.className='quiet';
  button.textContent=(i+1)+' / '+groups.length+' · '+group.length+'통';
  button.onclick=async()=>{
   const status=modal.querySelector('[role=status]'),buttons=modal.querySelectorAll('button');
   buttons.forEach(b=>b.disabled=true);status.textContent='백업과 대조 중…';
   try{await part(i);status.textContent=(i+1)+'번 다운로드를 요청했어요.'}
   catch(e){status.textContent=e.message}
   finally{buttons.forEach(b=>b.disabled=false)}
  };
  modal.querySelector('.actions').append(button);
 }
 document.body.append(modal);modal.showModal();
}
export async function upload(file){
 if(!file||file.size>64000000)throw Error('64MB 이하의 암호화 백업을 선택하세요.');
 const data=JSON.parse(await file.text()),password=await askPass('백업 파일 열기');
 try{return await restore(data,password)}catch{throw Error('암호 또는 백업 파일을 확인하세요.')}
}
