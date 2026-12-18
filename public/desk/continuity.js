import {maintenancePanel,warning} from './maintenance.js';
import {directAuthenticated,peerAuthenticated} from './filter.js';
// Only the signed travel client gets this digest. Use the SMTP fields,
// independent of the local folder, transient scanner state and UI timestamps.
export async function submissionDigest(m){
 const normalize=a=>String(a||'').trim().toLowerCase();
 const ref=/^<[^<>\s]{1,240}>$/.test(m.inReplyTo||'')?m.inReplyTo:'';
 const payload=[normalize(m.from),normalize(m.to),m.subject||'',m.body||'',ref,(m.attachments||[]).map(f=>[f.name,f.data])];
 const bytes=new TextEncoder().encode(JSON.stringify(payload));
 const hash=await crypto.subtle.digest('SHA-256',bytes);
 return Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,'0')).join('');
}
// Shared by the browser and the recovery store. Exclude mutable view state.
export function contentProof(m){
 return JSON.stringify([m.id,m.from,m.to,m.created,m.subject,m.body,m.messageId,m.inReplyTo,m.replyTo,
  m.transport,m.deliveredTo,m.authentication,...(m.publicSender?[true]:[]),...(m.authentication==='dkim-aligned'?[m.fromMailbox,m.ambiguous,m.replyMismatch]:[]),...(m.transport==='peer'?[m.peerPin]:[]),(m.attachments||[]).map(a=>[a.name,a.data])]);
}
export async function fingerprint(m){
 const bytes=new TextEncoder().encode(contentProof(m));
 try{
  const hash=await crypto.subtle.digest('SHA-256',bytes);
  return Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('');
 }finally{bytes.fill(0)}
}
const addr=/^[a-z0-9._+-]+@[a-z0-9.-]+$/i,ref=/^<[^<>\s]{1,240}>$/;
// Pair the participants before using untrusted Message-ID fields. A forged
// subject or a copied id alone must never merge unrelated conversations.
export function conversation(records,letter){
 const parties=m=>m.folder==='inbox'?[m.to,m.fromMailbox]:m.folder==='sent'?[m.from,m.to]:[];
 const valid=m=>!m.imported&&!m.restored&&!m.flags?.length&&
  (m.folder==='sent'||(m.folder==='inbox'&&(m.authentication==='cloudflare-dmarc'||peerAuthenticated(m)||directAuthenticated(m))));
 const pair=parties(letter);
 if(!valid(letter)||pair.length!==2||!pair.every(a=>typeof a==='string'&&addr.test(a)))return [];
 const scope=records.filter(m=>valid(m)&&(letter.transport==='peer'||m.transport==='peer'?letter.transport===m.transport&&letter.peerPin===m.peerPin:true)&&parties(m).every((a,i)=>a?.toLowerCase()===pair[i].toLowerCase()));
 const ids=new Map(),edges=new Map();
 for(const m of scope){
  const msg=m.folder==='sent'?'<'+m.id+'@'+m.from.split('@')[1]+'>':m.messageId;
  if(ref.test(msg))ids.set(msg,ids.has(msg)?null:m.id);
  edges.set(m.id,new Set());
 }
 for(const m of scope){
  const parent=ids.get(m.inReplyTo);
  if(!parent||parent===m.id)continue;
  edges.get(m.id).add(parent);edges.get(parent).add(m.id);
 }
 const seen=new Set([letter.id]);
 for(const id of seen)for(const neighbor of edges.get(id)||[])seen.add(neighbor);
 return scope.filter(m=>seen.has(m.id)).sort((a,b)=>a.created-b.created);
}

export function sendWarnings(m,records,now=Date.now()){
 const reasons=[];
 if(!m.subject?.trim())reasons.push('제목이 비어 있어요.');
 if(!m.attachments?.length&&/첨부|붙임|동봉|\battach(?:ed|ment|ing)?\b/i.test((m.body||'').split(/\n>|\nOn .+ wrote:/)[0]))reasons.push('첨부를 언급했지만 파일이 없어요.');
 const sent=records.filter(r=>r.folder==='sent'&&!r.imported&&r.from===m.from&&r.to?.toLowerCase()===m.to?.toLowerCase());
 if(!sent.some(r=>r.state==='accepted'))reasons.push('이 주소로 보낸 메일의 수락 기록이 없어요.');
 if(sent.some(r=>r.subject===m.subject&&r.body===m.body&&(r.state==='uncertain'||now-r.created<600000)))
  reasons.push('같은 주소로 보낸 유사한 메일이 있어요. 중복 발송에 주의하세요.');
 return reasons;
}
export function issue(s){
 const t=s?.trace;
 if(!s?.enabled)return warning(s);
 if(s.copyDamaged)return '복구 사본을 확인하지 못해 원격 삭제를 보류했어요.';
 if(s.budgetHold)return '오늘의 수신 목록 조회 한도에 도달했어요. UTC 자정에 다시 시작해요.';
 if(t?.overdue)return '기한이 지난 미확인 수신 '+t.overdue+'건';
 if(s.archiveFull)return '원본 보관 한도 도달';
 if(t?.localOnly)return '기기 대기열에 남은 편지 확인 필요';
 if(t?.soon)return '하루 안에 보관 기한이 끝나는 편지 '+t.soon+'건';
 if(s.errors)return '수신 처리 중 오류 발생';
 if(t?.last&&Date.now()-t.last>3600000)return '수신 기록 갱신 지연';
 return warning(s);
}
export function distribution(records){
 const sent=records.filter(m=>m.folder==='sent'&&!m.imported);
 return {total:sent.length,accepted:sent.filter(m=>m.state==='accepted').length,
  waiting:sent.filter(m=>['queued','processing','deferred'].includes(m.state)).length,
  attention:sent.filter(m=>['blocked','failed','rejected','uncertain'].includes(m.state)).length,
  submitted:sent.filter(m=>m.state==='submitted').length};
}
export function reliability({me,records,esc,icon,delay,notice}){
 const s=me.cloud,t=s?.trace,o=s?.originals,d=distribution(records),alert=issue(s)||notice||'';
 const stamp=ts=>ts?esc(new Date(ts).toLocaleString('ko-KR')):'확인 전';
 const stat=(n,label)=>`<div><strong>${Number(n).toLocaleString('ko')}</strong><span>${label}</span></div>`;
 return `<div class="titleBar"><div><h1>메일 점검</h1><p>이 기기에서 확인할 수 있는 수신과 발송 기록이에요.</p></div>
  <button class="quiet" data-act="reloadTrust">${icon('refresh')}상태 새로고침</button></div>
  ${me.travel?'':maintenancePanel(s,esc)}
  ${s?.enabled?`<section class="box tracePanel"><h2>메일이 오가는 경로</h2>
  <dl class="traceList">
   <div><dt>받을 때</dt><dd>Cloudflare → 이 기기 · ${s.screened?'일반 발신자 허용':'지정 발신자만'}</dd></div>
   <div><dt>암호화 임시 보관</dt><dd>최대 ${s.offlineDays===30?30:7}일 · 기기 저장 후 삭제 요청</dd></div>
   <div><dt>일반 메일 발신</dt><dd>${me.manualSenders?.length?me.manualSenders.map(r=>esc(r.address)+' · 직접 확인 후 1회 발송 · '+(r.mode==='spf'?'임시 SPF':'SPF 경고 가능')).join('<br>'):me.directDomains?.length?'이 기기 → 상대 메일 서버 · '+me.directDomains.map(esc).join(', '):me.bridgeReady?'연결된 SMTP 서버':'발신 설정 필요'}</dd></div>
   ${me.allowance?`<div><dt>발신 한도 잔여량</dt><dd>최근 1분 ${me.allowance.minuteLeft}/5통 · 최근 24시간 ${me.allowance.dayLeft}/50통</dd></div>`:''}
   ${s.listToday!==undefined?`<div><dt>오늘 이 기기의 수신 목록 조회</dt><dd>${s.listToday}/900회 · 수동 ${s.manualToday}/300회</dd></div>`:''}
  </dl><p class="hint">Cloudflare는 암호화 전에 수신 원문을 처리해요. 직접 발신에는 Cloudflare 발신 요금이 없어요. 앱의 발신 한도는 발송 대기열에 등록할 때 차감돼요. 회선과 상대 서버 정책에 따라 배달이 거절될 수 있어요.</p></section>`:''}
  ${s?.enabled&&t?`<section class="box tracePanel"><h2>수신 대조 <small>최근 30일과 미확인 만료 기록</small></h2>
  ${alert?`<p class="traceAlert" role="alert">${esc(alert)}</p>`:''}
  <div class="traceStats">${stat(t.records,'수신 시도')+stat(t.confirmed,'로컬 저장 확인')+stat(t.checking+t.pending,'확인 중')+stat(t.overdue+t.localOnly,'기한 경과')}</div>
  <dl class="traceList">
   <div><dt>별도로 확인한 시도 기록</dt><dd>${t.marked}건</dd></div>
   <div><dt>중복을 제외한 저장 메일</dt><dd>${t.delivered}통</dd></div>
   <div><dt>원격 삭제 요청 완료</dt><dd>${t.cleaned}건</dd></div>
   <div><dt>다음 보관 기한 추정</dt><dd>${t.nextExpiry?stamp(t.nextExpiry):'대기 기록 없음'}</dd></div>
   <div><dt>최근 전체 목록 조회</dt><dd>${stamp(t.last)}${s.partial?' · 다음 쪽 확인 중':''}</dd></div>
  </dl>
  ${t.attention?.length?`<details class="traceAttention"><summary>저장 확인이 늦어진 기록 · 오래된 순 최대 8건</summary>
   <dl class="traceList">${t.attention.map(r=>`<div><dt>${stamp(r.ts)}</dt><dd>${r.state==='queued'?'기기 대기열에 도착':r.state==='processing'?'원문 확인 후 저장 대기':'시도 기록만 확인'}<br><small>${r.expired?'예상 기한 지남':'예상 기한 '+stamp(r.expiry)}</small></dd></div>`).join('')}</dl></details>`:''}
  ${t.overdue?`<p class="hint">${t.overdue}건은 보관 기한이 지났지만 기기 저장이 확인되지 않았어요. 발신자에게 확인하세요. 원문을 쓰지 못한 시도도 있어요.</p>`:''}
  ${t.localOnly?`<p class="hint">${t.localOnly}건은 로컬 대기열에 있어요. 잠금을 풀고 메일함과 복구 사본의 여유 공간을 확인한 뒤 동기화하세요.</p>`:''}
  <p class="hint">${t.mode||t.marked?'별도 기록에는 주소와 본문이 없고 수신 시각과 무작위 번호, 인증값만 남아요.':'별도 시도 기록이 꺼져 있어요. PC가 처음 보기 전에 만료된 편지는 알 수 없어요.'}
   기록은 서버의 최종 수락을 보증하지 않아요. 기록이 없거나 기한이 지나면 전체 누락 여부를 확인할 수 없어요.</p>
  </section>`:`<section class="box tracePanel"><h2>수신 대조</h2><p class="hint">이 프로필에는 Cloudflare 수신 기록이 연결되지 않았어요. 기존 메일함은 그대로 두고 아래에서 기기 복구 사본과 발송 기록을 확인할 수 있어요.</p></section>`}
  <section class="box tracePanel"><h2>복구 사본 대조</h2><p class="hint">저장 확인을 마친 최근 수신 메일 최대 250통의 주소, 본문, 첨부를 암호화된 기기 사본과 비교해요. 보관한 원본은 복호화해 무결성을 확인해요. 내용은 이 기기를 벗어나지 않아요.</p>
   <div class="actions"><button class="quiet" data-act="compare">${icon('shield')}기기에서 확인</button><output id="compareResult" role="status"></output></div></section>
  ${o?`<section class="box tracePanel"><h2>원본 보관 <small>${o.count}통 · ${o.used&&o.used<104858?'0.1 미만':(o.used/1048576).toFixed(1)} MiB 사용</small></h2>
   <p class="hint">적용 후 새로 받을 Cloudflare 메일 중 검사를 통과한 원본을 이 기기에 따로 암호화해요. 격리한 편지는 제외해요. 한도에 도달하면 가져오기를 보류해요. 끄더라도 저장된 원본은 유지해요.</p>
   <form id="originalLimit" class="traceForm"><label><input type="checkbox" name="enabled" ${o.enabled?'checked':''}> 새 원본 보관</label>
   <label>한도 <input type="number" name="mib" min="1" max="1000000" required value="${o.limit/1048576}"> MiB</label>
   <button class="quiet" type="submit">적용</button></form>
   <p class="hint">읽기 화면에서 EML 한 통을 저장하거나 목록에서 원본이 있는 메일을 선택해 Maildir ZIP으로 내보내세요. 한 번에 50통, 암호화된 원본 합계 48 MiB까지 가능해요. 기존 편지 백업에는 원본이 포함되지 않아요.</p>
  </section>`:''}
  <section class="box tracePanel"><h2>오프라인 수신 실험</h2>
   <p class="hint">임시 메일함에 같은 시험 편지를 두 번 넣고, PC가 꺼진 동안 다른 한 통이 만료되는 상황을 재현해요. 실제 계정·도메인·네트워크를 사용하지 않아요.</p>
   <div class="actions"><button data-act="continuity" class="quiet">${icon('sync')}장애 6가지 시험</button></div><div id="trialReport" role="status"></div>
  </section>
  <section class="box tracePanel"><h2>발송 기록 <small>저장된 보낸 메일 ${d.total}통</small></h2>
   <div class="traceStats">${stat(d.accepted,'상대 서버 수락')+stat(d.submitted,'발송 서버 접수')+stat(d.waiting,'처리 대기')+stat(d.attention,'확인 필요')}</div>
   <p class="hint">서버 수락만으로 받은편지함 배치나 열람을 확인할 수 없어요. 처리 결과가 불확실하면 다시 보내기 전에 상대에게 확인하세요.</p>
   <div class="traceForm"><div class="delaySet" id="delayChoice" role="radiogroup" aria-label="발송 전 취소 시간"><span>발송 전 취소 시간</span>${[5,10,20,30].map(n=>`<label><input type="radio" name="sendGrace" value="${n}" ${delay===n?'checked':''}><span>${n}초</span></label>`).join('')}</div>
   <a class="quiet" href="#inbox/sent">보낸편지함 보기</a></div>
  </section>`;
}
