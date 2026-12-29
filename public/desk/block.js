// Match only complete DNS labels. Do not resolve anything from mail.
export function normalizeDomain(value){
 const d=String(value??'').trim().toLowerCase().replace(/\.$/,'');
 if(d.length>253||!d.includes('.')||!/^[a-z]/.test(d.split('.').at(-1))||
    !d.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))return '';
 return d;
}
export function blockedSender(m,blocked){
 if(!blocked?.size||m.folder!=='inbox')return false;
 const addr=String(m.fromMailbox||m.from||'').trim();
 const d=normalizeDomain(/@([^<>@\s]+)>?$/.exec(addr)?.[1]);
 if(!d)return false;
 for(const item of blocked)if(d===item||d.endsWith('.'+item))return true;
 return false;
}
export function applyBlock(m,blocked){
 if(!blockedSender(m,blocked))return m;
 return {...m,folder:'quarantine',flags:[...(m.flags||[]),'직접 차단한 발신 도메인']};
}
export function blockPanel(blocked,esc){
 const rows=[...blocked].sort().map(d=>'<div class="domainRow"><strong>'+esc(d)+'</strong><button type="button" class="quiet" data-unblock="'+esc(d)+'">차단 해제</button></div>').join('');
 return '<section class="box pref"><h2>발신 도메인 차단</h2><p class="hint">이 도메인과 하위 도메인에서 온 메일을 격리함으로 옮겨요. 기존 메일에도 적용되며, 해제하면 이 규칙으로만 격리된 메일이 돌아옵니다. 자동 백업을 켜면 목록도 암호화해 백업해요.</p>'+
 '<form id="blockForm"><label for="blockDomain">발신 도메인</label><input name="domain" id="blockDomain" type="text" required maxlength="254" autocomplete="off" spellcheck="false" placeholder="example.org"><button type="submit" class="quiet">차단</button></form>'+rows+'</section>';
}
