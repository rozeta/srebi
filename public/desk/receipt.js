// Read only a small slice of an original .eml. This shows a mailbox's reported
// results, not independent authentication. Never upload, persist or render MIME.
export function gmailReport(text,expected) {
  const {domain,ip,selector}=expected;
  const sep=/\r?\n\r?\n/.exec(text);
  if(!sep||sep.index>128*1024)throw Error('메일 원본의 헤더를 확인할 수 없어요.');
  const fields=text.slice(0,sep.index).replace(/\r?\n[ \t]+/g,' ').split(/\r?\n/);
  const header=name=>fields.filter(s=>s.toLowerCase().startsWith(name+':')).map(s=>s.slice(name.length+1).trim());
  const auth=header('authentication-results').filter(t=>/^mx\.google\.com\s*;/i.test(t));
  const sender=header('from'),ids=header('message-id');
  if(sender.length!==1||!sender[0].toLowerCase().endsWith('@'+domain)||ids.length!==1||
    !ids[0].toLowerCase().endsWith('@'+domain+'>'))throw Error('선택한 도메인에서 Srebi로 보낸 원본 메일을 여세요.');
  if(auth.length!==1)throw Error('Gmail 인증 결과가 없거나 여러 개예요. 본인 Gmail에서 원본을 다시 다운로드하세요.');
  const info=auth[0].replace(/\([^()]*\)/g,' ').split(';').slice(1).map(t=>t.toLowerCase().trim());
  const props=(v,key)=>v.split(/\s+/).find(x=>x.startsWith(key+'='))?.slice(key.length+1);
  function read(method,matches) {
    const matchesList=info.filter(t=>t.startsWith(method+'='));
    if(matchesList.length!==1)return '미확인';
    const item=matchesList[0],state=props(item,method);
    if(!['pass','fail','softfail','neutral','none','temperror','permerror','policy'].includes(state))return '미확인';
    if(state==='pass'&&!matches(item))return '일치 여부 미확인';
    return state.toUpperCase();
  }
  const spf=read('spf',s=>(props(s,'smtp.mailfrom')||'').endsWith('@'+domain));
  const dkim=read('dkim',s=>props(s,'header.s')===selector&&
    (props(s,'header.d')===domain||(props(s,'header.i')||'').endsWith('@'+domain)));
  const dmarc=read('dmarc',s=>props(s,'header.from')===domain);
  const canon=x=>{
    if(!x?.includes(':'))return x;
    try{return new URL('http://['+x+']/').hostname.slice(1,-1)}catch{return null}
  };
  const seen=header('received-spf').map(s=>/\bclient-ip=([a-f\d:.]+)(?=\s|;|$)/i.exec(s)?.[1]).filter(Boolean);
  return {SPF:spf,DKIM:dkim,DMARC:dmarc,'발신 IP':seen.length===1?(canon(seen[0])===canon(ip)?'일치':'설정과 다름'):'미확인'};
}
