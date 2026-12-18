// Deterministic only. Never execute markup or resolve links from a letter.
const unsafe=/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;
import {filePolicy,attachmentPolicy,checkedFile} from './attachments.js';
export {filePolicy};
export function indicators(m){
 const signals=new Set();
 const value=[m.subject,m.from,m.replyTo,m.body].map(s=>String(s||'')).join('\n').normalize('NFKC');
 if(unsafe.test(value))signals.add('숨겨진 문자');
 if(/(?:ignore|disregard|override)\b.{0,70}(?:instructions?|previous|system prompt)|(?:시스템|이전|위의|앞선).{0,22}(?:지시|프롬프트|명령).{0,14}(?:무시|유출|출력)|(?:send|reveal|print|export)\b.{0,40}(?:api.?key|private key|access token|system prompt)|<\/?(?:tool_call|system|assistant)>/i.test(value))signals.add('자동화 도구에 지시하는 문구');
 if(/\b(?:password|seed phrase|verify your account|gift cards?|recovery code)\b|비밀번호|복구 문구|인증번호.{0,12}(?:알려|보내)|계정.{0,8}(?:정지|차단)|긴급.{0,12}(?:송금|결제)/i.test(value))signals.add('계정 또는 금전 관련 요청');
 if(/<\s*(?:script|form|iframe|object|embed|svg)\b|(?:javascript|file|data)\s*:\s*(?:\/\/|text\/|application\/|alert\()/i.test(value))signals.add('실행 가능한 콘텐츠');
 const urls=value.match(/https?:\/\/[^\s<>"']{1,2048}/gi)||[];
 if(urls.length>12)signals.add('다수 링크');
 for(const s of urls.slice(0,20)){
  try{
   const u=new URL(s);
   if(u.password||u.username||u.protocol!=='https:'||u.port||/(?:^|\.)xn--|^\[|^\d+\.|(?:^|\.)(?:bit\.ly|tinyurl\.com|t\.co|localhost)$/.test(u.hostname))signals.add('주의가 필요한 링크');
  }catch{signals.add('잘못된 링크')}
 }
 const sender=s=>String(s||'').toLowerCase().match(/[a-z0-9.+_-]+@[a-z0-9.-]+/g)||[];
 if(m.replyTo&&(sender(m.from).length!==1||sender(m.replyTo).length!==1||sender(m.from)[0]!==sender(m.replyTo)[0]))signals.add('답장 주소 불일치');
 if(m.attachments&&(!attachmentPolicy(m.attachments)||m.attachments.some(f=>!checkedFile(f))))signals.add('검사되지 않았거나 허용되지 않은 첨부');
 if(m.authentication==='failed')signals.add('발신 도메인 인증 실패');
 return [...signals];
}
export function peerAuthenticated(m){
 return m.transport==='peer'&&m.authentication==='peer-pinned'&&m.from===m.fromMailbox&&
  typeof m.peerPin==='string'&&/^[a-f0-9]{64}$/.test(m.peerPin)&&!m.imported&&!m.restored;
}
export function directAuthenticated(m){
 return m.transport==='smtp-in'&&m.authentication==='dkim-aligned'&&
  typeof m.fromMailbox==='string'&&/^[^@\s]+@[^@\s]+$/.test(m.fromMailbox)&&!m.ambiguous&&!m.imported&&!m.restored;
}
export function incoming(m){
 const flags=[...new Set([...(Array.isArray(m.flags)?m.flags:[]),...indicators(m)])];
 if(m.authentication!=='cloudflare-dmarc'&&!peerAuthenticated(m)&&!directAuthenticated(m)&&!flags.some(f=>typeof f==='string'&&f.includes('인증')))flags.push('발신 도메인 확인 필요');
 return {...m,flags,folder:flags.length?'quarantine':'inbox'};
}
// Return a new object with no untrusted text. Do not just hide the original in the DOM.
export function preview(m,revealed=false){
 if(m.folder!=='quarantine'||revealed)return m;
 const reason=indicators({...m,flags:[]})[0]||
  (m.authentication==='cloudflare-dmarc'||directAuthenticated(m)?'발신 주소 또는 편지 형식 확인 필요':'발신 도메인 확인 필요');
 return {id:m.id,folder:m.folder,created:m.created,subject:'격리된 메일',from:reason,hiddenContent:true,flags:[reason]};
}
