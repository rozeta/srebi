import {scan} from './antivirus.mjs';
import {documentKind} from '../../public/desk/attachments.js';
export {scan,scanner} from './antivirus.mjs';
import {indicators} from '../../public/desk/filter.js';
// RFC 8601 restricted profile. Unrecognized syntax is never treated as a pass.
// Only use on the authenticated Cloudflare transport, never ordinary SMTP.
export function alignment(wire,domain){
 const end=wire.indexOf('\r\n\r\n');
 if(end<0||end>65536)return 'unverified';
 const first=wire.toString('latin1',0,end).replace(/\r\n[ \t]+/g,' ').split('\r\n').find(s=>/^authentication-results:/i.test(s));
 if(!first||first.length>8192)return 'unverified';
 let value='',depth=0,quote=false,escape=false;
 for(const ch of first.slice(first.indexOf(':')+1)){
  if(escape){escape=false;continue}
  if((depth||quote)&&ch==='\\'){escape=true;continue}
  if(!depth&&ch==='"'){quote=!quote;value+=' ';continue}
  if(quote)continue;
  if(ch==='('){if(++depth>8)return 'unverified';value+=' ';continue}
  if(ch===')'){if(--depth<0)return 'unverified';continue}
  if(!depth)value+=ch;
 }
 if(depth||quote||escape)return 'unverified';
 const [id,...methods]=value.toLowerCase().split(';').map(s=>s.trim());
 if(id!=='mx.cloudflare.net')return 'unverified';
 const dm=methods.filter(m=>/^dmarc\s*=/.test(m));
 if(dm.length!==1)return 'unverified';
 if(domain&&/\bheader\.from\s*=/.test(dm[0])){
  const found=[...dm[0].matchAll(/\bheader\.from\s*=\s*([^\s;]+)/g)];
  if(found.length!==1||found[0][1]!==domain)return 'unverified';
 }
 if(/^dmarc\s*=\s*fail(?:\s|$)/.test(dm[0]))return 'failed';
 return /^dmarc\s*=\s*pass(?:\s|$)/.test(dm[0])?'cloudflare-dmarc':'unverified';
}
export async function screen(m,wire,cfg){
 const mailbox=m.fromMailbox||'';
 const domain=mailbox.split('@')[1];
 m.authentication=alignment(wire,cfg.screened?domain:undefined);
 const reasons=[];
 if(m.authentication!=='cloudflare-dmarc')reasons.push('도메인 인증 확인 필요');
 if(cfg.screened){
  if(mailbox.length>254||mailbox.includes('..')||!/^[a-z0-9_+.-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(mailbox)||m.ambiguous||m.replyMismatch)
   reasons.push('발신 주소 또는 답장 주소 확인 필요');
  // A preexisting AI grant must not silently acquire new correspondents.
  if(mailbox!==cfg.sender)m.publicSender=true;
 }else if(m.fromMailbox!==cfg.sender||m.ambiguous||m.replyMismatch)reasons.push('허용된 발신 주소와 불일치');
 if(m.hasHtmlOnly)reasons.push('일반 텍스트 본문 없음');
 if(m.hiddenParts)reasons.push('숨겨진 첨부 또는 지원하지 않는 형식');
 for(const a of m.attachments||[]){
  delete a.documentProfile;
  a.scan=reasons.length?'blocked':await scan(a,cfg.screened?{refresh:false}:undefined);
  if(a.scan==='clean'&&documentKind(a))a.documentProfile=1;
 }
 m.flags=[...new Set([...reasons,...indicators(m)])];
}
