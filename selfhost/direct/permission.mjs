// Experimental protocol v1. A provider, not Postroom, controls the actual
// subscriber/session binding, edge policy, PTR authority and abuse response.
import {createPublicKey,randomBytes,sign,verify} from 'node:crypto';
import {normalized} from './ip.mjs';
import {domainName} from '../../core/mail-api.mjs';
import {bad,canonical} from './mail.mjs';
import {config,norm,forwardConfirmed} from './dns.mjs';

const token=()=>randomBytes(24).toString('base64url');
const sameRoute=(a,b)=>['ip','domain','host','selector'].every(k=>a[k]===b[k]);
const expect=(condition,message)=>{if(!condition)bad(message,409)};
export function challenge(c,now){
  const domain=domainName(c.domain),host=domainName(c.host),isp=domainName(c.isp);
  const {ip}=config(domain,c);
  expect(ip===c.ip&&c.v===1&&c.domain===domain&&c.host===host&&c.isp===isp,'인증 요청 형식이 맞지 않아요.');
  expect(/^pr[0-9a-f]{12}$/.test(c.selector)&&typeof c.selector==='string','키 선택자가 올바르지 않아요.');
  expect(typeof c.nonce==='string'&&/^[A-Za-z0-9_-]{32}$/.test(c.nonce),'잘못된 일회용 값이에요.');
  expect(Number.isSafeInteger(c.until)&&now<c.until&&c.until<=now+600000,'인증 요청 시간이 만료됐어요.');
  return {v:1,isp,domain,host,ip,selector:c.selector,nonce:c.nonce,until:c.until};
}
// Sign only a fixed-format, non-deliverable test message. No external address,
// arbitrary content, user mail, or generic signing primitive is accepted.
function proofBytes(c){
  const lines=['From: postmaster@'+c.domain,'To: challenge@postroom.invalid',
    'Date: '+new Date(c.until-600000).toUTCString().replace('GMT','+0000'),
    'Message-ID: <'+c.nonce+'@postroom.invalid>','Subject: Postroom network permission v1',
    'Content-Type: text/plain; charset=us-ascii','','Postroom outbound TCP/25 request v1',
    ...Object.entries(c).map(([k,v])=>k+'='+v),''];
  return canonical(Buffer.from(lines.join('\r\n'),'ascii'),c.domain,c.selector).bytes;
}
export function respond(c,route,k,now=Date.now()){
  const value=challenge(c,now);
  expect(sameRoute(value,route)&&value.selector===k.selector,'요청과 이 기기의 도메인, IP 또는 키가 달라요.');
  return {nonce:value.nonce,signature:sign('RSA-SHA256',proofBytes(value),k.key).toString('base64')};
}
function receiptBytes(g){
  return Buffer.from('POSTROOM-ISP-RECEIPT-V1\n'+JSON.stringify([g.v,g.isp,g.id,g.nonce,g.domain,g.host,g.ip,g.selector,g.until,g.connections,g.port]));
}
export function checkReceipt({receipt,signature},issuerPublicKey,expected,now=Date.now()){
  return receipt?.v===1&&receipt.port===25&&receipt.nonce===expected.nonce&&receipt.until>now&&receipt.isp===expected.isp&&
    sameRoute(receipt,expected)&&issuerPublicKey.asymmetricKeyType==='ed25519'&&
    verify(null,receiptBytes(receipt),issuerPublicKey,Buffer.from(signature,'base64'));
}

// The challenge comes from operator storage. Obtain the current assignment
// again after asynchronous DNS validation and before committing any decision.
export async function verifyDomain(c,proof,dns,now=Date.now){
  c=challenge(c,now());
  expect(proof?.nonce===c.nonce,'인증 번호가 다릅니다.');
  const [a,txt]=await Promise.all([(c.ip.includes(':')?dns.resolve6(c.host):dns.resolve4(c.host)),dns.resolveTxt(c.selector+'._domainkey.'+c.domain)]);
  expect(a.length===1&&normalized(a[0])===c.ip,'호스트 주소가 할당한 IP와 달라요.');
  const raw=txt.length===1?txt[0].join(''):'';
  const m=/^v=DKIM1;\s*k=rsa;\s*p=([A-Za-z0-9+/=]+)$/.exec(raw);
  expect(m&&typeof proof.signature==='string'&&proof.signature.length===344,'DKIM 키 또는 서명 형식이 달라요.');
  const pub=createPublicKey({key:Buffer.from(m[1],'base64'),format:'der',type:'spki'});
  expect(pub.asymmetricKeyType==='rsa'&&pub.asymmetricKeyDetails.modulusLength===2048&&
    verify('RSA-SHA256',proofBytes(c),pub,Buffer.from(proof.signature,'base64')),'서명 검증에 실패했어요.');
  const ptr=await dns.reverse(c.ip);
  const confirmed=await forwardConfirmed(c.ip,c.host,ptr,dns);
  expect(!!confirmed&&now()<c.until,'할당 주소의 역방향 DNS와 기한을 확인하세요.');
  return confirmed;
}

// Reference implementation for an ISP sandbox, NOT installed into the sender's runtime.
// session comes from the ISP's authenticated control plane, never from the user's request.
export function provider({isp,key,dns,now=Date.now,connections=10,ttl=3600000}){
  const pending=new Map(),grants=new Map(),usage=new Map(),generation=new Map();
  isp=domainName(isp);
  expect(key.asymmetricKeyType==='ed25519'&&Number.isSafeInteger(connections)&&connections>0&&
    Number.isSafeInteger(ttl)&&ttl>0&&ttl<=86400000,'잘못된 통신사 설정이에요.');
  function allowed(s){
    expect(s?.line&&s?.epoch&&s?.eligible===true&&s?.dedicated===true,'통신사가 승인한 전용 회선만 신청할 수 있어요.');
  }
  function issue(session,requested){
    allowed(session);
    const c=challenge({v:1,isp,domain:requested.domain,host:requested.host,ip:session.ip,
      selector:requested.selector,nonce:token(),until:now()+600000},now());
    generation.set(session.line,c.nonce);
    pending.set(session.line,{epoch:session.epoch,c});
    return {...c};
  }
  async function approve(session,proof){
    allowed(session);
    const item=pending.get(session.line);
    expect(item&&session.epoch===item.epoch&&item.c.ip===session.ip&&item.c.nonce===proof.nonce,'이 회선의 새로운 요청이 필요해요.');
    pending.delete(session.line); // burn the nonce before the first await
    const c=challenge(item.c,now());
    await verifyDomain(c,proof,dns,now);
    allowed(session);
    expect(session.epoch===item.epoch&&session.ip===c.ip&&c.until>now(),'회선의 할당 정보가 변경됐어요.');
    expect(item.epoch===session.epoch&&session.ip===c.ip&&now()<c.until,'기한 또는 회선을 확인하세요.');
    allowed(session);
    expect(generation.get(session.line)===c.nonce,'승인이 취소되거나 새로운 요청이 발급됐어요.');
    const receipt={v:1,isp,id:token(),nonce:c.nonce,domain:c.domain,host:c.host,ip:c.ip,selector:c.selector,
      until:now()+ttl,connections,port:25};
    const signature=sign(null,receiptBytes(receipt),key).toString('base64');
    grants.set(session.line,{epoch:session.epoch,receipt:{...receipt}});
    return {receipt,signature};
  }
  // Simulated ISP edge decision on a new outbound TCP connection. A signed
  // receipt alone never authorizes traffic. Count connections, not messages.
  function admit(session,flow){
    const g=grants.get(session.line);
    if(!g||!session.eligible||!session.dedicated||session.epoch!==g.epoch||session.ip!==g.receipt.ip||
      flow.source!==session.ip||flow.protocol!=='tcp'||flow.destinationPort!==25||now()>=g.receipt.until)return false;
    const bucket=usage.get(session.line);
    const u=bucket&&bucket.reset>now()?bucket:{count:0,reset:now()+86400000};
    if(u.count>=connections)return false;
    u.count++;usage.set(session.line,u);return true;
  }
  function revoke(line){generation.delete(line);pending.delete(line);grants.delete(line)}
  return {issue,approve,admit,revoke};
}
