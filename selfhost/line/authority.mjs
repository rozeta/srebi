// Operator-side module. The operator's trusted customer/session backend is the
// ONLY source of current bindings and the allowlisted RADIUS profile name.
// No SMTP data, shell commands, router credentials or user-selected policies.
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,createHash} from 'node:crypto';
import {domainName} from '../../core/mail-api.mjs';
import {challenge,verifyDomain} from '../direct/permission.mjs';
import {internet4,resolver} from '../direct/dns.mjs';
import {internet6,normalized} from '../direct/ip.mjs';
import {bad} from '../direct/mail.mjs';

const valid=(x,why)=>{if(!x)bad(why,409)};
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
export function authority({file,isp,lookup,filter,dns=resolver,clock=Date.now,seconds=900}){
  isp=domainName(isp);
  valid(typeof filter==='string'&&/^[A-Za-z0-9_.-]{1,48}$/.test(filter),'운영자 정책 이름을 확인하세요.');
  valid(Number.isInteger(seconds)&&seconds>=60&&seconds<=3600,'허가 시간은 60~3600초입니다.');
  const db=new DatabaseSync(file);
  db.exec(`PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS permits(
      line TEXT PRIMARY KEY, binding TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE,
      challenge TEXT NOT NULL, state TEXT NOT NULL, issued INTEGER NOT NULL, expires INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS permits_due ON permits(expires)`);
  const get=(q,...args)=>db.prepare(q).get(...args);
  const run=(q,...args)=>db.prepare(q).run(...args);
  function current(){
    const s=lookup();
    valid(s&&typeof s.line==='string'&&s.line.length>0&&s.line.length<=180,'가입 회선이 필요합니다.');
    const line=hash([isp,s.line]);
    const ip=normalized(s.ip);
    const binding=hash([line,s.epoch,ip,filter,seconds]);
    const eligible=typeof s.epoch==='string'&&!!s.epoch&&s.eligible===true&&s.dedicated===true&&
      (internet4(ip)||internet6(ip))&&Number.isSafeInteger(s.validUntil)&&s.validUntil>clock();
    return {line,ip,binding,eligible,validUntil:s.validUntil};
  }
  function issue(request){
    const s=current();
    valid(s.eligible,'운영자가 허용한 전용 주소와 유효한 회선이 필요합니다.');
    valid(request?.ip===s.ip,'이 회선에 할당된 주소와 요청이 달라요.');
    const now=clock(),until=now+600000;
    const c=challenge({v:1,isp,ip:s.ip,domain:request.domain,host:request.host,selector:request.selector,
      nonce:randomBytes(24).toString('base64url'),until},now);
    run('DELETE FROM permits WHERE expires<=?',now);
    run("INSERT OR REPLACE INTO permits VALUES(?,?,?,?,'pending',?,?)",
      s.line,s.binding,c.nonce,JSON.stringify(c),now,until);
    return c;
  }
  async function redeem(proof){
    const s=current(),now=clock();
    valid(s.eligible&&typeof proof?.nonce==='string','승인 조건을 충족하지 않습니다.');
    // Atomic burn before DNS. Other processes cannot redeem the same nonce.
    const record=get(`UPDATE permits SET state='checking'
      WHERE line=? AND binding=? AND nonce=? AND state='pending' AND issued<=? AND expires>?
      RETURNING challenge`,s.line,s.binding,proof.nonce,now,now);
    valid(record,'회선이 바뀌었거나 소모된 요청입니다.');
    try{
      const c=JSON.parse(record.challenge);
      const ptr=await verifyDomain(c,proof,dns,clock);
      const latest=current(),at=clock();
      valid(at>=now&&latest.eligible&&latest.binding===s.binding,'회선 정보가 변경됐습니다.');
      const expires=Math.min(latest.validUntil,s.validUntil,at+seconds*1000);
      valid(expires>=at+2000,'회선 할당 기한이 너무 짧습니다.');
      const ok=run(`UPDATE permits SET state='approved',issued=?,expires=?
        WHERE line=? AND binding=? AND nonce=? AND state='checking' AND expires>?`,
        at,expires,s.line,s.binding,c.nonce,at);
      valid(ok.changes===1,'취소되거나 교체된 요청입니다.');
      return {state:'approved',domain:c.domain,ip:c.ip,ptr,expires,applied:false};
    }catch(e){
      run("DELETE FROM permits WHERE line=? AND nonce=? AND state='checking'",s.line,proof.nonce);
      throw e;
    }
  }
  function revoke(){
    run('DELETE FROM permits WHERE line=?',current().line);
    return {state:'revoked',applied:false};
  }
  function policy(){
    const s=current(),now=clock();
    const denied={state:'default',attributes:[]};
    // A failed policy lookup must preserve the network's ordinary restrictions.
    const row=get('SELECT * FROM permits WHERE line=?',s.line);
    if(!row)return denied;
    if(!s.eligible||row.binding!==s.binding||row.issued>now||row.expires<=now){
      run('DELETE FROM permits WHERE line=? AND nonce=?',s.line,row.nonce);return denied;
    }
    if(row.state!=='approved')return denied;
    const ttl=Math.floor((Math.min(s.validUntil,row.expires)-now)/1000)-1;
    if(ttl<=0)return denied;
    return {state:'candidate',attributes:[{name:'Filter-Id',value:filter}],ttl,expires:Math.min(s.validUntil,row.expires),
      domain:JSON.parse(row.challenge).domain,ip:s.ip,applied:false};
  }
  // For a dedicated authorization session only. A normal Internet access
  // session must use an independent, bounded policy lease at the operator.
  function radius(remaining){
    valid(Number.isSafeInteger(remaining)&&remaining>=1,'기존 전용 세션의 남은 시간을 확인하세요.');
    const p=policy();
    if(p.state!=='candidate')return null;
    const name=Buffer.from(filter,'ascii');
    const time=Buffer.alloc(6);time[0]=27;time[1]=6;time.writeUInt32BE(Math.min(p.ttl,remaining),2);
    return Buffer.concat([Buffer.from([11,name.length+2]),name,time]); // RFC 2865 AVPs only
  }
  return {issue,redeem,revoke,policy,radius,close:()=>db.close()};
}
