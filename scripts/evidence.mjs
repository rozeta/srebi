import {writeFile} from 'node:fs/promises';
import {trial} from '../selfhost/hmtp/trial.mjs';
import {createHash} from 'node:crypto';

// Independent verifier for the generated, ASCII-only fixture. This is not
// intended as an RFC 6376 parser for third-party messages.
async function verifyExample(eml,publicData,hash,reply){
  const bytes=b=>Uint8Array.from(atob(b),c=>c.charCodeAt(0));
  const ascii=s=>new TextEncoder().encode(s);
  const digest=async s=>new Uint8Array(await crypto.subtle.digest('SHA-256',ascii(s)));
  const raw=atob(eml),idx=raw.indexOf('DKIM-Signature:');
  const signed=raw.slice(idx),end=signed.indexOf('\r\n\r\n');
  if(idx<1||end===-1||[...await digest(signed)].map(n=>n.toString(16).padStart(2,'0')).join('')!==hash)return false;
  const headers=signed.slice(0,end).replace(/\r\n[ \t]+/g,' ').split('\r\n');
  const signature=headers.shift().replace(/^DKIM-Signature:\s*/,'');
  const fields=Object.fromEntries(signature.split(';').map(row=>{
    const trimmed=row.trim(),i=trimmed.indexOf('=');
    return [trimmed.slice(0,i),trimmed.slice(i+1)];
  }));
  if(fields.a!=='rsa-sha256'||fields.c!=='relaxed/simple'||fields.d!=='sender.test')return false;
  const body=signed.slice(end+4).replace(/(?:\r\n)*$/,'\r\n');
  if(btoa(String.fromCharCode(...await digest(body)))!==fields.bh)return false;
  const pairs=new Map(headers.map(h=>{
    const i=h.indexOf(':');return [h.slice(0,i).toLowerCase(),h.slice(i+1).trim().replace(/[ \t]+/g,' ')];
  }));
  if(!pairs.get('message-id')||!atob(reply).includes('\r\nIn-Reply-To: '+pairs.get('message-id')+'\r\n'))return false;
  const data=fields.h.split(':').map(field=>field+':'+pairs.get(field)).join('\r\n')+'\r\ndkim-signature:'+signature.replace(/; b=.*/, '; b=');
  const key=await crypto.subtle.importKey('spki',bytes(publicData),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
  return crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,bytes(fields.b),ascii(data));
}
const r=await trial(),inputs=[r.eml,r.testPublicKey,r.hash,r.reply.eml];
if(!await verifyExample(...inputs))throw Error('Offline replay verification failed');
const fake=Buffer.from(r.eml,'base64');
fake[fake.indexOf('From: hello')+6]^=1;
const forgedHash=createHash('sha256').update(fake.subarray(fake.indexOf('DKIM-Signature:'))).digest('hex');
if(await verifyExample(fake.toString('base64'),r.testPublicKey,forgedHash,r.reply.eml))throw Error('Altered sender accepted');
const page=`<!doctype html><html lang="ko"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Srebi 0.3 · 로컬 왕복 기록</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f5f5f1;color:#192b36;font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;word-break:keep-all;overflow-wrap:anywhere}main{max-width:820px;margin:0 auto;padding:38px 22px 64px}header,section,.line,footer{display:flex;align-items:center;justify-content:space-between;gap:14px;flex-wrap:wrap}
header{padding-bottom:20px;border-bottom:2px solid;font-weight:730;letter-spacing:-.6px;font-size:22px}
small,footer{font:12px/1.6 ui-monospace,monospace;letter-spacing:.25px;color:#50626b}h1{font-size:clamp(30px,5.5vw,46px);line-height:1.22;letter-spacing:-1.7px;margin:36px 0 16px}
p{margin:7px 0 16px;color:#485864}section{align-items:stretch;margin:28px 0}article{flex:1 1 280px;padding:22px 24px;background:white;border:1px solid #dae1df;border-radius:14px}h2{font-size:20px;margin:7px 0 12px;letter-spacing:-.7px}a,button{display:inline-block;background:#1a4041;color:white;border:none;border-radius:7px;padding:9px 15px;font:inherit;font-size:14px;text-decoration:none;cursor:pointer}
.line{padding:13px 0;border-bottom:1px solid #d7deda}strong,#check{color:#13664b}aside{border-left:3px solid #638a79;padding:5px 18px;margin:24px 0}aside p{font-size:14px;margin:4px 0}details{margin-top:16px}summary{cursor:pointer;font-size:14px}code,pre{font:12px/1.5 monospace;overflow-wrap:anywhere;white-space:pre-wrap}footer{margin-top:26px;padding-top:16px;border-top:1px solid #cedad7}@media print{a,button{display:none}main{padding:12px}article{break-inside:avoid}}
</style>
<main><header><span>Srebi</span><small>0.3 &nbsp; / &nbsp; LOCAL TEST &nbsp; / &nbsp; ${new Date().toISOString().slice(0,19).replace('T',' ')} UTC</small></header>
<h1>한 통의 편지와 답장</h1>
<p>한 컴퓨터에서 임시 수신 서버와 시험용 메일함을 열어 확인한 결과입니다. 외부 메일함으로 보낸 기록은 없습니다.</p>
<div class="line"><span>SMTP &nbsp;·&nbsp; IPv4 &nbsp;·&nbsp; STARTTLS</span><strong>${r.smtp4==='accepted'?'로컬 수락':'확인 필요'}</strong></div>
<div class="line"><span>SMTP &nbsp;·&nbsp; IPv6 &nbsp;·&nbsp; STARTTLS</span><strong>${r.smtp6==='accepted'?'로컬 수락':'확인 필요'}</strong></div>
<div class="line"><span>HMTP &nbsp;·&nbsp; HTTP/2 &nbsp;·&nbsp; TLS 1.3</span><strong>로컬 수락</strong></div>
<section>
<article><small>01 &nbsp; HMTP &nbsp; / &nbsp; 원본</small><h2>${r.subject}</h2><p>hello@sender.test<br>→ reader@receiver.test</p><p>안녕하세요. 서명한 편지와 첨부파일을 확인합니다.</p><a href="data:message/rfc822;base64,${r.eml}" download="received.eml">받은 편지 저장</a></article>
<article><small>02 &nbsp; SMTP &nbsp; / &nbsp; 답장</small><h2>${r.reply.subject}</h2><p>reader@receiver.test<br>→ hello@sender.test</p><p>${r.reply.body}</p><a href="data:message/rfc822;base64,${r.reply.eml}" download="reply.eml">답장 저장</a></article>
</section>
<aside><b id="check">시험 파일 생성 시 원문 서명과 답장 연결 확인</b><p>이 파일의 시험용 공개키로 본문과 DKIM 서명을 검증하고 답장의 원문 번호를 대조합니다. 실제 도메인 소유권이나 수신사의 신뢰를 증명하지 않습니다.</p><button id="again">이 브라우저에서 재검증</button></aside>
<h2>메일을 두 번 보내거나 바꾸면</h2>
<div class="line"><span>같은 HMTP 요청 ${r.attempts}회</span><strong>저장 ${r.count}통</strong></div>
<div class="line"><span>서명 후 내용 변경</span><strong>거절 · ${r.tamper}</strong></div>
<div class="line"><span>다른 사서함으로 전달 요청</span><strong>거절 · ${r.foreign}</strong></div>
<div class="line"><span>표시 발신자와 전송 발신자 불일치</span><strong>거절 · ${r.fromMismatch}</strong></div>
<div class="line"><span>같은 번호로 내용 변경 후 재서명</span><strong>거절 · ${r.idConflict}</strong></div>
<details><summary>발송 원문 SHA-256과 임시 공개키</summary><pre>${r.hash}\n\n${r.testPublicKey}</pre></details>
<details><summary>받은 편지의 전체 원본 보기</summary><pre id="raw"></pre></details>
<details><summary>답장의 전체 원본 보기</summary><pre id="answer"></pre></details>
<footer><span>TEST DOMAINS ONLY</span><span>Srebi 0.3 &nbsp;·&nbsp; npm run proof</span></footer></main>
<script>
${verifyExample.toString()}
const args=${JSON.stringify(inputs)};
document.getElementById('raw').textContent=atob(args[0]);
document.getElementById('answer').textContent=atob(args[3]);
document.getElementById('again').onclick=async()=>{
const label=document.getElementById('check');
try{const ok=await verifyExample(...args);label.textContent=ok?'원문 해시 · 서명 · 답장 연결 확인 완료':'파일이 일치하지 않습니다.';label.style.color=ok?'#13664b':'#993821'}
catch{label.textContent='브라우저가 검증을 지원하지 않거나 파일이 손상됐습니다.';label.style.color='#993821'}
};
</script></html>`;
const path=process.argv[2]||'Srebi-Proof-0.3.html';
await writeFile(path,page,{flag:'wx'});console.log('Created',path);
