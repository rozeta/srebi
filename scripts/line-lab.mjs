// Network-free demo. The DNS and ISP subscriber data below exist only in memory.
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {tmpdir} from 'node:os';
import {mkdtemp,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {plan} from '../selfhost/direct/dns.mjs';
import {keys} from '../selfhost/direct/mail.mjs';
import {provider,respond,checkReceipt} from '../selfhost/direct/permission.mjs';
const work=await mkdtemp(join(tmpdir(),'postroom-demo-'));
try{
  const ip='93.184.216.34',domain='example.org',host='mail.example.org';
  const k=await keys(work,domain,true);
  const dnsRecords=plan({ip,host,domain},k);
  const dns={resolve4:async()=>[ip],reverse:async()=>[host],resolveTxt:async()=>[[dnsRecords.rr[2].value]]};
  const {privateKey:key,publicKey}=generateKeyPairSync('ed25519');
  const session={line:'test-subscriber',ip,epoch:'allocation-1',eligible:true,dedicated:true};
  const flow={protocol:'tcp',source:ip,destinationPort:25};
  let time=Date.now();
  const isp='isp.example.org',route={...dnsRecords.config,selector:k.selector,isp};
  const lab=provider({isp,key,dns,now:()=>time,connections:2});
  console.log('Srebi 회선 실험 · 외부 인터넷 연결 없음 · 모의 통신사');
  assert(!lab.admit(session,flow));console.log('01   승인 전     연결 차단');
  async function enroll(){
    const challenge=lab.issue(session,route);
    const proof=respond(challenge,route,k,time);
    const result=await lab.approve(session,proof);
    assert(checkReceipt(result,publicKey,challenge,time));
    return proof;
  }
  const proof=await enroll();
  console.log('02   가입 회선과 DNS 공개키 검증 성공 · 1시간 / 하루 2회 연결 허용');
  await assert.rejects(lab.approve(session,proof)); console.log('03   동일 서명 재사용 거부');
  assert(lab.admit(session,flow));assert(lab.admit(session,flow));assert(!lab.admit(session,flow));
  console.log('04   첫 두 연결 허용 · 세 번째 차단');
  await enroll();assert(!lab.admit(session,flow));console.log('05   재발급 후에도 하루 한도 유지');
  time+=86400001;assert(!lab.admit(session,flow));console.log('06   만료 후 차단');
  await enroll();assert(lab.admit(session,flow));lab.revoke(session.line);assert(!lab.admit(session,flow));
  console.log('07   새 승인 후 회수 · 즉시 차단');
}finally{await rm(work,{recursive:true,force:true})}
