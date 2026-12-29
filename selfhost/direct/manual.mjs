// Each human submission gets one attempt. Never authorize a whole changing
// address, redispatch old work, or use a different MX after an error.
import {remember} from './reports.mjs';
import {vault} from '../security/vault.mjs';
import {randomUUID} from 'node:crypto';
import {addressOf} from '../../core/mail-api.mjs';
import {keys,bad,seal} from './mail.mjs';
import {inspect,internet4,target} from './dns.mjs';
import {aligned} from '../receive/dkim.mjs';
import {originalSPF,manualSPF,spfAvailable,observeSPF,withAuthorization} from './temporary-spf.mjs';

const blocked=stage=>({state:'blocked',stage});
const keyFor=async(root,domain)=>{
 try{return await keys(root,domain)}catch{bad('등록된 기기 DKIM 키를 확인하세요.',409)}
};
export function manualSender({root,dns,run,clock,first,rows,exec,allow,smtpOnly,request,transport}){
 const list=async owner=>!allow?[]:rows(`SELECT s.address,s.mode,s.revision FROM manual_senders s
  JOIN mailboxes m ON m.address=s.address AND m.owner=s.owner
  JOIN domains d ON d.domain=substr(s.address,instr(s.address,'@')+1) AND d.owner=s.owner
  WHERE s.owner=? AND s.mode IN ('dkim','spf')`,owner);
 const enabled=async (address,owner)=>first(`SELECT s.mode,s.selector,s.revision FROM manual_senders s
  JOIN mailboxes m ON m.address=s.address AND m.owner=s.owner
  JOIN domains d ON d.domain=substr(s.address,instr(s.address,'@')+1) AND d.owner=s.owner
  WHERE s.address=? AND s.owner=?`,address,owner);
 async function stop(address,owner,revision){
  const result=await exec('DELETE FROM manual_senders WHERE address=? AND owner=? AND revision=?',address,owner,revision);
  if(result.meta.changes)await exec("UPDATE outgoing SET state='blocked',payload=NULL,detail='직접 발송 중지',updated=? WHERE owner=? AND address=? AND lane='manual' AND state='queued'",clock(),owner,address);
 }
 async function configure(action,body,owner,domain){
  if(!['manual-enable','manual-disable','manual-status'].includes(action))bad('잘못된 발송 요청입니다.');
  const address=addressOf(body.address);
  if(address.split('@')[1]!==domain||!await first('SELECT address FROM mailboxes WHERE owner=? AND address=?',owner,address))
   bad('인증한 내 주소만 사용하세요.',403);
  const active=await enabled(address,owner);
  if(action==='manual-status')return {address,mode:active?.mode||'',spfAvailable:!smtpOnly&&spfAvailable(root,address)};
  if(body.approved!==true)bad('발신 방식을 확인해 주세요.');
  if(action==='manual-disable'){
   if(active)await stop(address,owner,active.revision);
   return {address,mode:''};
  }
  if(!['dkim','spf'].includes(body.mode)||body.perMessage!==true)bad('편지마다 직접 확인하는 발송만 지원해요.');
  if(await first('SELECT 1 FROM direct_routes WHERE domain=? AND active=1',domain))bad('기존 직접 발송을 먼저 중지하세요.',409);
  if(body.mode==='spf'&&(smtpOnly||!spfAvailable(root,address)))bad('이 주소의 임시 SPF 설정과 DNS 권한을 먼저 확인하세요.',409);
  if(body.mode==='spf'&&await first('SELECT 1 FROM manual_spf_cleanup WHERE domain=?',domain))bad('기존 임시 SPF 기록 정리가 필요해요.',409);
  const signer=await keyFor(root,domain);
  if(active)bad('이미 사용 중인 개별 발송을 먼저 꺼 주세요.',409);
  const revision=randomUUID();
  const result=await exec(`INSERT OR IGNORE INTO manual_senders(address,owner,mode,selector,revision) VALUES(?,?,?,?,?)`,address,owner,body.mode,signer.selector,revision);
  if(!result.meta.changes)bad('설정이 변경됐어요.',409);
  return {address,mode:body.mode,revision};
 }
 async function deliver(row){
  let cfg,job;
  try{
   job={...JSON.parse(row.payload),from:row.address,id:row.id,created:row.created};
   cfg=await enabled(row.address,row.owner);
  }catch{return blocked('route')}
  if(!cfg||cfg.revision!==job.manualRevision||!['dkim','spf'].includes(cfg.mode)||smtpOnly&&cfg.mode==='spf')return blocked('route');
  if(row.tries||clock()-row.created>120000||row.created>clock()+5000)return blocked('manual-expired');
  const domain=row.address.split('@')[1],host='mail.'+domain;
  const refused=r=>r.reason==='direct-policy'||r.google&&r.enhanced==='5.7.28';
  const suspend=async r=>{await stop(row.address,row.owner,cfg.revision);return {...r,state:'blocked'}};
  let stage='key',to,source,until,wire,bind4;
  try{
   const signer=await keyFor(root,domain);
   if(cfg.selector!==signer.selector)return blocked('key');
   stage='dns';
   to=await target(addressOf(job.to).split('@')[1],dns,4);
   stage='manual-probe';
   const probe=await run({action:'probe',host,...to});
   if(refused(probe))return suspend(probe);
   if(probe.state!=='connected'){
    if(probe.code>=400&&probe.code<600)return {...probe,state:'blocked',temporary:probe.code<500};
    return blocked(probe.stage==='tls'?'tls':'manual-probe');
   }
   if(!internet4(probe.observed))return blocked('manual-no-echo');
   bind4=probe.bound;source=probe.observed;until=clock()+90000;
   stage='records';
   const report=await inspect({domain,host,ip:source},signer,dns);
   for(const k of ['PTR','DKIM','DMARC'])if(report.checks.find(r=>r.name===k)?.state!=='ok')return blocked('manual-'+k);
   if(!report.inbound?.length||report.inbound.some(x=>!x))return blocked('manual-mx');
   const spf=(await dns.resolveTxt(domain)).map(x=>x.join('')).filter(s=>/^v=spf1(?:\s|$)/i.test(s));
   if(spf.length!==1)return blocked('manual-spf');
   const taggedPolicy=spf[0]===manualSPF(domain)&&report.inbound.every(n=>/^route[123]\.mx\.cloudflare\.net$/.test(n));
   if(cfg.mode==='spf'){
    if(!taggedPolicy)return blocked('manual-spf');
    stage='manual-observer';
    let confirmation;
    try{confirmation=await observeSPF(root,row.address,transport)}
    catch(e){
     if(e.message==='gate-denied')return suspend(blocked('manual-credential'));
     return blocked(stage);
    }
    if(confirmation!==source)return suspend(blocked('source'));
   }else{
    // An explicit DKIM-only sender can coexist with the zone's tagged policy.
    // It never creates an A record, requests a tag, or retries a failed SPF job.
    if(taggedPolicy&&/(?:^|\+)srb[0-9a-f]{32}@/.test(row.address))return blocked('manual-spf');
    if(!taggedPolicy&&spf[0]!==originalSPF&&report.checks.find(r=>r.name==='SPF')?.state!=='ok')return blocked('manual-spf');
   }
   stage='render';
   const rendered=await run({action:'render',job});
   const bytes=seal(Buffer.from(rendered.wire,'base64'),domain,signer);
   if(!await aligned(bytes,row.address,{lookup:n=>dns.resolveTxt(n)}))return blocked('manual-DKIM');
   wire=bytes.toString('base64');
  }catch{return blocked(stage)}
  let outcome;
  async function send(envelope){
   if((await enabled(row.address,row.owner))?.revision!==cfg.revision)return blocked('route');
   if(clock()>=until)return blocked('manual-expired');
   if(cfg.mode==='spf')await remember({box:vault(root),exec,row,envelope,to:job.to,now:clock()});
   if(clock()>=until)return blocked('manual-expired');
   // The SMTP helper compares the second post-TLS EHLO with the address
   // validated above before sending MAIL FROM. Header From is unchanged.
   try{outcome=await run({action:'deliver',...to,bind4,host:'['+source+']',source,homeUntil:until,from:envelope,to:job.to,wire})}
   catch{outcome={state:'uncertain',stage:'helper'}}
   return outcome;
  }
  let result;
  try{
   result=cfg.mode==='spf'?await withAuthorization({root,first,exec,dns,clock,source,address:row.address,until,request,transport},send):await send(row.address);
  }catch(e){
   // A DNS cleanup error after SMTP acceptance must not cause a duplicate.
   if(!outcome&&cfg.mode==='spf'&&['dns-401','dns-403','gate-denied'].includes(e.message))
    return suspend(blocked('manual-credential'));
   result=outcome?{...outcome,cleanupFailed:true}:blocked('manual-spf');
  }
  if(['source','home-change'].includes(result.stage)||refused(result)||result.cleanupFailed)
   await stop(row.address,row.owner,cfg.revision);
  const detail={'home-change':'source','home-expired':'manual-expired','home-unknown':'manual-no-echo'};
  return {...result,temporary:result.state==='deferred'&&result.code>=400&&result.code<500,stage:detail[result.stage]||result.stage,state:result.state==='deferred'?'blocked':result.state};
 }
 return {list,configure,deliver};
}
