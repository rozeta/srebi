import {recoverRecord} from './temporary-spf.mjs';
import {notices} from './reports.mjs';
import {manualSender} from './manual.mjs';
import {codecs} from '../security/storage.mjs';
import {respond} from './permission.mjs';
import {homeApproval,updateRequest} from './home.mjs';
import {readGateway} from './gateway.mjs';
import {readiness} from './readiness.mjs';
import {standardTrial} from '../receive/standard-trial.mjs';
import {nativeTrial} from '../receive/trial.mjs';
import {service} from '../hmtp/service.mjs';
import {internet6,normalized,installed6} from './ip.mjs';
import {bad,keys,python,seal} from './mail.mjs';
import {config,inspect,plan,probeIdentity,resolver,target} from './dns.mjs';
import {createLab} from './lab.mjs';
import {domainName} from '../../core/mail-api.mjs';

const stages={
  'manual-observer':'Cloudflare에서 발신 IPv4를 대조할 수 없어 전송 전에 중지했어요',
  'manual-no-echo':'암호화 연결은 성공했지만 발신 IP를 확정할 수 없어 전송 전에 멈췄어요. 주소와 본문은 전송하지 않았어요',
  'manual-probe':'상대 서버에서 암호화 연결 또는 현재 발신 IP를 확인할 수 없어요',
  'manual-expired':'발신 확인 시간 만료 · 다시 검토하세요',
  'manual-PTR':'현재 공인 IP의 역방향 DNS가 일치하지 않아요',
  'manual-DKIM':'발신 서명과 공개키가 일치하지 않아요',
  'manual-DMARC':'발신 도메인의 DMARC 확인이 필요해요',
  'manual-mx':'답장 받을 도메인의 MX를 확인하세요',
  'manual-spf':'SPF 설정 또는 임시 발신 권한 확인 실패',
  'manual-credential':'Cloudflare가 DNS 접근을 거절해 개별 발송을 중지했어요. 직접 발송 설정에서 토큰 만료일과 권한을 확인하세요.',
  'home-expired':'유동 IP 확인 기간 만료 · 회선 확인 필요','home-dns':'유동 IP 또는 DNS 변경 · 대기 중',
  'home-unknown':'상대 서버가 현재 발신 IP를 알려주지 않아 중지','home-change':'유동 IP 변경 · 발송 보류',
  'hmtp-receipt':'서명된 수신 확인을 검증하지 못했어요','hmtp-verified':'수신 서버의 저장 확인 서명 검증 완료',
  'hmtp-discovery':'HMTP 수신 설정 확인','hmtp-absent':'상대 도메인에 사용 가능한 HMTP 경로가 없어요. SMTP로 보내지 않았어요.',
  'hmtp-size':'HMTP 수신 크기 제한','hmtp-route':'HMTP 설정 변경','hmtp-send':'HMTP 전송 응답',
  connect:'수신 서버 연결',ehlo:'서버 인사',tls:'TLS 인증',sender:'발신 주소',recipient:'수신 주소',
  data:'본문 요청',final:'본문 전송 후 응답',source:'발송 IP 불일치',address:'주소 제한',
  dns:'DNS 조회',records:'도메인 인증 재확인',route:'회선 변경',render:'메일 생성',helper:'전송 프로세스',
  stopped:'직접 발송 중지', key:'서명 키',crash:'중단된 전송',expired:'재시도 기한 만료'
};
export function explain(r){
  const hints={
    '5.3.4':'상대 서버의 전체 메일 용량 한도를 넘었어요. 첨부를 나눠 보내세요.',
    '4.7.23':'역방향 DNS와 실제 발송 IP 일치 여부를 확인하세요.',
    '5.7.25':'발신 IP의 PTR과 정방향 DNS가 맞지 않아요.',
    '5.7.26':'발신 도메인의 SPF, DKIM, DMARC 인증을 확인하세요.',
    '4.7.28':'Gmail이 발송량을 일시 제한했어요. 별도 재전송을 피하세요.',
    '5.7.28':'Gmail이 이 IP의 원치 않는 메일을 감지했어요. 발송을 중지하고 계정과 회선을 점검하세요.',
    '5.7.1':'정책이나 형식 문제일 수 있어요. 이 코드만으로 IP 차단 여부를 알 수 없어요.'
  };
  const note=r.google?(r.reason==='direct-policy'?'Gmail이 이 IP의 직접 발송을 허용하지 않아요. 통신사에 발송 정책을 문의하세요.':hints[r.enhanced]):'';
  return [stages[r.stage]||'전송',r.code||'',r.enhanced||'',note,r.temporary?'일시 거절 · 자동 재전송 없음 · 상대가 안내한 대기 시간이 지난 뒤 직접 검토하세요':'',r.cleanupFailed?'임시 DNS 정리 확인 필요 · 개별 발송 중지':''].filter(Boolean).join(' · ');
}
export function nextResult(r,n,created,now){
  if(r.state!=='deferred')return {...r,due:0};
  const due=now+Math.min(360,30*2**Math.min(n,4))*60000;
  if(due>created+4*86400000)return {state:'failed',stage:'expired',due:0};
  return {...r,due};
}
export function engine({db,root,dns=resolver,run=python,clock=Date.now,allow=true,smtpOnly=false,locate,send,spfRequest,ipRequest}){
  const http=smtpOnly?null:service({db,root,dns,run,allow,locate,send,clock});
  const first=(q,...a)=>db.prepare(q).bind(...a).first();
  const rows=async(q,...a)=>(await db.prepare(q).bind(...a).all()).results;
  const exec=(q,...a)=>db.prepare(q).bind(...a).run();
  const manual=manualSender({root,dns,run,clock,first,rows,exec,allow,smtpOnly,request:spfRequest,transport:ipRequest});
  const route=async domain=>first("SELECT * FROM direct_routes WHERE domain=?",domain);
  const inDate=r=>r?.profile!=='home'||r.until_ms>clock();
  const active=async()=>allow?(await rows("SELECT domain FROM direct_routes WHERE active=1 AND (profile='fixed' OR until_ms>?)",clock())).map(r=>r.domain):[];
  let nativeBusy=false,lastNative=-Infinity;
  let nextCleanup=0,busy=false,lastGateway=-Infinity,lastProbe=-Infinity,lab,labBusy=false;
  async function handle(action,body,owner){
    if(!allow)bad('현재 Postfix 발송 모드예요. 이중 발송 방지를 위해 로컬 직접 발송은 꺼져 있어요.',409);
    if(smtpOnly&&(action.startsWith('http-')||['trial','interfaces','advertised','lab','line-request','line-proof'].includes(action)))bad('일반 SMTP 전용 모드입니다.',409);
    if(['trial','interfaces','advertised'].includes(action))return http.special(action,body);
    if(action==='gateway'){
      if(body.consent!==true)bad('공유기 외부 주소 조회 동의가 필요해요.');
      if(clock()-lastGateway<30000)bad('30초 뒤 다시 확인하세요.',429);
      lastGateway=clock();
      return readGateway();
    }
    if(['native-trial','standard-trial','home-trial','travel-trial','origin-trial'].includes(action)){
      if(nativeBusy||clock()-lastNative<5000)bad('왕복 시험이 진행 중이거나 너무 빨라요.',429);
      nativeBusy=true;lastNative=clock();
      try{
       if(action==='origin-trial'){
        const {originTrial}=await import('../origin/trial.mjs');
        return await originTrial();
       }
       if(action==='travel-trial'){
        if(process.platform==='win32')bad('이동 메일함 시험은 macOS와 Linux에서 지원해요.',503);
        const {travelTrial}=await import('../travel/trial.mjs');
        return await travelTrial();
       }
       return await (action==='native-trial'?nativeTrial():standardTrial({home:action==='home-trial'}))}catch{bad(['origin-trial','travel-trial'].includes(action)?'이 시험에는 macOS 또는 Linux와 Python, OpenSSL이 필요해요.':'왕복 시험을 마치지 못했어요. Python 및 OpenSSL을 확인하세요.',503)}
      finally{nativeBusy=false}
    }
    if(action==='lab'){
      if(labBusy)bad('이미 실험이 진행 중이에요.',409);
      labBusy=true;
      try{lab??=createLab();return await lab(body.action)}finally{labBusy=false}
    }
    const domain=domainName(body.domain);
    if(action==='standard-status')return readiness({domain,first,owner,dns,now:clock(),consent:body.dns===true});
    if(!await first('SELECT domain FROM domains WHERE domain=? AND owner=?',domain,owner))
      bad('도메인 소유권을 먼저 확인하세요.',403);
    if(action.startsWith('http-'))return http.handle(action,body,domain);
    if(action.startsWith('manual-'))return manual.configure(action,body,owner,domain);
    const old=await route(domain);
    if(['line-request','line-proof'].includes(action)){
      if(old?.profile==='home')bad('기존 회선 실험은 고정 IP 전용입니다.',409);
      if(!old)bad('먼저 직접 발송에서 내 도메인의 DNS 안내를 생성하세요.',409);
      const k=await keys(root,domain);
      if(k.selector!==old.selector)bad('서명키가 변경됐어요.',409);
      const route={domain,host:old.host,ip:old.ip,selector:old.selector};
      if(action==='line-request')return route;
      if(body.approved!==true||!body.challenge||domainName(body.isp)!==body.challenge.isp)
        bad('통신사와 일회용 서명 요청을 직접 확인하세요.');
      return respond(body.challenge,route,k,clock());
    }
    if(action==='home-pause'){
      if(old?.profile!=='home'||body.approved!==true)bad('유동 회선 중지만 허용돼요.',409);
      await exec("UPDATE direct_routes SET active=0,until_ms=0 WHERE domain=? AND profile='home'",domain);
      return {domain,enabled:false,retained:true};
    }
    if(action==='status')return {domain,profile:old?.profile||'fixed',until:old?.until_ms||0,enabled:!!old?.active&&inDate(old),ip:old?.ip||'',host:old?.host||'mail.'+domain};
    if(action==='disable'){
      await exec('UPDATE direct_routes SET active=0 WHERE domain=?',domain);
      await exec("UPDATE outgoing SET state='blocked',detail=?,payload=NULL,updated=? WHERE lane='direct' AND state IN ('queued','deferred') AND substr(address,instr(address,'@')+1)=?",stages.stopped,clock(),domain);
      return {domain,enabled:false};
    }
    if(action==='probe'){
      if(body.consent!==true)bad('회선 연결 시험은 명시적인 동의가 필요해요.');
      // Omission is the original Gmail-only API contract. The UI requires
      // an explicit target. Never expand a partial result into a second probe.
      const receiver=body.receiver===undefined?'gmail.com':body.receiver;
      if(!['gmail.com','naver.com','outlook.com','yahoo.com'].includes(receiver))bad('회선 검사 대상 한 곳을 선택하세요.');
      if(body.family!==undefined&&![4,6].includes(body.family))bad('IPv4 또는 IPv6를 선택하세요.');
      const host=domainName(body.host||'mail.'+domain);
      if(!host.endsWith('.'+domain))bad('현재 도메인 소속의 호스트를 사용하세요.');
      const source=body.family===6?normalized(body.ip):null;
      if(body.family===6&&(!internet6(source)||!installed6().includes(source)))bad('입력한 공인 IPv6가 이 기기에 할당되어 있지 않아요.');
      if(clock()-lastProbe<30000)bad('30초 뒤 다시 확인하세요.',429);
      lastProbe=clock();
      let mx;
      try{mx=await target(receiver,dns,source?6:4)}catch{return {state:'unknown',detail:'선택한 수신처의 MX 조회 실패'};}
      try{
        const r=await run({action:'probe',host,...mx,source});
        const result={receiver,state:r.state,detail:explain(r),observed:r.observed||null};
        if(r.state==='connected'&&['echo','interface','ptr','silent','invalid','ambiguous'].includes(r.evidence))
          result.evidence=r.evidence;
        if(body.checkPtr===true&&r.state==='connected'){
          result.ptr=await probeIdentity(r.observed,body,dns);
          if(result.ptr.state==='unobserved')result.observed=null;
        }
        return result;
      }catch{return {state:'unknown',detail:'Python 3.10 이상과 시스템 인증서를 확인하세요.'}}
    }
    if(!['plan','check','enable'].includes(action))bad('알 수 없는 작업이에요.',404);
    const c=config(domain,body);
    const profile=c.profile||'fixed';
    if(old&&old.profile!==profile)bad('유동 회선은 기존 경로가 없는 별도 하위 도메인에서만 설정하세요.',409);
    if(profile==='home'){
      const parent=domain.slice(domain.indexOf('.')+1);
      if(!await first('SELECT domain FROM domains WHERE domain=? AND owner=?',parent,owner))
        bad('기존 도메인과 시험용 하위 도메인을 각각 인증하세요.',403);
    }
    if(old?.active&&inDate(old)&&(old.ip!==c.ip||old.host!==c.host))bad('기존 직접 발송을 먼저 중지한 다음 설정을 변경하세요.',409);
    const k=await keys(root,domain,action==='plan'&&!old);
    if(old&&old.selector!==k.selector)bad('기존 서명키와 기기의 키가 달라요. 백업을 확인하세요.',409);
    if(action==='plan'){
      const running=!!old?.active&&inDate(old);
      if(!running){
        const changed=await exec(`INSERT INTO direct_routes(domain,host,ip,selector,active,profile,until_ms) VALUES(?,?,?,?,0,?,0)
          ON CONFLICT(domain) DO UPDATE SET host=excluded.host,ip=excluded.ip,active=0,until_ms=0
          WHERE direct_routes.profile=excluded.profile AND (direct_routes.active=0 OR (direct_routes.profile='home' AND direct_routes.until_ms<=?))`,
          domain,c.host,c.ip,k.selector,profile,clock());
        if(!changed.meta.changes)bad('설정이 변경됐어요. 다시 확인하세요.',409);
      }
      const request=profile==='home'&&old&&old.ip!==c.ip?updateRequest(c,old.ip):null;
      return {...plan(c,k),enabled:running,...(request?{updateRequest:request}:{})};
    }
    if(!old||old.ip!==c.ip||old.host!==c.host)bad('변경한 설정으로 먼저 DNS 안내를 생성하세요.',409);
    const duration=action==='enable'&&profile==='home'?homeApproval(body):0;
    const report=await inspect(c,k,dns);
    let until=old.until_ms;
    if(action==='enable'){
      if((await manual.list(owner)).some(r=>r.address.endsWith('@'+domain)))bad('다른 발송 방식으로 바꾸려면 주소별 개별 발송을 먼저 꺼 주세요.',409);
      if(body.approved!==true)bad('통신사에서 허용한 회선인지 확인하세요.');
      if(internet6(c.ip)&&!installed6().includes(c.ip))bad('이 컴퓨터에 할당된 고정 IPv6가 필요해요.',409);
      if(!report.dnsReady)bad('DNS 검증을 마친 뒤 켤 수 있어요.',409);
      try{await run({action:'render',job:{id:crypto.randomUUID(),created:clock(),from:'check@'+domain,to:'local@example.invalid',subject:'로컬 확인',body:'Test',attachments:[]}})}
      catch{bad('Python 3.10 이상이 필요해요.',409)}
      until=duration?clock()+duration:0;
      const r=await exec('UPDATE direct_routes SET active=1,until_ms=? WHERE domain=? AND ip=? AND host=? AND selector=? AND profile=?',until,domain,c.ip,c.host,k.selector,profile);
      if(duration&&r.meta.changes)await exec("UPDATE outgoing SET due=? WHERE lane='direct' AND state='deferred' AND substr(address,instr(address,'@')+1)=? AND detail IN (?,?,?)",clock(),domain,stages['home-change'],stages['home-expired'],stages['home-dns']);
      if(!r.meta.changes)bad('설정이 바뀌었어요. 다시 확인하세요.',409);
    }
    return {...report,until,enabled:action==='enable'||(!!old.active&&inDate(old))};
  }
  async function deliver(row){
    const domain=row.address.split('@')[1];
    const cfg=await route(domain);
    if(cfg?.profile==='home'&&(!cfg.active||!inDate(cfg)))return {state:'deferred',stage:'home-expired'};
    if(!cfg?.active)return {state:'blocked',stage:'route'};
    const c=config(domain,cfg);
    if(internet6(c.ip)&&!installed6().includes(c.ip))return {state:'blocked',stage:'source'};
    let k;
    try{k=await keys(root,domain)}catch{return {state:'blocked',stage:'key'}}
    if(k.selector!==cfg.selector)return {state:'blocked',stage:'key'};
    const report=await inspect(c,k,dns);
    if(cfg.profile==='home'&&!report.dnsReady)return {state:'deferred',stage:'home-dns'};
    if(report.checks.some(x=>x.state==='pending'))return {state:'blocked',stage:'records'};
    if(!report.dnsReady)return {state:'deferred',stage:'dns'};
    const job={...JSON.parse(row.payload),id:row.id,from:row.address,created:row.created};
    let to;
    try{to=await target(job.to.split('@')[1],dns,internet6(c.ip)?6:4)}
    catch(err){return {state:err.code===422||err.code===400?'blocked':err.code==='ENOTFOUND'?'failed':'deferred',stage:'dns'}}
    let wire;
    try{
      const result=await run({action:'render',job});
      wire=seal(Buffer.from(result.wire,'base64'),domain,k).toString('base64');
    }catch{return {state:'blocked',stage:'render'}}
    const current=await route(domain);
    if(cfg.profile==='home'&&(!current?.active||!inDate(current)||current.ip!==c.ip||current.until_ms!==cfg.until_ms))
      return {state:'deferred',stage:'home-change'};
    if(!current?.active||current.ip!==c.ip||current.host!==c.host||current.selector!==k.selector)
      return {state:'blocked',stage:'route'};
    let result;
    try{result=await run({action:'deliver',...to,host:c.host,source:c.ip,...(cfg.profile==='home'?{homeUntil:cfg.until_ms}:{}),from:job.from,to:job.to,wire})}
    catch{return {state:'uncertain',stage:'helper'}}
    if(cfg.profile==='home'&&['home-expired','home-change'].includes(result.stage)){
      // Do not stop a newer approval if it changed during the TLS greeting.
      await exec("UPDATE direct_routes SET active=0 WHERE domain=? AND profile='home' AND ip=? AND until_ms=?",domain,c.ip,cfg.until_ms);
    }
    return result;
  }
  async function tick(){
    if(busy||!allow)return;
    busy=true;
    try{
      const now=clock();
      // Manual approvals are single-use, including across restarts and old queues.
      await exec("UPDATE outgoing SET state='blocked',detail='개별 발송 재검토 필요',payload=NULL,due=0,updated=? WHERE lane='manual' AND state='deferred'",now);
      const lanes=smtpOnly?"lane IN ('direct','manual')":"lane IN ('direct','hmtp','manual')";
      await exec("UPDATE outgoing SET state='uncertain',detail=?,payload=NULL,http_body=NULL WHERE "+lanes+" AND state='processing' AND updated<?",stages.crash,now-600000);
      const lease=crypto.randomUUID();
      const row=await first("UPDATE outgoing SET lease=?,state='processing',updated=? WHERE id=(SELECT id FROM outgoing WHERE "+lanes+" AND state IN ('queued','deferred') AND due<=? ORDER BY created LIMIT 1) AND state IN ('queued','deferred') RETURNING *",lease,now,now);
      if(!row){
        if(!smtpOnly&&now>=nextCleanup){
          nextCleanup=now+300000;
          try{await recoverRecord({root,first,exec,clock,request:spfRequest})}
          catch{console.warn('임시 SPF 레코드를 정리하지 못했어요. DNS 권한과 setup-spf cleanup을 확인하세요.')}
        }
        return;
      }
      const modern=row.lane==='hmtp';
      try{
        const storage=codecs(root);
        row.payload=storage.decode('out',row.id,row.address,row.payload);
        if(row.http_body)row.http_body=storage.decode('hmtp',row.id,row.address,row.http_body);
      }catch{
        await exec("UPDATE outgoing SET state='blocked',detail='보호 저장소 읽기 오류',lease=NULL WHERE id=? AND lease=?",row.id,lease);
        return;
      }
      const raw=row.lane==='manual'?await manual.deliver(row):clock()-row.created>=(modern?20*3600000:4*86400000)?{state:'failed',stage:'expired'}:await (modern?http.deliver(row):deliver(row));
      const result=nextResult(raw,row.tries,row.created,clock());
      // A provider's explicit IP refusal or observed address mismatch needs a human review.
      // Do not keep dispatching queued letters through the same identity.
      if(row.lane!=='manual'&&(result.stage==='source'||(result.google&&(result.enhanced==='5.7.28'||result.reason==='direct-policy')))){
        const domain=row.address.split('@')[1];
        await handle('disable',{domain},row.owner);
      }
      if(modern&&result.due>row.created+20*3600000)Object.assign(result,{state:'failed',stage:'expired',due:0});
      const keep=result.state==='deferred';
      await exec("UPDATE outgoing SET state=?,detail=?,payload=CASE WHEN ? THEN payload ELSE NULL END,http_body=CASE WHEN ? THEN http_body ELSE NULL END,tries=tries+1,due=?,updated=? WHERE id=? AND lease=? AND state='processing'",result.state,explain(result),keep?1:0,keep?1:0,result.due,clock(),row.id,lease);
      return result;
    }finally{busy=false}
  }
  return {handle,active,tick,allow,smtpOnly,manual:manual.list,notices:owner=>notices(rows,owner,clock()),modern:http?.enabled|| (async()=>[])};
}
