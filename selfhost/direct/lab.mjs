// Local-only, isolated test bench. No user keys, accounts, DNS, sockets or persistent state.
import {createHash,generateKeyPairSync} from 'node:crypto';
import {bad} from './mail.mjs';
import {provider,respond,checkReceipt} from './permission.mjs';
export function createLab(){
  const {privateKey:key,publicKey}=generateKeyPairSync('ed25519');
  const {privateKey:device,publicKey:dkim}=generateKeyPairSync('rsa',{modulusLength:2048});
  const pub=dkim.export({type:'spki',format:'der'});
  const selector='pr'+createHash('sha256').update(pub).digest('hex').slice(0,12);
  const isp='network.example',ip='93.184.216.34',host='mail.example.org',domain='example.org';
  const route={selector,domain,ip,host},session={line:'test-line',ip,epoch:'A',eligible:true,dedicated:true};
  const flow={source:ip,destinationPort:25,protocol:'tcp'};
  const dns={resolve4:async()=>[ip],reverse:async()=>[host],resolveTxt:async()=>[['v=DKIM1; k=rsa; p='+pub.toString('base64')]]};
  let now,carrier,grant,proof,used,events,serial=0;
  const add=(label,result)=>{events.unshift({id:++serial,label,result});events.length=Math.min(events.length,7)};
  function reset(){
    now=Date.now();used=0;grant=null;proof=null;events=[];
    carrier=provider({isp,key,dns,connections:2,ttl:3600000,now:()=>now});
    add('모의 회선 준비 완료','waiting');
  }
  reset();
  return async action=>{
    if(action==='reset')reset();
    else if(action==='verify'){
      const c=carrier.issue(session,route);
      proof=respond(c,route,{key:device,selector},now);
      grant=await carrier.approve(session,proof);
      if(!checkReceipt(grant,publicKey,c,now))bad('실험 영수증 검증에 실패했어요.',409);
      add('서명과 회선 확인 완료 · 1시간 허용','pass');
    }else if(action==='connect'){
      if(carrier.admit(session,flow)){used++;add('25번 연결 허용 · 모의 판정','pass')}
      else add(!grant?'승인 없이 요청해 차단':grant.receipt.until<=now?'허용 기한이 지나 차단':'하루 연결 한도에 도달해 차단','stop');
    }else if(action==='replay'){
      if(!proof)bad('먼저 회선을 인증하세요.');
      let failed=false;
      try{await carrier.approve(session,proof)}catch{failed=true}
      add(failed?'같은 서명을 다시 제출해 거절':'서명 재사용 감지 실패',failed?'stop':'waiting');
    }else if(action==='expire'){
      if(!grant||grant.receipt.until<=now)bad('활성 허가가 없어요.');
      now=grant.receipt.until;add('모의 시계를 허가 만료 시점으로 이동','waiting');
    }else if(action==='revoke'){
      carrier.revoke(session.line);grant=null;add('통신사가 허가를 회수했어요','stop');
    }else if(action!=='status')bad('지원하지 않는 실험이에요.');
    const valid=!!grant&&grant.receipt.until>now;
    const state=!grant?'승인 대기':!valid?'기한 만료':used===2?'한도 소진':'연결 허용';
    return {simulation:true,state,valid,used,canReplay:!!proof,events:[...events]};
  };
}
