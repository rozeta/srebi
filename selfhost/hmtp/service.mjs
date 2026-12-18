import {parsePin} from './ack.mjs';
import {existsSync,readFileSync} from 'node:fs';
import {join as localPath} from 'node:path';
import {codecs} from '../security/storage.mjs';
import {domainName} from '../../core/mail-api.mjs';
import {keys,seal,bad} from '../direct/mail.mjs';
import {installed6} from '../direct/ip.mjs';
import {internet4} from '../direct/dns.mjs';
import {networkInterfaces} from 'node:os';
import {httpKey,envelope} from './signature.mjs';
import {endpoint,transfer,discover} from './client.mjs';
import {trial} from './trial.mjs';

export function service({db,root,dns,run,allow,clock,locate=endpoint,send=transfer}){
  const first=(q,...args)=>db.prepare(q).bind(...args).first();
  const change=(q,...args)=>db.prepare(q).bind(...args).run();
  const find=dom=>first('SELECT * FROM http_routes WHERE domain=?',dom);
  async function enabled(){
    if(!allow)return [];
    const a=await db.prepare('SELECT domain FROM http_routes WHERE active=1').bind().all();
    return a.results.map(v=>v.domain);
  }
  let trialBusy=false,lastTrial=-Infinity;
  async function special(action,body){
    if(action==='interfaces')return {
      publicIPv4:Object.values(networkInterfaces()).flat().filter(a=>!a.internal&&internet4(a.address)).length,
      publicIPv6:installed6().length
    };
    if(action==='trial'){
      if(trialBusy||clock()-lastTrial<5000)bad('시험이 진행 중이거나 너무 빨라요. 잠시 뒤 시도하세요.',429);
      trialBusy=true;lastTrial=clock();
      try{return await trial()}catch{bad('실험을 완료하지 못했어요. Python 3.10 이상, OpenSSL, 로컬 통신을 확인하세요.',503)}
      finally{trialBusy=false}
    }
    if(action==='advertised'){
      if(body.consent!==true)bad('공개 DNS 확인에 동의해 주세요.');
      const domain=domainName(body.recipientDomain);
      const [svc,mx]=await Promise.allSettled([discover(domain),dns.resolveMx(domain)]);
      return {domain,service:svc.status==='fulfilled'?(svc.value?'advertised':'absent'):
        svc.reason?.status===422?'unsupported':'unknown',host:svc.value||null,
        mx:mx.status==='fulfilled'?(mx.value.some(v=>v.exchange&&v.exchange!=='.')?'listed':'none'):['ENODATA','ENOTFOUND'].includes(mx.reason?.code)?'none':'unknown'};
    }
    bad('이 작업을 사용할 수 없어요.',404);
  }
  function records(domain,k,h){
    return [{name:k.selector+'._domainkey.'+domain,value:'v=DKIM1; k=rsa; p='+k.publicData},
      {name:h.selector+'._domainkey.'+domain,value:h.record}];
  }
  async function check(rr){
    return Promise.all(rr.map(async r=>{
      try{
        const a=await dns.resolveTxt(r.name);
        return a.length===1&&a[0].join('').replace(/\s/g,'')===r.value.replace(/\s/g,'')?'ok':'pending';
      }catch(e){return ['ENODATA','ENOTFOUND'].includes(e.code)?'pending':'unknown'}
    }));
  }
  async function handle(action,body,domain){
    const old=await find(domain);
    if(action==='http-disable'){
      await change('UPDATE http_routes SET active=0 WHERE domain=?',domain);
      await change("UPDATE outgoing SET state='blocked',detail='HMTP 발송 중지',payload=NULL,http_body=NULL,updated=? WHERE lane='hmtp' AND state IN ('queued','deferred') AND substr(address,instr(address,'@')+1)=?",clock(),domain);
      return {enabled:false};
    }
    if(!['http-status','http-plan','http-check','http-enable'].includes(action))bad('알 수 없는 작업이에요.',404);
    if(!old&&action==='http-status')return {enabled:false,rr:[]};
    const create=action==='http-plan'&&!old;
    if(!old&&!create)bad('먼저 서명 키를 준비하세요.',409);
    const smtp=await first('SELECT domain FROM direct_routes WHERE domain=?',domain);
    const k=await keys(root,domain,create&&!smtp);
    const h=await httpKey(root,domain,create);
    if(old&&(old.selector!==h.selector||old.dkim!==k.selector))bad('기존 서명 키와 달라요. 백업을 확인하세요.',409);
    if(create)await change('INSERT OR IGNORE INTO http_routes VALUES(?,?,?,0)',domain,h.selector,k.selector);
    const rr=records(domain,k,h);
    const states=['http-check','http-enable'].includes(action)?await check(rr):[];
    if(action==='http-enable'){
      if(body.approved!==true||states.some(v=>v!=='ok'))bad('두 공개키 게시 및 발송 동의를 먼저 확인하세요.',409);
      await change('UPDATE http_routes SET active=1 WHERE domain=? AND selector=? AND dkim=?',domain,h.selector,k.selector);
    }
    return {rr,states,enabled:action==='http-enable'||!!old?.active};
  }
  async function deliver(row){
    const domain=row.address.split('@')[1],cfg=await find(domain);
    if(!cfg?.active)return {state:'blocked',stage:'hmtp-route'};
    let k,h;
    try{k=await keys(root,domain);h=await httpKey(root,domain)}catch{return {state:'blocked',stage:'key'}}
    if(cfg.selector!==h.selector||cfg.dkim!==k.selector)return {state:'blocked',stage:'key'};
    const checkResult=await check(records(domain,k,h));
    if(checkResult.includes('pending'))return {state:'blocked',stage:'records'};
    if(checkResult.includes('unknown'))return {state:'deferred',stage:'dns'};
    const job={...JSON.parse(row.payload),from:row.address,id:row.id,created:row.created};
    let dest;
    try{dest=await locate(job.to.split('@')[1],dns)}
    catch(e){return {state:[400,422].includes(e.status)?'blocked':'deferred',stage:'hmtp-discovery'}}
    if(!dest)return {state:'blocked',stage:'hmtp-absent'};
    if(row.http_peer&&row.http_peer!==dest.host)return {state:'blocked',stage:'hmtp-route'};
    let body;
    if(row.http_body)body=Buffer.from(row.http_body);
    else{
      try{
        const raw=await run({action:'render',job});
        const wire=seal(Buffer.from(raw.wire,'base64'),domain,k);
        body=envelope(job.from,job.to,wire);
      }catch{return {state:'blocked',stage:'render'}}
      const stored=await change("UPDATE outgoing SET http_body=?,http_peer=? WHERE id=? AND lease=? AND state='processing'",codecs(root).encode('hmtp',row.id,row.address,body.toString('utf8')),dest.host,row.id,row.lease);
      if(!stored.meta.changes)return {state:'blocked',stage:'hmtp-route'};
    }
    if(!(await find(domain))?.active)return {state:'blocked',stage:'hmtp-route'};
    let receiptPin;
    try{
      const file=localPath(root,'receipt-pins.json');
      if(existsSync(file)){
        const pins=JSON.parse(readFileSync(file,'utf8')),recipient=job.to.split('@')[1];
        if(!pins||Array.isArray(pins)||typeof pins!=='object')throw Error();
        if(Object.hasOwn(pins,recipient))receiptPin=parsePin(pins[recipient]);
      }
    }catch{return {state:'blocked',stage:'hmtp-receipt'}}
    try{return await send({dest,body,from:job.from,to:job.to,signer:h,receiptPin})}
    catch{return {state:'uncertain',stage:'hmtp-send'}}
  }
  return {deliver,handle,special,enabled};
}
