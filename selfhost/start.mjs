import {pipeline} from 'node:stream/promises';
import {createReadStream} from 'node:fs';
import {shield,assets} from './local-ui.mjs';
import {resolve} from 'node:path';
import {peerService} from './peer/service.mjs';
import {systemDNS} from './direct/dns.mjs';
import {smtpOriginals} from './receive/originals.mjs';
import {inspectLibrary} from './receive/library.mjs';
import {broker} from './ai/broker.mjs';
import {checkAttachments} from './security/antivirus.mjs';
import {inspectDocument} from './security/document.mjs';
import {init,vault} from './security/vault.mjs';
import {space,recovery} from './security/recovery.mjs';
import {secureStore,codecs} from './security/storage.mjs';
import {trial as checkContinuity} from './cloud/trial.mjs';
import {startCloud} from './cloud/start.mjs';
import {linkSPF} from './cloud/link-spf.mjs';
import {pairing} from './security/pair.mjs';
process.umask(0o077);
import {engine} from "./direct/engine.mjs";
import http from "node:http";
import {spawn} from "node:child_process";
import {randomBytes} from "node:crypto";
import {backups} from './backup/service.mjs';
import {maintenance} from './maintenance.mjs';
import {openStore} from "./store.mjs";
import {mailApi} from "../core/mail-api.mjs";
const data=resolve(process.env.POSTROOM_DATA||"./postroom-data");
const desktop=process.env.SREBI_DESKTOP==='1';
const smtpOnly=process.argv.includes('--smtp-only');
if(smtpOnly&&process.env.POSTROOM_BRIDGE_KEY)throw Error('SMTP 전용 모드에서는 기존 브리지 환경을 분리하세요.');
const managed=desktop||process.env.SREBI_COMPANION==='1';
if(managed&&(!process.send||!process.connected))throw Error('Desktop launcher required');
const ticket=desktop?randomBytes(32).toString('hex'):'';
if(managed)process.once('disconnect',()=>process.exit(0));
init(data);
const db=openStore(resolve(data,"postroom.sqlite"));
secureStore(data);
const storage=codecs(data),cloud=smtpOnly?null:startCloud(data),protectedCopy=recovery(data);
const backupService=backups(data);
const monitor=maintenance({db,root:data,primary:cloud?.primary});
const smtpArchive=smtpOriginals(db,data,(id,addr)=>protectedCopy.canExport(id,addr,true));
const inboundOnly=process.env.POSTROOM_INBOUND_ONLY==="1";
const direct=engine({db,root:data,smtpOnly,allow:!process.env.POSTROOM_BRIDGE_KEY||inboundOnly});
const peer=smtpOnly?null:peerService({db,root:data,storage});
const port=Number(process.env.PORT||4317),origin="http://127.0.0.1:"+port;
const paired=pairing(data,origin),ai=broker(origin);
setInterval(ai.sweep,5000).unref();
async function aiRoute(req,res,ui){
 const reply=(status,obj)=>res.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(obj));
 const h=req.headers;
 if(req.method!=='POST'||req.url!==(ui?'/api/v1/local/ai':'/agent/v1')||h['content-type']!=='application/json')return reply(400,{error:'invalid request'});
 if(!ui&&(h.origin||h.referer||h['sec-fetch-site']||!/^[a-f0-9]{64}$/.test(h['x-postroom-process']||'')))return reply(403,{error:'forbidden'});
 const chunks=[];let n=0;
 for await(const b of req){n+=b.length;if(n>165000)return reply(413,{error:'size'});chunks.push(b)}
 const bytes=Buffer.concat(chunks);
 if(ui&&!paired('POST',req.url,h,bytes))return reply(403,{error:'forbidden'});
 let p;try{p=JSON.parse(bytes)}catch{return reply(400,{error:'invalid request'})}
 const ac=new AbortController();
 res.on('close',()=>ac.abort());
 if(ui){
  const addresses=p?.action==='grant'?(await db.prepare('SELECT address FROM mailboxes WHERE owner=?').bind('local-operator').all()).results.map(r=>r.address):[];
  return reply(200,await ai.browser(p,addresses,ac.signal));
 }
 return reply(200,await ai.client(h['x-postroom-process'],p?.name,p?.args,ac.signal));
}
const server=http.createServer(async(req,res)=>{
 try{
  if(desktop&&req.url!=='/agent/v1'&&req.headers['x-srebi-window']!==ticket){
   res.writeHead(403,{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store'}).end('Srebi 앱에서 열어 주세요.');return
  }
  delete req.headers['x-srebi-window'];
  if(!["127.0.0.1:"+port,"localhost:"+port].includes(req.headers.host)){res.writeHead(403).end();return}
  const base="http://"+req.headers.host,url=new URL(req.url,base);
  if(url.origin!==base||!req.url.startsWith('/')||req.url.startsWith('//')){res.writeHead(400).end();return}
  if(base!==origin){if(req.method!=='GET'){res.writeHead(403).end();return}res.writeHead(307,{location:origin+url.pathname}).end();return}
  shield(res);
  // No browser access, state or mailbox identifiers. Authenticate a running
  // loopback process to a repeat invocation of the local launcher.
  const challenge=req.headers['x-srebi-check'];
  if(!managed&&req.method==='HEAD'&&req.url==='/llms.txt'&&!req.headers.origin&&!req.headers['sec-fetch-site']&&
    typeof challenge==='string'&&/^[0-9a-f]{48}$/.test(challenge)){
    res.setHeader('x-srebi-instance',vault(data).fileId('instance-v1|'+origin+'|'+challenge));
  }
  if(url.pathname==='/api/v1/local/ai'||url.pathname==='/agent/v1'){
    await aiRoute(req,res,url.pathname!=='/agent/v1');return;
  }
  if(url.pathname.startsWith("/api/v1/")){
    const headers=new Headers();for(const [k,v] of Object.entries(req.headers)){if(typeof v==="string")headers.set(k,v)}
    if(headers.has("origin") && headers.get("origin")!==base){res.writeHead(403).end();return}
    const big=['/api/v1/local/library','/api/v1/messages','/api/v1/local/recovery','/api/v1/local/document','/api/v1/bridge/receive'].includes(req.url);
    if(big&&req.method==='POST'&&!req.headers['x-postroom-proof']&&!req.headers.authorization){res.writeHead(403).end();return}
    const limit=['/api/v1/local/maintenance','/api/v1/local/spf-link'].includes(req.url)?1024:big?36000000:2500000;
    let n=0,chunks=[];for await(const chunk of req){n+=chunk.length;if(n>limit){res.writeHead(413).end();return}chunks.push(chunk)}
    if(!["GET","POST"].includes(req.method)){res.writeHead(405).end();return}
    if(!url.pathname.startsWith('/api/v1/bridge/')&&!paired(req.method,req.url,req.headers,Buffer.concat(chunks))){
     res.writeHead(403,{"Content-Type":"application/json"}).end(JSON.stringify({error:"등록된 브라우저에서 열어 주세요. 처음이라면 Srebi를 재시작하고 5분 내에 연결하세요."}));return
    }
    if(req.url==='/api/v1/local/backup'&&req.method==='POST'){
     const reply=(n,v)=>res.writeHead(n,{'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify(v));
     if(req.headers.origin!==origin||req.headers['content-type']!=='application/json'||req.headers['x-srebi-home'])return reply(403,{error:'등록된 로컬 브라우저를 사용하세요.'});
     try{
      const {action,prefs,approved}=JSON.parse(Buffer.concat(chunks));
      if(action==='prefs')backupService.remember(prefs);
      else if(approved===true&&action==='recover-standard'){
       await backupService.recoverGoogle(async (file,verified)=>{
        if(res.destroyed)return;
        if(verified)return reply(200,verified);
        res.writeHead(200,{'Content-Type':'application/octet-stream','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});
        await pipeline(createReadStream(file),res);
       });
       return;
      }else if(approved===true&&['connect-standard','use-standard','use-drive','disconnect-drive','disconnect-standard','folder-only','add-folder'].includes(action)){
       await backupService.choose(action);
       if(!action.startsWith('disconnect-')&&action!=='folder-only'){
        backupService.remember(prefs);
        await backupService.tick();
       }
      }else if(approved===true&&action==='now'){
       backupService.remember(prefs);
       await backupService.tick(true);
      }else if(approved===true&&['resume','pause'].includes(action))await backupService.enable(action==='resume');
      else if(action!=='refresh')throw Error();
      return reply(200,backupService.status());
     }catch(err){
      if(res.headersSent||res.destroyed)return res.destroy();
      const message={busy:'진행 중인 백업이나 로그인을 먼저 마치세요.',missing:'이 계정에 일반 모드 백업이 없어요. 다른 계정이나 파일로 복원하세요.',manual:'Drive에서 백업 파일을 직접 받아 복원하세요.',account:'기존에 연결한 Google 계정과 달라요.',access:'Google 로그인을 완료하지 못했어요. 동의 화면과 계정을 확인하세요.',client:'일반 모드가 포함된 데스크톱 앱을 사용하세요.',private:'홈 폴더의 백업과 코드 폴더를 본인만 열 수 있게 설정하세요.'};
      return reply(400,{error:message[err.message]||'백업 상태와 연결을 확인하세요.'});
     }
    }
    if(req.url==='/api/v1/local/maintenance'&&req.method==='POST'){
      const reply=(code,obj)=>res.writeHead(code,{'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify(obj));
      if(req.headers.origin!==origin||req.headers['content-type']!=='application/json')return reply(403,{error:'등록된 브라우저에서 진행하세요.'});
      try{
       await monitor.update(JSON.parse(Buffer.concat(chunks)));
       return reply(200,{ok:true});
      }catch(e){return reply(400,{error:e.message==='cooldown'?'최근 조회 후 1분이 지나면 다시 점검할 수 있어요.':'주소와 점검 동의를 확인하세요.'})}
    }
    if(req.url==='/api/v1/local/library'&&req.method==='POST'){
     try{
      const data=JSON.parse(Buffer.concat(chunks)).data;
      const result=await inspectLibrary(data);
      res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify(result));
     }catch{res.writeHead(400,{'Content-Type':'application/json'}).end(JSON.stringify({error:'파일 크기, 구분 줄, 본문 인코딩을 확인하세요.'}))}
     return;
    }
    if(req.url==='/api/v1/local/document'&&req.method==='POST'){
      const reply=(status,obj)=>res.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(obj));
      let input;
      try{input=JSON.parse(Buffer.concat(chunks))}catch{return reply(400,{error:'invalid request'})}
      if(!['check','read'].includes(input?.mode))return reply(400,{error:'invalid request'});
      const result=await inspectDocument(input.file,input.mode==='read');
      if(result.ok)return reply(200,result);
      if(result.status==='blocked')return reply(400,{error:'문서 형식이나 내부 구성을 확인하세요. 암호, 매크로, 외부 연결이 있는 파일은 지원하지 않아요.'});
      return reply(503,{error:'문서 검사기를 실행할 수 없어요. Python 버전과 설치 파일을 확인하세요.'});
    }
    if(req.url==='/api/v1/local/spf-link'&&req.method==='POST'){
      const reply=(code,obj)=>res.writeHead(code,{'Content-Type':'application/json'}).end(JSON.stringify(obj));
      if(!cloud||!direct.allow||req.headers.origin!==origin||req.headers['content-type']!=='application/json')
       return reply(403,{error:'등록된 로컬 메일함에서 연결하세요.'});
      try{
       const body=JSON.parse(Buffer.concat(chunks).toString('utf8'));
       if(cloud.status.spfKind!=='zone'||!body?.replace||body?.approved!==true||typeof body.replace!=='boolean'||typeof body.address!=='string'||body.address!==cloud.status.spfMailbox)throw Error();
       const result=await linkSPF({root:data,db,address:body.address,token:body.token,replace:body.replace});
       cloud.status.spfStored=result.connected;
       cloud.status.spfKind='zone';
       return reply(200,result);
      }catch(e){
       return reply(409,{error:e.code===409?e.message:'DNS 연결 설정을 확인하세요.'});
      }finally{for(const bytes of chunks)bytes.fill(0)}
    }
    if(req.url==='/api/v1/local/cloud-check'&&req.method==='POST'){
      if(!cloud||Buffer.concat(chunks).toString()!=='{}'){res.writeHead(400).end();return}
      const result=await Promise.race([cloud.poll(true),new Promise(resolve=>setTimeout(()=>resolve('busy'),5000).unref())]);
      res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({result}));
      return;
    }
    if(req.url==='/api/v1/local/continuity'&&req.method==='POST'){
      try{
       if(Buffer.concat(chunks).toString()!=='{}')throw Error();
       const result=await checkContinuity();
       res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify(result));
      }catch{res.writeHead(503,{'Content-Type':'application/json'}).end(JSON.stringify({error:'실험을 완료할 수 없어요. 다른 실험이나 임시 저장 공간을 확인하세요.'}))}
      return;
    }
    if(req.url==='/api/v1/local/compare'&&req.method==='POST'){
      // Only the signed browser can compare its own acknowledged receipts.
      const respond=(status,body)=>res.writeHead(status,{'Content-Type':'application/json'}).end(JSON.stringify(body));
      let p;try{p=JSON.parse(Buffer.concat(chunks))}catch{return respond(400,{error:'형식을 확인하세요.'})}
      const q="SELECT id FROM incoming WHERE payload IS NULL AND address IN (SELECT address FROM mailboxes WHERE owner='local-operator')";
      if(p?.action==='list'){
        const {results}=await db.prepare(q+' ORDER BY created DESC,id LIMIT 251').bind().all();
        return respond(200,{ids:results.slice(0,250).map(r=>r.id),more:results.length>250});
      }
      if(p?.action!=='check'||typeof p.id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(p.id)||
         typeof p.digest!=='string'||!/^[a-f0-9]{64}$/.test(p.digest)||
         !await db.prepare(q+' AND id=?').bind(p.id).first())return respond(400,{error:'기기 저장 확인 내역이 없어요.'});
      let state;
      try{state=protectedCopy.compare(p.id,p.digest,cloud?.archive.verify,smtpArchive.verify)}catch{state='unreadable'}
      return respond(200,{state});
    }
    if(req.method==='POST'&&(req.url==='/api/v1/local/smtp-export'||cloud&&['/api/v1/local/originals','/api/v1/local/export'].includes(req.url))){
      try{
        const p=JSON.parse(Buffer.concat(chunks));
        if(req.url==='/api/v1/local/originals'){
          const info=cloud.archive.configure(p);
          res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify(info));
        }else{
          const buf=req.url==='/api/v1/local/smtp-export'?smtpArchive.output(p):cloud.archive.output(p,protectedCopy.canExport);
          res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Length':buf.length,
           'Content-Disposition':'attachment; filename="'+(p.format==='eml'?'letter.eml':'Maildir.zip')+'"'}).end(buf);
        }
      }catch{res.writeHead(400,{'Content-Type':'application/json'}).end(JSON.stringify({error:'보관 한도, 원본 저장과 수신 확인 상태를 확인하세요.'}))}
      return;
    }
    if(req.url==='/api/v1/local/storage'&&req.method==='POST'){
      try{
        const {limit}=JSON.parse(Buffer.concat(chunks));
        const stats=protectedCopy.setLimit(limit);
        res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify(stats));
      }catch{res.writeHead(400,{'Content-Type':'application/json'}).end(JSON.stringify({error:'사용 중인 용량보다 작게 설정할 수 없어요. 1~1,000,000 MiB 사이의 정수를 입력하세요.'}))}
      return;
    }
    if(url.pathname==='/api/v1/local/recovery'&&req.method==='POST'){
      try{
        const rows=JSON.parse(Buffer.concat(chunks));
        if(!Array.isArray(rows)||!rows.length||rows.length>8)throw Error();
        for(const row of rows)protectedCopy.put(row);
        res.writeHead(200,{'Content-Type':'application/json'}).end(JSON.stringify({ok:true,count:rows.length,usage:protectedCopy.usage()}));
      }catch{res.writeHead(507,{'Content-Type':'application/json'}).end(JSON.stringify({error:"암호화 복구 사본을 저장하지 못했어요. 저장 공간을 확인하세요."}))}
      return;
    }
    const request=new Request(url,{method:req.method,headers,body:n?Buffer.concat(chunks):undefined});
    const health=['/api/v1/state','/api/v1/messages'].includes(url.pathname)&&req.method==='GET';
    const answer=await mailApi(request,{db,direct,desktop,storage,peer,dns:systemDNS,confirmLocal:protectedCopy.matches,checkAttachments,cloud:{...(cloud?.snapshot()||{enabled:false}),disk:space(data),backup:health?backupService.status():undefined,maintenance:health?await monitor.status():undefined,recovery:health?protectedCopy.usage():undefined},inboundOnly,owner:"local-operator",displayName:"로컬 사용자",sharedDomain:smtpOnly?undefined:process.env.POSTROOM_DOMAIN,mailHost:smtpOnly?undefined:process.env.POSTROOM_MX,bridgeKey:process.env.POSTROOM_BRIDGE_KEY,adminId:"local-operator"});
    res.writeHead(answer.status,Object.fromEntries(answer.headers));res.end(Buffer.from(await answer.arrayBuffer()));return;
  }
  assets(req,res,url);
 }catch{if(!res.headersSent)res.writeHead(500);res.end("Request failed")}
});
server.maxConnections=32;
server.requestTimeout=20000;
server.headersTimeout=10000;
server.on("error", err=>{
 console.error(err.code==="EADDRINUSE"?"이 포트는 이미 사용 중이에요. 실행 중인 Srebi가 있는지 확인해 주세요.":err.message);
 if(managed)process.send({type:"error",code:err.code},()=>process.exit(1));
 process.exitCode=1;
});
server.listen(port,"127.0.0.1",()=>{
 if(managed)process.send({type:'ready',origin,ticket});
 else console.log("Srebi  "+origin);
 const check=()=>monitor.tick().catch(()=>console.warn('메일 점검 상태를 확인하세요.'));
 const daily=async()=>{try{await backupService.tick()}catch{console.warn('기기 백업을 확인하세요.')}};
 daily();
 setInterval(daily,900000).unref();
 check();
 setInterval(check,900000).unref();
 if(direct.allow)setInterval(()=>direct.tick().catch(()=>console.warn("발송 상태를 확인하세요.")),3000).unref();
 if(process.env.POSTROOM_OPEN_BROWSER==="1" && process.platform==="darwin"){
  const open=spawn("/usr/bin/open",[origin],{env:{PATH:"/usr/bin:/bin",HOME:process.env.HOME},stdio:"ignore",detached:true});
  open.on("error",()=>console.log("브라우저에서 "+origin+" 을 열어주세요."));
  open.unref();
 }
});
