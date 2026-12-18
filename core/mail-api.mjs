const DAY = 86_400_000;
const now = () => Date.now();
const uuid = () => crypto.randomUUID();
const http = (code, message) => { throw Object.assign(new Error(message), {code}); };
const json = (value, status = 200) => Response.json(value, {status, headers: {"Cache-Control":"no-store"}});
const domainPattern = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const localPattern = /^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$/;
export function domainName(value) {
  const s = String(value || "").toLowerCase().trim().replace(/\.$/,"");
  if (!domainPattern.test(s)) http(400,"도메인 이름만 입력해 주세요. 예: mydomain.com");
  return s;
}
export function addressOf(value) {
  const s = String(value || "").trim().toLowerCase(), parts = s.split("@");
  if (parts.length !== 2 || !localPattern.test(parts[0]) || parts[0].includes("..") || !domainPattern.test(parts[1])) http(400,"이메일 주소를 확인해 주세요.");
  return s;
}
async function publicDNS(name,type) {
  const u = new URL("https://cloudflare-dns.com/dns-query");
  u.searchParams.set("name",name);u.searchParams.set("type",type);
  const r = await fetch(u,{headers:{accept:"application/dns-json"},signal:AbortSignal.timeout(6500)});
  if (!r.ok) http(503,"DNS 조회가 지연되고 있어요. 잠시 후 다시 확인해 주세요.");
  const d = await r.json();
  if (![0,3].includes(d.Status)) http(503,"공개 DNS가 아직 응답하지 않아요.");
  return (d.Answer || []).filter(a=>a.type===({TXT:16,MX:15}[type])).map(a=>a.data);
}
async function equalSecret(a,b) {
  if (!a || !b) return false;
  const enc = new TextEncoder();
  const [x,y] = await Promise.all([a,b].map(v=>crypto.subtle.digest("SHA-256",enc.encode(v))));
  let diff=0; const l=new Uint8Array(x),r=new Uint8Array(y);for(let i=0;i<l.length;i++) diff|=l[i]^r[i];
  return diff===0;
}
function attachments(value=[]) {
  if(!Array.isArray(value)||value.length>10) http(400,"첨부파일은 최대 10개예요.");
  let total=0;
  for(const a of value){
    if(!a || typeof a.name!=="string" || !a.name || a.name.length>160 || /[\r\n\x00]/.test(a.name) || typeof a.data!=="string" || a.data.length%4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(a.data)) http(400,"첨부파일을 확인해 주세요.");
    const bytes=a.data.length/4*3-(a.data.endsWith('==')?2:a.data.endsWith('=')?1:0);
    if(bytes>20000000)http(413,"첨부 한 개당 20MB까지 지원해요.");
    total+=bytes;
  }
  if(total>25000000) http(413,"첨부파일 합계는 25MB까지 지원해요.");
  return value.map(a=>({name:a.name,data:a.data}));
}
function messageBody(p) {
  const subject=String(p.subject||""),body=String(p.body||""),ref=String(p.inReplyTo||"");
  const files=attachments(p.attachments);
  if (subject.length>500 || /[\r\n]/.test(subject) || (!body.trim()&&!files.some(f=>f.data.length)) || body.length>100000) http(400,"본문이나 첨부파일을 추가하고 메일 길이를 확인해 주세요.");
  return {to:addressOf(p.to),subject,body,attachments:files,inReplyTo:/^<[^<>\s]{1,240}>$/.test(ref)?ref:""};
}
export async function mailApi(request,{db,owner,displayName="",sharedDomain="",mailHost="",bridgeKey="",adminId="",dns=publicDNS,direct=null,peer=null,inboundOnly=false,storage=null,cloud=null,confirmLocal=null,checkAttachments=null,desktop=false,bindSubmission=false}) {
 try {
  const url=new URL(request.url),path=url.pathname.replace(/^\/api\/v1\//,""),method=request.method;
  const pack=(...a)=>storage?storage.encode(...a):a[3];
  const unpack=(...a)=>storage?storage.decode(...a):a[3];
  const first=(sql,...args)=>db.prepare(sql).bind(...args).first();
  const all=async(sql,...args)=>(await db.prepare(sql).bind(...args).all()).results;
  const run=(sql,...args)=>db.prepare(sql).bind(...args).run();
  if (method!=="GET" && request.headers.get("origin") && request.headers.get("origin")!==url.origin) http(403,"다른 사이트에서 보낸 요청입니다.");
  const isBridge=path.startsWith("bridge/");
  if (isBridge) {if(!await equalSecret(request.headers.get("authorization")?.replace(/^Bearer /,""),bridgeKey)) http(403,"메일 서버 인증이 필요합니다.");}
  else if(!owner) http(401,"로그인이 필요합니다.");
  let p={};
  if(method==="POST"){
    if(!request.headers.get("content-type")?.includes("application/json")) http(415,"JSON 요청이 필요합니다.");
    const limit=path==="messages"||path==="bridge/receive"?36000000:2500000;
    if(Number(request.headers.get("content-length")||0)>limit) http(413,"요청이 너무 큽니다.");
    const raw=await request.text();if(raw.length>limit) http(413,"요청이 너무 큽니다.");
    try {p=JSON.parse(raw);if(!p || typeof p!=="object" || Array.isArray(p)) throw Error();}catch{http(400,"요청 형식을 확인해 주세요.");}
  }
  const host=String(mailHost||"").toLowerCase(), shared=String(sharedDomain||"").toLowerCase();
  const readyShared=shared && adminId && await first("SELECT domain FROM domains WHERE domain=? AND owner=?",shared,adminId)?shared:"";
  if(path.startsWith("direct/")&&method==="POST"&&direct){
    if(path.startsWith("direct/manual-")&&(!storage||bindSubmission))http(403,"이 기기의 잠금을 해제하고 설정하세요.");
    return json(await direct.handle(path.slice(7),p,owner));
  }
  if(path.startsWith("peer/")&&method==="POST"&&peer&&owner&&storage)return json(await peer.handle(path.slice(5),p));
  const allowance=async()=>{
    const t=now(),r=await first("SELECT count(*) AS daily, count(CASE WHEN created>? THEN 1 END) AS minute FROM outgoing WHERE owner=? AND created>?",t-60000,owner,t-DAY);
    return {minuteLeft:Math.max(0,5-r.minute),dayLeft:Math.max(0,50-r.daily),asOf:t};
  };
  const active=async()=>direct?direct.active():[];
  const manual=async()=>direct?.manual&&storage&&!bindSubmission?direct.manual(owner):[];
  const modern=async()=>direct?.modern?direct.modern():[];
  const live=async()=>Boolean(!inboundOnly&&bridgeKey && host && await first("SELECT key FROM transport WHERE key='smtp' AND updated>?",now()-120000));
  if(path==="state" && method==="GET") {
    const [owned,addresses,pending,online]=await Promise.all([
      all("SELECT domain FROM domains WHERE owner=? ORDER BY created",owner),
      all("SELECT address FROM mailboxes WHERE owner=? ORDER BY created",owner),
      all("SELECT domain,token,expires FROM challenges WHERE owner=? AND expires>? AND domain NOT IN (SELECT domain FROM domains WHERE owner=?) ORDER BY expires DESC",owner,now(),owner),live()]);
    const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(owner));
    const vault=Array.from(new Uint8Array(bytes).slice(0,16),x=>x.toString(16).padStart(2,"0")).join("");
    const directDomains=(await active()).filter(d=>owned.some(o=>o.domain===d));
    const manualSenders=await manual();
    const httpDomains=(await modern()).filter(d=>owned.some(o=>o.domain===d));
    return json({protected:!!storage,...(direct?.smtpOnly?{smtpOnly:true}:{}),...(peer?{peers:await peer.list()}:{}),desktop,cloud,manualSenders,allowance:await allowance(),domains:owned.map(x=>x.domain),addresses:addresses.map(x=>x.address),challenges:pending,sharedDomain:readyShared,mailHost:host,httpDomains,transportReady:online||manualSenders.length>0||directDomains.length>0||httpDomains.length>0,bridgeReady:online,localDirect:!!direct?.allow,directDomains,vault,displayName});
  }
  if(path==="domains" && method==="POST"){
    const domain=domainName(p.domain), existing=await first("SELECT owner FROM domains WHERE domain=?",domain);
    if((domain===shared && owner!==adminId) || (existing && existing.owner!==owner)) http(409,"이 도메인은 다른 계정에서 관리 중이에요.");
    if(existing) return json({domain,verified:true});
    const token="postroom-"+uuid();
    await run("INSERT INTO challenges(owner,domain,token,expires) VALUES(?,?,?,?) ON CONFLICT(owner,domain) DO UPDATE SET token=excluded.token,expires=excluded.expires WHERE challenges.expires<=?",owner,domain,token,now()+DAY,now());
    return json(await first("SELECT domain,token,expires FROM challenges WHERE owner=? AND domain=?",owner,domain));
  }
  if(path==="domains/verify" && method==="POST"){
    const domain=domainName(p.domain),pending=await first("SELECT * FROM challenges WHERE owner=? AND domain=? AND expires>?",owner,domain,now());
    if(domain===shared && owner!==adminId) http(403,"운영자만 이 도메인을 인증할 수 있어요.");
    if(!pending) http(409,"유효한 확인값을 먼저 발급받아 주세요.");
    const answers=await dns("_postroom-verification."+domain,"TXT");
    if(!answers.some(x=>x.replace(/"\s*"/g,"").replace(/^"|"$/g,"")===pending.token)) http(409,"확인값이 아직 공개 DNS에서 보이지 않아요. 저장 후 다시 확인해 주세요.");
    await run("INSERT OR IGNORE INTO domains(domain,owner,created) SELECT domain,owner,? FROM challenges WHERE owner=? AND domain=? AND token=? AND expires>?",now(),owner,domain,pending.token,now());
    const claim=await first("SELECT owner FROM domains WHERE domain=?",domain);
    if(claim?.owner!==owner) http(409,"이 도메인을 연결할 수 없어요. 소유권 또는 확인값을 다시 확인해 주세요.");
    await run("DELETE FROM challenges WHERE owner=? AND domain=? AND token=?",owner,domain,pending.token);
    return json({domain,verified:true});
  }
  if(path==="domains/dns" && method==="POST"){
    const domain=domainName(p.domain);
    if(!await first("SELECT domain FROM domains WHERE owner=? AND domain=?",owner,domain)) http(403,"소유권을 먼저 확인해 주세요.");
    const mx=await dns(domain,"MX");
    return json({domain,mx,expected:host||null,ready:Boolean(host&&mx.some(s=>s.toLowerCase().split(/\s+/)[1]?.replace(/\.$/,"")===host))});
  }
  if(path==="addresses" && method==="POST"){
    const address=addressOf(p.address),domain=address.split("@")[1];
    if(domain!==readyShared && !await first("SELECT domain FROM domains WHERE domain=? AND owner=?",domain,owner)) http(403,"도메인 소유권을 먼저 확인해 주세요.");
    const inserted=await run("INSERT OR IGNORE INTO mailboxes(address,owner,created) VALUES(?,?,?)",address,owner,now());
    if(!inserted.meta.changes && !(await first("SELECT address FROM mailboxes WHERE address=? AND owner=?",address,owner))) http(409,"이미 사용 중인 주소예요.");
    return json({address},201);
  }
  if(path==="messages" && method==="POST"){
    const address=addressOf(p.from), b=messageBody(p);
    if(!checkAttachments&&b.attachments.some(a=>/\.(?:pdf|docx?|xlsx?|docm|xlsm)$/i.test(a.name.normalize('NFKC').trim())))http(503,"문서는 로컬 검사기가 있는 Srebi에서만 보낼 수 있어요.");
    if(!await first("SELECT address FROM mailboxes WHERE address=? AND owner=?",address,owner)) http(403,"이 주소로 보낼 권한이 없어요.");
    if(!/^[0-9a-f-]{36}$/.test(p.id||"")) http(400,"발송 요청 ID가 필요합니다.");
    // On a mobile connection, an acknowledgement can be lost after commit.
    // A retry may recover that receipt only for the same message.
    let stampBody;
    if(bindSubmission){
      if(!storage||!direct?.smtpOnly)http(403,"직접 송수신 전용입니다.");
      stampBody=await bindSubmission({...b,from:address});
    }
    const receipt=async()=>{
      const prev=await first("SELECT state"+(bindSubmission?",address,submission":"")+" FROM outgoing WHERE id=? AND owner=?",p.id,owner);
      if(prev&&bindSubmission&&(!prev.submission||prev.address!==address||unpack("submission",p.id,address,prev.submission)!==stampBody))
        http(409,"이미 다른 내용으로 접수된 편지예요. 보낸편지함을 확인하고 수정본은 새 편지로 작성하세요.");
      return prev?json({id:p.id,state:prev.state}):null;
    };
    const existing=await receipt();if(existing)return existing;
    if(p.transport!=null&&!["smtp","hmtp","peer"].includes(p.transport))http(400,"지원하지 않는 발송 방식이에요.");
    if(p.transport==="peer"){
      if(!peer||!storage||!checkAttachments||p.aiDraft)http(403,"등록한 기기와 직접 쓰는 편지만 교환할 수 있어요.");
      if(b.attachments.length){
       const verdict=await checkAttachments(b.attachments);
       if(verdict!=="clean")http(verdict==="blocked"?400:503,"첨부파일 검사를 완료하지 못했어요.");
      }
      return json(await peer.enqueue({...b,from:address,id:p.id,created:now()},p.peerPin),202);
    }
    const viaHTTP=p.transport==="hmtp";
    // This route is chosen by a local human for this submission. A missing
    // or stale revision must never silently put mail on another route.
    const selected=p.manualRevision!==undefined;
    const matchManual=async()=> (await manual()).find(x=>x.address===address&&x.revision===p.manualRevision);
    if(selected){
      if(!p.manualRevision||viaHTTP||p.transport!=='smtp'||p.manualConfirmed!==true||!await matchManual())
        http(409,"직접 발송 설정이 변경됐어요. 새로고침 후 다시 확인하세요.");
      b.manualRevision=p.manualRevision;
    }
    const personal=selected||(await (viaHTTP?modern():active())).includes(address.split("@")[1]);
    if(viaHTTP&&!personal)http(409,"이 도메인의 HMTP 설정을 먼저 마치세요.");
    if(!personal&&!await live()) http(503,"이 주소의 발송 설정을 마치세요. 초안은 그대로 보관됩니다.");
    if(checkAttachments&&b.attachments.length){
      const verdict=await checkAttachments(b.attachments);
      if(verdict!=="clean")http(verdict==="blocked"?400:503,verdict==="blocked"?"허용되지 않는 첨부파일이 있어요.":"첨부파일 검사를 완료하지 못했어요. 초안을 유지했어요.");
      if(personal&&(selected?!await matchManual():!(await (viaHTTP?modern():active())).includes(address.split("@")[1])))http(409,"발송 경로를 다시 확인하세요.");
    }
    const lane=personal?",lane":"",route=personal?(selected?",'manual'":viaHTTP?",'hmtp'":",'direct'"):"";
    const stamp=now();
    const binding=bindSubmission?[pack("submission",p.id,address,stampBody)]:[];
    const ins=await run("INSERT OR IGNORE INTO outgoing(id,owner,address,payload,state,created,updated"+lane+(bindSubmission?",submission":"")+") SELECT ?,?,?,?,'queued',?,?"+route+(bindSubmission?",?":"")+" WHERE (SELECT COUNT(*) FROM outgoing WHERE owner=? AND created>?)<50 AND (SELECT COUNT(*) FROM outgoing WHERE owner=? AND created>?)<5",p.id,owner,address,pack("out",p.id,address,JSON.stringify(b)),stamp,stamp,...binding,owner,stamp-DAY,owner,stamp-60000);
    if(!ins.meta.changes){const race=await receipt();if(race)return race;http(429,"발송 한도에 도달했어요. 최근 1분에 5통, 24시간에 50통까지 보낼 수 있어요.");}
    return json({id:p.id,state:"queued"},202);
  }
  if(path==="messages" && method==="GET"){
    // Read sizes first so five large messages never have to be decrypted together.
    const pending=await all("SELECT id,length(CAST(payload AS BLOB)) AS bytes FROM incoming WHERE payload IS NOT NULL AND address IN (SELECT address FROM mailboxes WHERE owner=?) ORDER BY created,id LIMIT 5",owner);
    const ids=[];
    let remaining=46_000_000;
    for(const row of pending){
      if(ids.length&&row.bytes>remaining)break;
      ids.push(row.id);
      remaining-=row.bytes;
    }
    const inbox=ids.length?await all("SELECT id,address,payload,created FROM incoming WHERE payload IS NOT NULL AND address IN (SELECT address FROM mailboxes WHERE owner=?) AND id IN ("+ids.map(()=>"?").join(",")+") ORDER BY created,id",owner,...ids):[];
    const sent=await all("SELECT id,state"+(direct?",detail,due,lane":"")+(bindSubmission?",address,submission":"")+" FROM outgoing WHERE owner=? ORDER BY created DESC LIMIT 200",owner);
    if(direct?.notices){
      const reports=new Map((await direct.notices(owner)).map(r=>[r.id,{action:r.action,code:r.code}]));
      for(const item of sent)if(item.lane==='manual')item.deliveryNotice=reports.get(item.id)||null;
    }
    if(bindSubmission)for(const item of sent){
      if(item.submission)item.receipt=unpack("submission",item.id,item.address,item.submission);
      delete item.submission;delete item.address;
    }
    return json({...(direct?{directDomains:await active(),httpDomains:await modern(),manualSenders:await manual()}:{}),cloud,allowance:await allowance(),inbox:inbox.map(m=>({...JSON.parse(unpack("in",m.id,m.address,m.payload)),id:m.id,to:m.address,created:m.created})),sent});
  }
  if(path==="messages/ack" && method==="POST"){
    if(!Array.isArray(p.ids)||p.ids.length>20) http(400,"저장 확인 요청이 올바르지 않아요.");
    if(confirmLocal){
      for(const id of p.ids){
        if(typeof id!=="string") http(400,"편지 번호를 확인해 주세요.");
        const row=await first("SELECT address,payload,created FROM incoming WHERE id=? AND address IN (SELECT address FROM mailboxes WHERE owner=?)",id,owner);
        if(row?.payload&&!confirmLocal({...JSON.parse(unpack("in",id,row.address,row.payload)),id,to:row.address,created:row.created}))http(409,"복구 사본을 확인한 다음 다시 동기화하세요.");
      }
    }
    for(const id of p.ids) await run("UPDATE incoming SET payload=NULL WHERE id=? AND address IN (SELECT address FROM mailboxes WHERE owner=?)",id,owner);
    return json({ok:true});
  }
  if(path==="bridge/claim" && method==="POST"){
    if(inboundOnly)http(403,"수신 전용 브리지예요.");
    const bridgeJobs=direct?" AND lane='bridge'":"";
    await run("INSERT INTO transport(key,updated) VALUES('smtp',?) ON CONFLICT(key) DO UPDATE SET updated=excluded.updated",now());
    // A stopped bridge may have handed the message to Postfix. Never resend it automatically.
    await run("UPDATE outgoing SET state='uncertain',payload=NULL WHERE state='processing'"+bridgeJobs+" AND updated<?",now()-10*60*1000);
    const lease=uuid();
    const job=await first("UPDATE outgoing SET lease=?,state='processing',updated=? WHERE id=(SELECT id FROM outgoing WHERE state='queued'"+bridgeJobs+" ORDER BY created LIMIT 1) AND state='queued' RETURNING id,address,payload",lease,now());
    return json({job:job?{id:job.id,from:job.address,...JSON.parse(unpack("out",job.id,job.address,job.payload)),lease}:null});
  }
  if(path==="bridge/report" && method==="POST"){
    if(!["submitted","failed","uncertain"].includes(p.state)) http(400,"잘못된 처리 상태입니다.");
    const r=await run("UPDATE outgoing SET state=?,payload=NULL,updated=? WHERE id=? AND lease=? AND state IN ('processing','uncertain')",p.state,now(),p.id,p.lease);
    if(!r.meta.changes && !await first("SELECT id FROM outgoing WHERE id=? AND lease=? AND state=?",p.id,p.lease,p.state)) http(409,"발송 작업이 일치하지 않습니다.");
    return json({ok:true});
  }
  if(path==="bridge/recipients" && method==="GET")return json({addresses:(await all("SELECT address FROM mailboxes")).map(r=>r.address)});
  if(path==="bridge/receive" && method==="POST"){
    const address=addressOf(p.to);if(!await first("SELECT address FROM mailboxes WHERE address=?",address)) http(404,"수신 주소가 없습니다.");
    if(!/^[a-f0-9]{64}$/.test(p.id||"")||typeof p.body!=="string"||typeof p.from!=="string"||!p.from||String(p.subject||"").length>1200)http(400,"메일 형식을 확인해 주세요.");
    await run("INSERT OR IGNORE INTO incoming(id,address,payload,created) VALUES(?,?,?,?)",p.id,address,pack("in",p.id,address,JSON.stringify({authentication:"unverified",from:p.from,subject:String(p.subject||""),body:p.body,replyTo:p.replyTo||"",messageId:p.messageId||"",attachments:attachments(p.attachments)})),now());
    return json({ok:true});
  }
  return json({error:"없는 경로예요."},404);
 } catch(e){const code=e.code>=400 && e.code<600?e.code:503;return json({error:e.code>=400 && e.code<600?e.message:"요청을 처리할 수 없어요. 잠시 후 다시 시도해 주세요."},code);}
}
