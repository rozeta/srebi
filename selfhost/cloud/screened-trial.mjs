import {randomBytes,createPrivateKey,randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {engine} from '../direct/engine.mjs';
import {python} from '../direct/mail.mjs';
import {loopbackPeer} from '../receive/standard-trial.mjs';
import {init,secret,releaseVault} from '../security/vault.mjs';
import {codecs} from '../security/storage.mjs';
import {recovery} from '../security/recovery.mjs';
import {screen} from '../security/screen.mjs';
import {openStore} from '../store.mjs';
import {mailApi} from '../../core/mail-api.mjs';
import {incoming} from '../../public/desk/filter.js';
import {answer} from '../../public/desk/ai-mail.js';
import {provision} from './provision.mjs';
import {policy,localProfile} from './policy.mjs';
import {linkSPF} from './link-spf.mjs';
import {manualSPF,spfAvailable} from '../direct/temporary-spf.mjs';
import {collector,unpack} from './sync.mjs';
import worker from './worker.mjs';

// No external network, device profile, keychain, external address or live Worker.
export async function screenedTrial(){
 const root=mkdtempSync(join(tmpdir(),'srebi-cloud-proof-'));
 let db,c;
 try{
  const master=randomBytes(32),v=init(root,()=>master);
  db=openStore(join(root,'postroom.sqlite'));
  await db.prepare("INSERT INTO domains VALUES('example.test','local-operator',1)").bind().run();
  await db.prepare("INSERT INTO mailboxes VALUES('me@example.test','local-operator',1)").bind().run();
  const primary='me@example.test',sender='pilot@sender.test',account='a'.repeat(32),zone='b'.repeat(32),ns='c'.repeat(32);
  const base='/accounts/'+account,z='/zones/'+zone,route=z+'/email/routing',rules=[],store=new Map(),checks={};
  let subaddress=false,version,config,mac,drift=false,count=0,now=Date.now();
  const day=86400000;
  function deploy(data){
   if(data.config.workers_dev!==false||data.config.preview_urls!==false||data.config.kv_namespaces[0].id!==ns)throw Error('unsafe config');
   if(!config)mac=data.mac;
   else if(data.mac||data.config.name!==config.name||JSON.stringify(data.config).includes(mac))throw Error('unexpected change');
   config=data.config;version=randomUUID();count++;
  }
  async function api(path,data){
   if(path===z)return {name:'example.test',status:'active',account:{id:account}};
   if(path===route)return {support_subaddress:subaddress,status:'ready',synced:true};
   if(path===route+'/rules?per_page=100')return rules;
   if(path===route+'/rules'&&data&&!rules.length){rules.push(data);return data}
   if(path===base+'/storage/kv/namespaces'&&data)return {title:data.title,id:ns};
   if(path===base+'/workers/scripts')return [];
   if(data)throw Error('no remote edits');
   const script=base+'/workers/scripts/'+config.name;
   if(path===script+'/deployments')return {deployments:[{versions:[{version_id:version,percentage:100}]}]};
   if(path===script+'/versions/'+version)return {id:version,resources:{bindings:[
    ...Object.entries(config.vars).map(([name,text])=>({name,type:'plain_text',text})),
    {name:'BUFFER',type:'kv_namespace',namespace_id:drift?zone:ns},{name:'INGRESS_MAC',type:'secret_text'}]}};
   throw Error('unexpected request');
  }
  const setup={root,primary,sender,api,zone,deploy,receipts:true};
  const plan=await provision(setup);
  await provision({...setup,apply:true,review:plan.review});
  const opts={root,primary,zone,target:'screened-v1',get:api,deploy};
  const rejected=async fn=>{try{await fn();return false}catch{return true}};
  function cfg(){
   const {cfg}=localProfile(root,primary);
   return {...cfg,mac:Buffer.from(cfg.mac,'base64'),key:createPrivateKey(secret(root,join(root,'reply-pilot','device.pem')))};
  }
  const env=()=>({...config.vars,INGRESS_MAC:mac,BUFFER:{put:async(k,value,{expirationTtl:ttl})=>{
   store.set(k,{packet:typeof value==='string'?JSON.parse(value):value,ttl});
  }}});
  async function receive(from,subject,auth='dmarc=pass header.from=sender.test',extra='',to=primary,body='hello'){
   const raw=Buffer.from('Authentication-Results: mx.cloudflare.net; '+auth+'\r\n'+extra+'From: '+from+'\r\nTo: '+to+'\r\nSubject: '+subject+'\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n'+body+'\r\n');
   let denied=false;
   await worker.email({from,to,raw,rawSize:raw.length,setReject:()=>{denied=true}},env());
   return !denied;
  }
  const alice='alice@sender.test',bob='bob@sender.test';
  checks.restrictedPilot=!await receive(alice,'before')&&await receive(sender,'pilot');
  const old=cfg(),prior=[...store.keys()].find(k=>k.startsWith('p-')),legacy=store.get(prior);
  const upgrade=await policy(opts);
  drift=true;checks.refuseDrift=await rejected(()=>policy(opts));drift=false;
  checks.review=await rejected(()=>policy({...opts,apply:true,review:'wrong'}))&&count===1&&!upgrade.changesDNS&&!upgrade.changesSending&&!upgrade.changesRouting;
  await policy({...opts,apply:true,review:upgrade.review});
  const live=cfg();
  checks.exactAddress=!await receive(alice,'other',undefined,'','other@example.test');
  // The ordinary SMTP path must select the recipient MX and sign on this
  // device even though the sender domain's own MX is an inbound service.
  const ip='93.184.216.34',domain='example.test',host='mail.'+domain,txt=new Map();
  const dns={resolve4:async n=>[n===host?ip:'93.184.216.35'],reverse:async()=>[host],
   resolveTxt:async n=>txt.get(n)||[],resolveMx:async n=>[{priority:10,exchange:n===domain?'inbound.test':'mx.test'}]};
  let smtp;
  const direct=engine({db,root,dns,run:async task=>{
   if(task.action==='render')return python(task);
   smtp=await loopbackPeer(root,task);
   return {state:smtp.state,stage:smtp.stage,code:smtp.code};
  }});
  const owner='local-operator';
  const senderPlan=await direct.handle('plan',{domain,host,ip},owner);
  for(const rr of senderPlan.rr.filter(r=>r.type==='TXT'))
   txt.set(rr.name,[[rr.name===domain?'v=spf1 ip4:'+ip+' include:_spf.inbound.test ~all':rr.value]]);
  const ready=await direct.handle('enable',{domain,host,ip,approved:true},owner);
  const id=randomUUID(),out={id,from:primary,to:alice,subject:'direct',body:'Local SMTP'};
  const queued=await mailApi(new Request('http://127.0.0.1/api/v1/messages',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(out)}),
    {db,storage:codecs(root),direct,owner,cloud:{enabled:true,screened:true}});
  const sent=await direct.tick();
  const wire=Buffer.from(smtp?.wire||'','base64').toString();
  checks.directSMTP=queued.status===202&&ready.inbound[0]==='inbound.test'&&sent?.state==='accepted'&&
   smtp?.body===out.body&&/^DKIM-Signature:/mi.test(wire)&&wire.includes('<'+id+'@'+domain+'>')&&store.size===2;
  await receive(alice,'first',undefined,'In-Reply-To: <'+id+'@'+domain+'>\r\n');
  await receive(bob,'second');
  await receive(bob,'mismatch','dmarc=pass header.from=other.test');
  await receive(bob,'spoof','dmarc=fail','Authentication-Results: mx.cloudflare.net; dmarc=pass\r\n');
  await receive(bob,'reply',undefined,'Reply-To: other@other.test\r\n');
  await receive(bob,'large',undefined,'',primary,'x'.repeat(70000));
  const fresh=[...store].filter(([k])=>k.startsWith('m-'));
  checks.encrypted=fresh.length===6&&fresh.every(([,r])=>r.ttl===30*86400&&!Buffer.from(r.packet instanceof ArrayBuffer?r.packet:JSON.stringify(r.packet)).includes('alice@sender.test'));
  checks.oldTTL=legacy.ttl===7*86400&&unpack(legacy.packet,prior,live).address===primary&&
   await rejected(()=>unpack(legacy.packet,prior,live,now+8*day))&&await rejected(()=>unpack(legacy.packet,'m-'+prior.slice(2),live));
  checks.boundExpiry=true;
  for(const [k,r] of [fresh[0],fresh.at(-1)]){
   checks.boundExpiry&&=unpack(r.packet,k,live,now+29*day).address===primary&&
    await rejected(()=>unpack(r.packet,k,old))&&await rejected(()=>unpack(r.packet,k,live,now+31*day))&&
    await rejected(()=>unpack(r.packet,'p-'+k.slice(2),live));
  }
  // An old pilot message has expired. Its optional attempt record survives.
  store.delete(prior);
  now+=8*day;
  const connect=async()=>({list:async()=>({keys:[...store.keys()]}),get:async name=>store.get(name).packet,remove:async name=>store.delete(name)});
  const copy=recovery(root),make=()=>collector({root,cfg:cfg(),seal:v.seal,box:v,inspect:screen,connect,now:()=>now,verifyCopy:copy.verifiedReceipt});
  c=make();
  await c.poll();
  const client=async(path,p)=>mailApi(new Request('http://127.0.0.1/api/v1/'+path,p?{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(p)}:{}),
   {db,storage:codecs(root),owner:'local-operator',confirmLocal:copy.matches});
  const records=[];
  let early=false;
  for(let i=0;i<3;i++){
   const {inbox}=await (await client('messages')).json();
   if(!inbox.length)break;
   const ids=inbox.map(m=>m.id);
   if(!i)early=(await client('messages/ack',{ids})).status===409;
   for(const m of inbox.map(incoming)){copy.put(m);records.push(m)}
   if(!(await client('messages/ack',{ids})).ok)throw Error('ack failed');
  }
  const byTitle=title=>records.find(r=>r.subject===title);
  checks.replyToDirect=byTitle('first')?.replyToLocalId===id;
  checks.multiSender=['first','second'].every(k=>byTitle(k)?.folder==='inbox'&&byTitle(k)?.publicSender===true);
  checks.quarantine=['mismatch','spoof','reply'].every(k=>byTitle(k)?.folder==='quarantine');
  const result=await answer({name:'postroom_search',args:{}},{address:primary,scopes:['search'],drafts:new Set()},
   {records,alive:()=>true,reviewUrl:'http://127.0.0.1/#ai'});
  checks.noAIExpansion=result.ok&&result.messages.length===0;
  checks.offlineWeek=c.snapshot().trace.overdue===1&&c.snapshot().trace.confirmed===6&&c.snapshot().trace.cleaned===0&&early;
  const first=byTitle('first');
  copy.put({...first,body:'altered after acknowledgment'});
  now+=210000;await c.poll();
  checks.recheckCopy=c.snapshot().copyDamaged&&c.snapshot().trace.cleaned===5&&store.has(fresh[0][0]);
  copy.put(first);
  const rollback={...opts,target:'pilot'};
  await policy({...rollback,apply:true,review:(await policy(rollback)).review});
  c.close();c=make();now+=210000;await c.poll();
  checks.rollback=count===3&&rules.length===1&&!await receive(alice,'after')&&c.snapshot().trace.cleaned===6&&
   unpack(fresh[0][1].packet,fresh[0][0],cfg(),now).address===primary;
  checks.rateLimit=await c.poll(true)==='recent'&&c.snapshot().listToday>=1;
  const tagged={...opts,bounces:true};
  checks.blockMissingSubaddress=await rejected(()=>policy(tagged));
  subaddress=true;
  await policy({...tagged,apply:true,review:(await policy(tagged)).review});
  const tag='me+srb'+'a'.repeat(32)+'@example.test';
  const received=await receive(bob,'bounce',undefined,'',tag);
  const [name,packet]=[...store].at(-1);
  checks.bounce=received&&cfg().bounces===true&&unpack(packet.packet,name,cfg(),Date.now()).address===primary&&
   !await receive(bob,'wrong',undefined,'','me+other@example.test');
  // Token import must be read-only, tied to the primary recipient, and keep
  // the DNS credential out of the Worker and account authorization headers.
  const scoped=randomBytes(28).toString('hex'),loginToken=randomUUID();
  const fakeDns={resolveTxt:async()=>[[manualSPF(domain)]],resolve4:async()=>[],resolve6:async()=>[],
   resolveCname:async()=>[],resolveMx:async()=>[{exchange:'route1.mx.cloudflare.net'}]};
  let deny=false;
  const simulated=async (url,o)=>{
   if(!url.startsWith('https://api.cloudflare.com/client/v4/')||(o.method||'GET')!=='GET'||o.redirect!=='error')throw Error('unexpected call');
   const path=url.slice('https://api.cloudflare.com/client/v4'.length);
   const dnsPath=path.startsWith(z+'/dns_records?');
   if(o.headers.Authorization!=='Bearer '+(dnsPath?scoped:loginToken))throw Error('credential scope');
   if(dnsPath&&deny)throw Error(scoped);
   const result=dnsPath?(new URL(url).searchParams.get('name')===domain?
    [{id:'e'.repeat(32),type:'TXT',name:domain,content:manualSPF(domain)}]:[]):
    path.startsWith('/zones?')?[{...await api(z),id:zone}]:await api(path);
   return Response.json({success:true,result});
  };
  const link={root,db,address:primary,token:scoped,login:async()=>loginToken,request:simulated,dns:fakeDns};
  checks.linkIdentity=await rejected(()=>linkSPF({...link,address:sender}));
  checks.linkBusy=await rejected(()=>linkSPF(link));
  await direct.handle('disable',{domain},owner);
  deny=true;
  const denial=await linkSPF(link).then(()=>null,e=>e);
  checks.linkFailure=denial?.code===409&&!denial.message.includes(scoped)&&!spfAvailable(root,primary);
  deny=false;
  const linked=await linkSPF(link);
  checks.linkReadOnly=linked.connected&&spfAvailable(root,primary)&&!JSON.stringify(linked).includes(scoped)&&
   await rejected(()=>linkSPF(link))&&!!(await linkSPF({...link,replace:true})).connected;
  return {scope:'offline-simulation',ok:Object.values(checks).every(Boolean),checks};
 }finally{c?.close();db?.close();releaseVault(root);rmSync(root,{force:true,recursive:true})}
}
