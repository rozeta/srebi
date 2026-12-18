import {createHash,createPublicKey,generateKeyPairSync,randomBytes} from 'node:crypto';
import {join} from 'node:path';
import {existsSync,readFileSync,mkdirSync,lstatSync,writeFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {vault,secret,protect,atomic} from '../security/vault.mjs';
import {domainName} from '../../core/mail-api.mjs';

const guard=value=>{if(!value)throw Error('수신 설정이 다르거나 기존 설정과 충돌해요. 기존 리소스를 유지합니다.')};
const hash=s=>createHash('sha256').update(s).digest('hex');
const validId=s=>typeof s==='string'&&/^[a-f0-9]{32}$/.test(s);
const email=s=>{
 guard(/^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@[a-z0-9.-]+$/.test(s||'')&&!s.includes('..'));
 return domainName(s.split('@')[1]);
};
const match=(rule,p)=>rule?.enabled===true&&rule.matchers?.length===1&&rule.matchers[0].type==='literal'&&rule.matchers[0].field==='to'&&rule.matchers[0].value===p.primary&&rule.actions?.length===1&&rule.actions[0].type==='worker'&&rule.actions[0].value?.length===1&&rule.actions[0].value[0]===p.name;
// No MX, catch-all, forwarding or existing Worker changes. Only explicitly opted-in pilots.
export async function provision({root,primary,sender,zone,api,apply=false,review,deploy,cli,receipts=false,screened=false}){
 const domain=email(primary);
 guard(typeof screened==='boolean');
 if(screened&&sender==='-')sender='';else email(sender);
 const file=join(root,'cloud.json'),pending=file+'.pending',v=vault(root);
 guard(v&&validId(zone)&&!existsSync(file)&&primary!==sender);
 const db=new DatabaseSync(join(root,'postroom.sqlite'),{readOnly:true});
 try{guard(db.prepare("SELECT 1 FROM mailboxes m JOIN domains d ON m.owner=d.owner WHERE m.owner='local-operator' AND m.address=? AND d.domain=?").get(primary,domain))}finally{db.close()}
 const z='/zones/'+zone,meta=await api(z),account=meta.account?.id;
 guard(validId(account)&&meta.name===domain&&meta.status==='active');
 const base='/accounts/'+account,route=z+'/email/routing',mail=await api(route);
 guard(mail.status==='ready'&&mail.synced===true);
 const read=()=>JSON.parse(v.open('cloud-setup',readFileSync(pending,'utf8')));
 let state=existsSync(pending)?read():null;
 const name='postroom-rx-'+hash(zone+' '+primary+' '+readFileSync(join(root,'vault.info'),'utf8')).slice(0,20);
 const source=readFileSync(new URL('./worker.mjs',import.meta.url));
 const plan={zone,account,primary,sender,name,workerSha256:hash(source),retentionDays:screened?30:7,...(screened?{profile:'screened-v1',generalSenders:true}:{}),...(receipts?{attemptRecordDays:30,kvWritesPerMessage:2}:{}),maxBytes:25*1024*1024-1024,add:['KV namespace','email-only Worker','exact recipient rule']};
 plan.review=hash(JSON.stringify(plan)).slice(0,24);
 guard(!state||state.review===plan.review);
 const rules=await api(route+'/rules?per_page=100');
 guard(Array.isArray(rules)&&rules.length<100);
 const taken=rules.filter(r=>r.matchers?.some(m=>m.value?.toLowerCase()===primary));
 guard(!taken.length||state?.deployed&&taken.length===1&&match(taken[0],plan));
 const workers=await api(base+'/workers/scripts');
 guard(Array.isArray(workers)&&workers.some(x=>x.id===name)===!!state?.deployed);
 const dir=join(root,'reply-pilot'),key=join(dir,'device.pem');
 guard(!existsSync(dir)||lstatSync(dir).isDirectory());
 guard(state||!existsSync(key));
 if(!apply)return plan;
 guard(review===plan.review&&typeof deploy==='function');
 const save=()=>atomic(pending,v.seal('cloud-setup',JSON.stringify(state)),b=>guard(JSON.parse(v.open('cloud-setup',b.toString())).review===review));
 if(!state){
  state={review,mac:randomBytes(32).toString('base64')};
  save();
 }
 if(!existsSync(key)){
  guard(!state.namespace);
  mkdirSync(dir,{recursive:true,mode:0o700});
  const kp=generateKeyPairSync('rsa',{modulusLength:3072});
  const bytes=kp.privateKey.export({format:'pem',type:'pkcs8'});
  writeFileSync(key,protect(root,key,bytes),{flag:'wx',mode:0o600});
 }
 const pub=createPublicKey(secret(root,key));
 guard(pub.asymmetricKeyType==='rsa'&&pub.asymmetricKeyDetails.modulusLength===3072);
 const publicKey=pub.export({type:'spki',format:'der'}).toString('base64');
 guard(!state.publicKey||state.publicKey===publicKey);
 state.publicKey=publicKey;save();
 if(!state.namespace){
  const ns=await api(base+'/storage/kv/namespaces',{title:name});
  guard(validId(ns.id)&&ns.title===name);state.namespace=ns.id;save();
 }
 const cfg={primary,alias:'',sender,...(screened?{profile:'screened-v1'}:{}),mac:state.mac,namespace:state.namespace,account,cli,receipts:!!receipts};
 if(!state.deployed){
  const config={account_id:account,name,main:'receive.mjs',compatibility_date:'2026-08-01',workers_dev:false,preview_urls:false,observability:{enabled:false},
   vars:{...(screened?{RECEIVE_PROFILE:'screened-v1'}:{}),...(receipts?{RECEIPT_DAYS:'30'}:{}),PRIMARY:primary,RECIPIENT:primary,TEST_FROM:sender,PUBLIC_KEY:publicKey},kv_namespaces:[{binding:'BUFFER',id:state.namespace}]};
  await deploy({source,config,mac:state.mac});
  state.deployed=true;save();
 }
 if(!taken.length){
  const result=await api(route+'/rules',{name:'Srebi pilot',enabled:true,matchers:[{type:'literal',field:'to',value:primary}],actions:[{type:'worker',value:[name]}]});
  guard(match(result,plan));
 }
 guard(!existsSync(file));
 atomic(file,v.seal('cloud-config',JSON.stringify(cfg)),b=>guard(JSON.stringify(JSON.parse(v.open('cloud-config',b.toString())))===JSON.stringify(cfg)));
 return {installed:true,primary,name};
}
