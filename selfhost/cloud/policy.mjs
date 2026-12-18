import {createPublicKey,createHash} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {join} from 'node:path';
import {readFileSync,lstatSync} from 'node:fs';
import {atomic,secret,vault} from '../security/vault.mjs';
import {addressOf} from '../../core/mail-api.mjs';
const check=(ok,why='profile')=>{if(!ok)throw Error(why)};
const hex=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x);
const sha=x=>createHash('sha256').update(x).digest('hex');
const versionID=x=>typeof x==='string'&&/^[a-f0-9-]{32,36}$/.test(x);
const sourceFile=new URL('./worker.mjs',import.meta.url);
export function localProfile(root,primary){
 const file=join(root,'cloud.json'),v=vault(root);
 check(v&&lstatSync(file).isFile()&&lstatSync(file).nlink===1);
 const raw=readFileSync(file,'utf8'),cfg=JSON.parse(v.open('cloud-config',raw));
 check(primary===addressOf(primary)&&primary===cfg.primary&&hex(cfg.account)&&hex(cfg.namespace));
 check((cfg.sender===''||cfg.sender===addressOf(cfg.sender))&&(!cfg.alias||cfg.alias===addressOf(cfg.alias)));
 check(!cfg.profile||['screened-v1','pilot'].includes(cfg.profile));
 const domain=primary.split('@')[1];
 const db=new DatabaseSync(join(root,'postroom.sqlite'),{readOnly:true});
 try{check(db.prepare("SELECT 1 FROM mailboxes m JOIN domains d ON d.owner=m.owner WHERE m.owner='local-operator' AND m.address=? AND d.domain=?").get(primary,domain))}
 finally{db.close()}
 const pub=createPublicKey(secret(root,join(root,'reply-pilot','device.pem')));
 check(pub.asymmetricKeyType==='rsa'&&pub.asymmetricKeyDetails.modulusLength===3072&&Buffer.from(cfg.mac,'base64').length===32);
 return {cfg,domain,publicKey:pub.export({type:'spki',format:'der'}).toString('base64'),save(next){
  check(raw===readFileSync(file,'utf8'),'changed');
  const bytes=JSON.stringify(next);
  atomic(file,v.seal('cloud-config',bytes),saved=>check(v.open('cloud-config',saved.toString()).toString()===bytes));
 }};
}
// Only the existing literal recipient rule. Do not create, delete or edit routes,
// namespaces, DNS entries, deployment credentials, or the device decryption key.
export async function policy({root,primary,target,get,zone,review,apply=false,bounces,deploy}){
 check(['screened-v1','pilot'].includes(target));
 const local=localProfile(root,primary);
 const {cfg,domain,publicKey}=local;
 check(target!=='pilot'||cfg.sender,'sender');
 if(!zone){
  const found=await get('/zones?name='+encodeURIComponent(domain)+'&account.id='+cfg.account);
  check(found.length===1,'zone');zone=found[0].id;
 }
 check(hex(zone),'zone');
 const z='/zones/'+zone,details=await get(z);
 check(details.name===domain&&details.account?.id===cfg.account&&details.status==='active','zone');
 const routing=z+'/email/routing',state=await get(routing);
 check(state.status==='ready'&&state.synced===true,'routing');
 const rules=await get(routing+'/rules?per_page=100');
 check(Array.isArray(rules)&&rules.length<100,'rules');
 const hits=rules.filter(r=>r.matchers?.some(m=>m.value?.toLowerCase()===primary));
 const rule=hits[0],action=rule?.actions?.[0],name=action?.value?.[0];
 check(hits.length===1&&rule.enabled===true&&rule.matchers.length===1&&
  rule.matchers[0].field==='to'&&rule.matchers[0].type==='literal'&&rule.actions?.length===1&&
  action?.type==='worker'&&action.value?.length===1&&/^[a-z0-9-]{1,63}$/.test(name),'rules');
 const base='/accounts/'+cfg.account+'/workers/scripts/'+name;
 async function active(){
  const current=(await get(base+'/deployments')).deployments?.[0],part=current?.versions?.[0];
  check(current?.versions?.length===1&&part.percentage===100&&versionID(part.version_id),'version');
  const version=await get(base+'/versions/'+part.version_id);
  check(version.id===part.version_id&&Array.isArray(version.resources?.bindings),'version');
  const bindings=version.resources.bindings;
  const map=new Map(bindings.map(b=>[b.name,b]));
  check(map.size===bindings.length&&Array.from(map.keys()).every(n=>['PRIMARY','RECIPIENT','PUBLIC_KEY','TEST_FROM','RECEIPT_DAYS','INGRESS_MAC','BUFFER','RECEIVE_PROFILE','SPF_BOUNCES'].includes(n)),'bindings');
  const text=name=>map.get(name)?.type==='plain_text'?map.get(name).text:undefined;
  check(text('PRIMARY')===primary&&[primary,cfg.alias||primary].includes(text('RECIPIENT'))&&
   text('TEST_FROM')===cfg.sender&&text('PUBLIC_KEY')===publicKey&&
   map.get('BUFFER')?.type==='kv_namespace'&&map.get('BUFFER').namespace_id===cfg.namespace&&
   map.get('INGRESS_MAC')?.type==='secret_text','bindings');
  check(!map.has('RECEIPT_DAYS')||text('RECEIPT_DAYS')==='30','bindings');
  check(!map.has('RECEIVE_PROFILE')||['screened-v1','pilot'].includes(text('RECEIVE_PROFILE')),'bindings');
  check(!map.has('SPF_BOUNCES')||text('SPF_BOUNCES')==='v1','bindings');
  return {version:version.id,bounces:text('SPF_BOUNCES')==='v1',profile:text('RECEIVE_PROFILE')||'pilot',recipient:text('RECIPIENT'),receipts:text('RECEIPT_DAYS')==='30'};
 }
 const prev=await active(),source=readFileSync(sourceFile);
 const tagged=target==='screened-v1'&&(bounces??prev.bounces);
 check(!tagged||state.support_subaddress===true,'subaddress');
 const plan={primary,bounces:tagged,worker:name,currentVersion:prev.version,cloudProfile:prev.profile,localProfile:cfg.profile||'pilot',
  target,retentionDays:target==='screened-v1'?30:7,existingMailTTLUnchanged:true,
  changesDNS:false,changesSending:false,changesRouting:false,publicHttp:false,workerSha256:sha(source)};
 plan.review=sha(JSON.stringify([plan,prev,zone,cfg.account,cfg.namespace,publicKey])).slice(0,24);
 if(!apply)return plan;
 check(review===plan.review&&typeof deploy==='function','review');
 check(JSON.stringify(await active())===JSON.stringify(prev),'changed');
 if(prev.profile!==target||prev.bounces!==tagged){
  // Permit local collection of already queued m- packets even on rollback or
  // if a deployment succeeded but its confirmation never reached this Mac.
  if(!cfg.readScreened)local.save({...cfg,readScreened:true});
  const config={account_id:cfg.account,name,main:'receive.mjs',compatibility_date:'2026-08-01',
   workers_dev:false,preview_urls:false,observability:{enabled:false},
   vars:{PRIMARY:primary,RECIPIENT:prev.recipient,TEST_FROM:cfg.sender,PUBLIC_KEY:publicKey,RECEIVE_PROFILE:target,
    ...(tagged?{SPF_BOUNCES:'v1'}:{}),...(prev.receipts?{RECEIPT_DAYS:'30'}:{})},kv_namespaces:[{binding:'BUFFER',id:cfg.namespace}]};
  await deploy({source,config});
 }
 const after=await active();
 check(after.bounces===tagged&&after.profile===target&&after.recipient===prev.recipient&&after.receipts===prev.receipts,'confirm');
 const latest=localProfile(root,primary);
 check(latest.publicKey===publicKey&&latest.cfg.namespace===cfg.namespace&&latest.cfg.account===cfg.account,'changed');
 latest.save({...latest.cfg,bounces:tagged,profile:target,receipts:after.receipts,readScreened:!!(latest.cfg.readScreened||target==='screened-v1')});
 return {verified:true,primary,profile:target,version:after.version,restartRequired:true};
}
