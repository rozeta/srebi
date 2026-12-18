import {createHash} from 'node:crypto';
import {domainName} from '../../core/mail-api.mjs';
import {keys} from '../direct/mail.mjs';
import {resolver} from '../direct/dns.mjs';
export async function inspectZone({domain,root,challenge,verified,dns=resolver,create=false}){
 domain=domainName(domain);
 let candidates=[];
 if(verified){
  const k=await keys(root,domain,create);
  candidates.push({type:'TXT',name:k.selector+'._domainkey.'+domain,content:'v=DKIM1; k=rsa; p='+k.publicData});
  candidates.push({type:'TXT',name:'_dmarc.'+domain,content:'v=DMARC1; p=none'});
 }else{
  if(!/^postroom-[a-f0-9-]{36}$/.test(challenge||''))throw Error('소유권 확인값이 필요해요.');
  candidates=[{type:'TXT',name:'_postroom-verification.'+domain,content:challenge}];
 }
 async function lookup(f){
  try{return await f()}catch(e){if(e.code==='ENODATA'||e.code==='ENOTFOUND')return [];throw e}
 }
 const mx=(await lookup(()=>dns.resolveMx(domain))).map(r=>r.exchange.toLowerCase().replace(/\.$/,'')).sort();
 const txt=(await lookup(()=>dns.resolveTxt(domain))).map(a=>a.join(''));
 const spf=txt.filter(t=>/^v=spf1(?: |$)/i.test(t));
 const actions=[];
 for(const item of candidates){
  const current=(await lookup(()=>dns.resolveTxt(item.name))).map(a=>a.join(''));
  const alias=await lookup(()=>dns.resolveCname(item.name));
  const managedPolicy=item.name==='_dmarc.'+domain&&current.length===1&&/^v=DMARC1\s*;/i.test(current[0]);
  const state=alias.length?'conflict':!current.length?'add':current.length===1&&current[0]===item.content?'present':managedPolicy?'preserve':'conflict';
  actions.push({...item,state});
 }
 const snapshot={domain,mx,spf,actions};
 return {...snapshot,review:createHash('sha256').update(JSON.stringify(snapshot)).digest('hex').slice(0,24)};
}
export async function publishNew(plan,review,zone,api){
 if(plan.review!==review||!review||plan.actions.some(x=>x.state==='conflict'))throw Error('설정이 달라졌거나 충돌했어요.');
 if(!/^[a-f0-9]{32}$/.test(zone||''))throw Error('Zone ID를 확인하세요.');
 const base='/zones/'+zone;
 const zoneInfo=await api(base);
 if(zoneInfo.name!==plan.domain||zoneInfo.status!=='active')throw Error('승인한 도메인과 달라요.');
 const add=plan.actions.filter(x=>x.state==='add');
 if(!add.length)return 0;
 const posts=[];
 for(const {type,name,content} of add){
  if(type!=='TXT'||!name.endsWith('.'+plan.domain)||!/^(_postroom-verification\.|_dmarc\.|pr[a-f0-9]{12}\._domainkey\.)$/.test(name.slice(0,-plan.domain.length)))throw Error('지원하지 않는 레코드');
  const rows=await api(base+'/dns_records?name='+encodeURIComponent(name));
  if(!Array.isArray(rows)||rows.length)throw Error('기존 레코드를 유지합니다. 다시 확인하세요.');
  posts.push({name,type,content:content.match(/.{1,200}/g).map(x=>JSON.stringify(x)).join(' '),ttl:1});
 }
 const result=await api(base+'/dns_records/batch',{posts});
 if(result.posts?.length!==posts.length)throw Error('DNS 적용 결과를 다시 확인하세요.');
 return posts.length;
}
