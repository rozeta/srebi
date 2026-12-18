import {parseCall,permitted} from './ai-tools.js';
import {indicators} from './filter.js';
import {filePolicy,fileBytes,documentKind,checkedFile,bytesOf} from './attachments.js';
const reject=error=>({ok:false,error});
const norm=v=>String(v??'').normalize('NFKC').toLowerCase().replace(/\s+/gu,' ').trim();
const address=/^[a-z0-9](?:[a-z0-9_.+-]{0,62}[a-z0-9])?@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const safeAddr=a=>typeof a==='string'&&address.test(a)&&a.length<=254&&!a.includes('..');
const allowed=(m,g)=>{
 if(m.publicSender||m.imported||typeof m.id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(m.id)||!['inbox','sent'].includes(m.folder))return false;
 if(m.folder==='sent')return g.scopes.includes('sent')&&m.from===g.address;
 return m.to===g.address&&m.authentication==='cloudflare-dmarc'&&!m.flags?.length&&!indicators(m).length;
};
const header=(m,base)=>({id:m.id,sourceUrl:base+'/#detail/'+m.id,folder:m.folder,subject:(m.subject||'').slice(0,300),from:(m.from||'').slice(0,280),to:m.to,
 date:new Date(m.created).toISOString(),files:m.attachments?.length||0});
function page(text,offset=0,length=3000){
 const end=Math.min(text.length,offset+length);
 return {offset,text:text.slice(offset,end),nextOffset:end<text.length?end:null};
}
function matches(m,a){
 if(m.folder!==(a.folder||'inbox'))return false;
 if(a.since&&m.created<Date.parse(a.since))return false;
 return !a.from||norm(m.from).includes(norm(a.from));
}
// Exact phrase plus token frequency and adjacent Korean syllables. Only a
// small set of the best passages is retained, with original source offsets.
function retrieve(messages,query,base,limit=4){
 const phrase=norm(query),words=[...new Set(phrase.split(/[^\p{L}\p{N}]+/u).filter(Boolean))].slice(0,12);
 const pairs=new Set();
 for(const w of words)if(/^[가-힣]{3,}$/.test(w))for(let i=0;i+1<w.length&&pairs.size<20;i++)pairs.add(w.slice(i,i+2));
 function weight(t){
  if(!t)return 0;
  let score=t.includes(phrase)?12:0;
  for(const word of words){
   let i=t.indexOf(word);
   if(i>=0)score+=4+(t.indexOf(word,i+word.length)>=0?1:0);
  }
  let common=0;for(const p of pairs)if(t.includes(p))common++;
  if(common>=2||pairs.size===2&&common)score+=common/Math.max(1,pairs.size)*3;
  return score;
 }
 const top=[];
 for(const m of messages){
  const prior=weight(norm(m.subject))*1.8+weight(norm(m.from));
  let best;
  for(let start=0;start<Math.max(1,m.body.length);start+=600){
   const passage=m.body.slice(start,start+800),score=prior+weight(norm(passage));
   if(score>0&&(!best||best.score<score))best={score,start,passage};
   if(start+800>=m.body.length)break;
  }
  if(!best)continue;
  top.push({...best,m});top.sort((a,b)=>b.score-a.score||b.m.created-a.m.created);
  if(top.length>limit)top.pop();
 }
 return top.map(({start,passage,m})=>({...header(m,base),offset:start,end:start+passage.length,passage,source:'postroom:'+m.id+'#'+start}));
}
export async function answer(call,grant,{records,save,reviewUrl,ready,alive,extract,materialize=async f=>f}){
 const {name,args:a={}}=call,k=parseCall(name,a);
 if(!k||!alive()||!permitted(k,a,grant.scopes))return reject('permission_required');
 const base=new URL(reviewUrl).origin;
 if(k==='delivery'){
  if(!grant.drafts.has(a.id))return reject('not_found');
  const m=records.find(m=>m.id===a.id&&m.from===grant.address);
  return m?{ok:true,id:m.id,state:m.folder==='sent'?m.state:'draft'}:reject('not_found');
 }
 if(k==='search'||k==='context'){
  const candidates=records.filter(m=>matches(m,a)&&allowed(m,grant));
  if(k==='context')return {ok:true,passages:retrieve(candidates,a.query,base,a.limit)};
  const phrase=norm(a.query);
  const rows=candidates.filter(m=>!phrase||[m.subject,m.from,m.to,...(grant.scopes.includes('read')?[m.body]:[])].some(t=>norm(t).includes(phrase))).sort((x,y)=>y.created-x.created);
  const start=a.offset||0,end=start+(a.limit||5);
  return {ok:true,messages:rows.slice(start,end).map(m=>header(m,base)),nextOffset:end<rows.length?end:null};
 }
 if(k==='prepare_send'){
  if(grant.drafts.size>=5)return reject('draft_limit');
  let to=a.to,subject=a.subject,inReplyTo='';
  if(a.replyToId){
   const src=records.find(m=>m.id===a.replyToId&&m.folder==='inbox'&&allowed(m,grant));
   if(!src||!safeAddr(src.fromMailbox))return reject('reply_unavailable');
   to=src.fromMailbox;
   subject=(/^re:/i.test(src.subject)?src.subject:'Re: '+(src.subject||'')).slice(0,500);
   if(/^<[^<>\s]{1,240}>$/.test(src.messageId))inReplyTo=src.messageId;
  }
  if(!safeAddr(to)||/[\r\n\u202a-\u202e\u2066-\u2069]/.test(subject))return reject('invalid_recipient_or_subject');
  const draft={id:crypto.randomUUID(),created:Date.now(),from:grant.address,to,subject,inReplyTo,body:a.body,folder:'draft',attachments:[],aiDraft:true};
  const prev=[...grant.drafts].find(id=>records.some(m=>m.id===id&&m.to===to&&m.subject===subject&&m.body===a.body&&m.inReplyTo===inReplyTo));
  if(prev)return {ok:true,id:prev,state:'already_prepared',reviewUrl};
  if(!alive())return reject('locked');
  await save(draft);
  grant.drafts.add(draft.id);
  return {ok:true,id:draft.id,state:'draft',sent:false,reviewUrl,canSend:!!ready,action:'Review the draft in Srebi. Only the owner can send.'};
 }
 const m=records.find(m=>m.id===a.id&&allowed(m,grant));
 if(!m)return reject('not_found');
 if(k==='read')return {ok:true,...header(m,base),...page(m.body,a.offset,a.length),
  attachments:(m.attachments||[]).map((file,index)=>{
   const permission=documentKind(file)?'document':/\.txt$/i.test(file.name)?'text':null;
   const readable=!!permission&&m.folder==='inbox'&&grant.scopes.includes(permission)&&checkedFile(file);
   return {index,name:file.name,bytes:fileBytes(file),readable,
    tool:readable?(permission==='document'?'postroom_read_document':'postroom_read_text_attachment'):undefined};
  })};
 if(k==='read_document'){
  const f=m.attachments?.[a.index];
  if(m.folder!=='inbox'||!documentKind(f)||!checkedFile(f)||!extract)return reject('file_not_allowed');
  const file=await materialize(f);
  if(!alive())return reject('locked');
  const result=await extract({name:f.name,data:file.data});
  if(!alive())return reject('locked');
  if(!result?.ok||typeof result.text!=='string'||result.text.length>200000)return reject('file_not_allowed');
  const text=result.text;
  if(!text.trim())return reject('no_extractable_text');
  if(indicators({subject:f.name,body:text}).length)return reject('file_not_allowed');
  const ref={ok:true,id:m.id,index:a.index,name:f.name,sourceUrl:base+'/#detail/'+m.id,truncated:!!result.truncated};
  const source=offset=>'postroom:'+m.id+'/attachment/'+a.index+'#'+offset;
  if(a.query){
   const matches=retrieve([{...m,subject:'',from:'',body:text}],a.query,base,1);
   return {...ref,passages:matches.map(({passage,offset,end})=>({passage,offset,end,source:source(offset)}))};
  }
  return {...ref,...page(text,a.offset),source:source(a.offset||0)};
 }
 if(k==='read_text_attachment'){
  const f=m.attachments?.[a.index];
  if(m.folder!=='inbox'||f?.scan!=='clean'||!filePolicy(f)||!/\.txt$/i.test(f.name))return reject('file_not_allowed');
  const file=await materialize(f);
  if(!alive())return reject('locked');
  const text=new TextDecoder('utf-8',{fatal:true}).decode(bytesOf(file.data));
  if(indicators({body:text}).length)return reject('file_not_allowed');
  return {ok:true,id:m.id,sourceUrl:base+'/#detail/'+m.id,index:a.index,name:f.name,...page(text,a.offset)};
 }
 return reject('unsupported');
}
