// Explicit, user-selected originals only. Never open a mailbox, MIME part or URL.
import {pathToFileURL} from 'node:url';
const limit=131072;
const ensure=x=>{if(!x)throw Error('unverified evidence')};
const name=/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const outcomes=new Set(['pass','fail','softfail','temperror','permerror','neutral','none','policy']);
export function evidence(bytes,{provider,authserv,from,id,folder,selector}){
 ensure(['gmail','naver','outlook','yahoo','other'].includes(provider)&&['inbox','junk','other','unknown'].includes(folder));
 ensure(name.test(authserv)&&/^[a-z0-9._+-]{1,64}@[a-z0-9.-]+$/.test(from)&&/^[a-f0-9-]{36}$/.test(id)&&/^[a-z0-9_-]{1,63}$/.test(selector));
 const domain=from.split('@')[1];ensure(name.test(domain));
 const text=Buffer.from(bytes).subarray(0,limit+4).toString('latin1');
 const sep=/\r?\n\r?\n/.exec(text);
 ensure(sep&&sep.index<=limit);
 const lines=text.slice(0,sep.index).replace(/\r?\n[ \t]+/g,' ').split(/\r?\n/);
 ensure(lines.every(x=>/^[!-9;-~]+:/.test(x)&&!/[\0\r]/.test(x)));
 const all=k=>lines.filter(l=>l.toLowerCase().startsWith(k+':')).map(l=>l.slice(k.length+1).trim().toLowerCase());
 const same=(k,value)=>all(k).length===1&&all(k)[0]===value;
 ensure(same('from',from)&&same('message-id','<'+id+'@'+domain+'>'));
 const report={format:1,provider,source:'user-selected-original',folder,authentication:'unknown',spf:'unknown',dkim:'unknown',dmarc:'unknown'};
 // Never pick a lower matching result or infer a trust boundary from a brand.
 const headers=all('authentication-results');
 if(headers.length!==1)return report;
 const plain=headers[0].replace(/\([^()]*\)/g,' ');
 if(/["\\()]/.test(plain))return report;
 const [service,...methods]=plain.split(';').map(s=>s.trim());
 if(service!==authserv)return report;
 report.authentication='reported';
 for(const method of ['spf','dkim','dmarc']){
  const matches=methods.filter(s=>s.startsWith(method+'='));
  if(matches.length!==1)continue;
  const tokens=matches[0].split(/\s+/);
  const value=k=>{
   const parts=tokens.filter(t=>t.startsWith(k+'='));
   return parts.length===1?parts[0].slice(k.length+1):'';
  };
  const result=value(method);
  if(!outcomes.has(result))continue;
  if(result==='pass'){
   const mail=value('smtp.mailfrom');
   if(method==='spf'&&!(mail===domain||mail===from||new RegExp('^[a-z0-9._+-]+\\+srb[a-f0-9]{32}$').test(mail.split('@')[0])&&mail.split('@')[0].slice(0,-36)===from.split('@')[0]&&mail.endsWith('@'+domain)&&mail.split('@').length===2))continue;
   if(method==='dkim'&&(value('header.s')!==selector||!(value('header.d')===domain||!tokens.some(t=>t.startsWith('header.d='))&&value('header.i').endsWith('@'+domain))))continue;
   if(method==='dmarc'&&value('header.from')!==domain)continue;
  }
  report[method]=result;
 }
 return report;
}
async function selected(){
 let data=Buffer.alloc(0);
 for await(const chunk of process.stdin){
  data=Buffer.concat([data,chunk.subarray(0,limit+4-data.length)]);
  if(/\r?\n\r?\n/.test(data.toString('latin1'))||data.length===limit+4)break;
 }
 return data;
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{
  const [provider,authserv,from,id,selector,folder,...extra]=process.argv.slice(2);
  ensure(!extra.length&&folder&&!process.stdin.isTTY);
  console.log(JSON.stringify(evidence(await selected(),{provider,authserv,from,id,selector,folder}),null,2));
 }catch{process.exitCode=1;console.error('No matching evidence. See COMPATIBILITY.md.')}
}
