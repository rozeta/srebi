// Explicit category-only input. No filesystem, system inventory or network.
import {pathToFileURL} from 'node:url';
const choices={
 install:['alone','assisted','blocked','pending'],
 recovery:['pass','fail','pending'],
 day14:['using','stopped','pending'],
 benefit:['verified-copy','offline-receive','local-storage','direct-send','none','pending'],
 blocker:['runtime','instructions','permissions','disk','dns','network','other','none','pending']
};
function clean(row){
 if(!row||typeof row!=='object'||Array.isArray(row)||Object.keys(row).length!==Object.keys(choices).length)throw Error();
 const record={};
 for(const [name,values] of Object.entries(choices)){
  if(!Object.hasOwn(row,name)||!values.includes(row[name]))throw Error();
  record[name]=row[name];
 }
 if(['blocked','pending'].includes(record.install)&&record.day14==='using')throw Error();
 return record;
}
export function summarize(list){
 if(!Array.isArray(list)||list.length>100)throw Error();
 const rows=list.map(clean);
 const alone=rows.filter(v=>v.install==='alone'&&v.recovery==='pass').length;
 const retained=rows.filter(v=>v.day14==='using'&&v.recovery==='pass'&&!['none','pending'].includes(v.benefit)).length;
 const complete=rows.filter(v=>![v.install,v.recovery,v.day14,v.benefit,v.blocker].includes('pending')).length;
 const blockers=Object.fromEntries(choices.blocker.map(k=>[k,rows.filter(r=>r.blocker===k).length]));
 return {participants:rows.length,complete,independentRecovery:alone,retainedWithBenefit:retained,blockers,
  review:rows.length!==5||complete!==5?'incomplete':alone>=3&&retained>=2?'review-interviews':'review-scope'};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 try{
  if(process.stdin.isTTY)throw Error();
  let raw='';
  process.stdin.setEncoding('utf8');
  for await(const part of process.stdin){raw+=part;if(raw.length>32768)throw Error()}
  console.log(JSON.stringify(summarize(JSON.parse(raw)),null,2));
 }catch{console.error('Invalid category file. See PILOT.md.');process.exitCode=1}
}
