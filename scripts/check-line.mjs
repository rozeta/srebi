import {checkLine} from '../selfhost/line/check.mjs';
import {readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {domainName} from '../core/mail-api.mjs';
const args=process.argv.slice(2);
if(args[0]==='--compare'){
 const labels=new Set(['no-ipv6','not-tested','select-ipv6','inconclusive','unknown-source','changed-source','no-confirmed-ptr','check-provider','tls-unavailable','review-spf','ready-for-dns-check']);
 const records=args.slice(1).map((file,i)=>{
  const report=JSON.parse(readFileSync(file));
  if(report.version!==1||report.mailSent!==false||report.trials?.length!==2||!report.trials.every((r,j)=>r.family===4+2*j&&labels.has(r.result)))throw Error('Invalid report');
  return {sample:i+1,ipv4:report.trials[0].result,ipv6:report.trials[1].result};
 });
 console.table(records);
}else{
 const consent=args[0]==='--gmail-tls';
 const domain=consent?domainName(args[1]):'example.test';
 if(consent){
  const db=new DatabaseSync(join(resolve(process.env.POSTROOM_DATA||'postroom-data'),'postroom.sqlite'),{readOnly:true});
  const known=db.prepare("SELECT 1 FROM domains WHERE domain=? AND owner='local-operator'").get(domain);
  db.close();if(!known)throw Error('도메인 소유권을 먼저 확인하세요.');
 }
 console.log(JSON.stringify(await checkLine({domain,consent}),null,2));
}
