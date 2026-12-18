// Offline by default. Only the local operator can request one signed DNS
// transaction. The browser and AI interfaces cannot execute this command.
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {resolve,join,isAbsolute} from 'node:path';
import {domainName} from '../core/mail-api.mjs';
import {internet4} from '../selfhost/direct/dns.mjs';
import {updateRequest} from '../selfhost/direct/home.mjs';

function requireOK(value,why){if(!value)throw Error(why)}
function main(){
 const [verb,raw,previous,next,zoneName,server,consent,...rest]=process.argv.slice(2);
 requireOK(['review','apply'].includes(verb)&&raw&&previous&&next,
   'Usage: npm run home-dns -- review <verified-subdomain> <previous-public-ip> <current-public-ip>');
 const domain=domainName(raw);
 const base=domain.split('.').slice(1).join('.');
 const db=new DatabaseSync(join(resolve(process.env.POSTROOM_DATA||'postroom-data'),'postroom.sqlite'),{readOnly:true});
 let route;
 try{
  const owned=db.prepare("SELECT 1 FROM domains WHERE domain=? AND owner='local-operator'");
  requireOK(owned.get(domain)&&owned.get(base),'Verify both domains in the paired browser first.');
  route=db.prepare("SELECT * FROM direct_routes WHERE domain=? AND profile='home'").get(domain);
 }finally{db.close()}
 requireOK(route&&route.ip===next&&!route.active,'Pause home sending and prepare this IP in the paired browser first.');
 const request=updateRequest(route,previous);
 if(verb==='review'){
  process.stdout.write(request);return;
 }
 const zone=domainName(zoneName);
 requireOK((zone===base||zone===domain)&&internet4(server)&&consent==='--approve-one-address-change'&&!rest.length,
  'Require the verified zone, authoritative DNS server IPv4, and explicit one-change authorization.');
 const file=process.env.SREBI_DNS_UPDATE_KEY;
 requireOK(file&&isAbsolute(file)&&process.getuid&&process.getuid()!==0,'Configure an absolute private TSIG key path as a non-root user.');
 const st=lstatSync(file);
 requireOK(st.isFile()&&st.uid===process.getuid()&&st.nlink===1&&(st.mode&0o077)===0,'Key file must be private to the current operator.');
 const result=spawnSync('nsupdate',['-v','-k',file],{
  input:'server '+server+'\nzone '+zone+'.\n'+request,
  stdio:['pipe','ignore','ignore'],env:{PATH:'/usr/bin:/usr/local/bin:/opt/homebrew/bin:/bin'},timeout:13000,killSignal:'SIGKILL'
 });
 requireOK(result.status===0,'Update unconfirmed. Check the authoritative answer before retrying. No automatic retry.');
 console.log('DNS server accepted one A-record update. Recheck DNS and confirm the current assignment in the app. Sending remains paused.');
}
try{main()}catch(e){console.error(e.code?'Check local configuration and permissions.':e.message);process.exitCode=1}
