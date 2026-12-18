import {once} from 'node:events';
import {existsSync} from 'node:fs';
import {isIP} from 'node:net';
import {networkInterfaces} from 'node:os';
import {join,resolve} from 'node:path';
import {domainName} from '../core/mail-api.mjs';
import {openStore} from '../selfhost/store.mjs';
import {init} from '../selfhost/security/vault.mjs';
import {codecs,secureStore} from '../selfhost/security/storage.mjs';
import {recovery} from '../selfhost/security/recovery.mjs';
import {engine} from '../selfhost/direct/engine.mjs';
import {travelClient} from '../selfhost/travel/client.mjs';
import {createIdentity,card,profile,localOrigin} from '../selfhost/travel/identity.mjs';
import {homeService} from '../selfhost/travel/sync.mjs';

process.umask(0o077);
const args=process.argv.slice(2);
const highPort=args.at(-1)==='--sync-8443';
if(highPort)args.pop();
// One explicitly selected HTTPS service port. SMTP stays on 25.
const syncPort=highPort?8443:443;
const [command,folder,file,hash,target,approval,...extra]=args;
const usage='사용법은 selfhost/travel/README.md에서 확인하세요. 외부 연결 없이 시험하려면 npm run travel:proof';
async function start(server,port,address){
 server.listen(port,address);
 await once(server,'listening');
}
async function run(){
 if(!folder||extra.length||highPort&&!['home','away'].includes(command))throw Error(usage);
 const dir=resolve(folder);
 const announce=()=>{
  const result=card(dir);
  console.log('공유할 공개 카드  '+result.path+'\n카드 SHA-256  '+result.hash+'\n상대 기기에서 직접 지문을 대조하세요. 폴더와 개인키는 공유하지 마세요.');
 };
 if(command==='home-init'&&!file){createIdentity(dir,'home');announce();return}
 if(command==='away-init'&&!file){
  createIdentity(dir,'away');
  let done=false;
  const server=travelClient({enroll:dir,registered(){
   if(!done){announce();done=true;server.close()}
  }});
  await start(server,4319,'127.0.0.1');
  console.log('5분 안에 개인 브라우저로 '+localOrigin+' 에서 이 브라우저 등록을 누르세요.');
  setTimeout(()=>server.close(),300000).unref();
  return;
 }
 if(!file||!hash||!target)throw Error(usage);
 if(command==='away'&&!approval){
  const identity=profile(dir,'away',file,hash);
  const host=isIP(target)&&!target.includes('%')?target:domainName(target);
  const server=travelClient({remote:{identity,host,port:syncPort}});
  await start(server,4319,'127.0.0.1');
  console.log('이동 메일함  '+localOrigin+'/#inbox\n등록한 브라우저에서만 사용하세요.');
  return;
 }
 if(command!=='home'||approval!=='--enable-sync'||!isIP(target)||
  !Object.values(networkInterfaces()).flat().some(n=>n.address===target))throw Error(usage);
 if(!process.env.POSTROOM_DATA||process.env.POSTROOM_BRIDGE_KEY||process.env.POSTROOM_INBOUND_ONLY)
  throw Error('별도 SMTP 전용 설치의 POSTROOM_DATA를 명시하세요. 브리지 구성은 사용할 수 없어요.');
 const root=resolve(process.env.POSTROOM_DATA);
 if(!['postroom.sqlite','vault.info','browser.pub'].every(n=>existsSync(join(root,n)))||existsSync(join(root,'cloud.json')))
  throw Error('도메인과 메일 주소를 설정한 별도 SMTP 전용 설치가 필요해요. 기존 수신은 유지하세요.');
 const identity=profile(dir,'home',file,hash);
 init(root);
 const db=openStore(join(root,'postroom.sqlite'));
 secureStore(root);
 const direct=engine({db,root,smtpOnly:true});
 const server=homeService({identity,db,direct,storage:codecs(root),copy:recovery(root)});
 await start(server,syncPort,target);
 setInterval(()=>direct.tick().catch(()=>console.warn('발송 상태 확인 필요')),3000).unref();
 console.log('등록한 한 기기와 동기화 중 · HTTPS '+syncPort+' · SMTP 발송 대기열 실행 중\n인터넷 수신은 별도 SMTP 수신기(TCP 25)에서 확인하세요.');
}
run().catch(e=>{
 console.error(e.code==='EADDRINUSE'?'사용 중인 포트예요. 다른 포트로 전환하지 않습니다.':
 e.code==='EACCES'?'지정 주소와 포트 권한을 확인하세요. 관리자로 실행하지 마세요. 이동 메일함 가이드의 --sync-8443 설정을 참고하세요.':
 e.code==='EEXIST'?'기존 기기 폴더는 덮어쓰지 않습니다.':e.message);
 process.exitCode=1;
});
