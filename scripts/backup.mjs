import {resolve} from 'node:path';
import {backups} from '../selfhost/backup/service.mjs';
process.umask(0o077);
try{
 const service=backups(resolve(process.env.POSTROOM_DATA||'postroom-data'));
 const [action,a,b]=process.argv.slice(2);
 switch(action){
  case 'disconnect-standard':case 'use-standard':case 'use-drive':case 'folder-only':await service.choose(action);break;
  case 'drive':await service.setup({drive:true,codeFile:a});break;
  case 'folder':await service.setup({path:a,codeFile:b});break;
  case 'pause':case 'resume':await service.enable(action==='resume');break;
  case 'due':case 'now':await service.tick(action==='now');break;
  case 'fetch':console.log(JSON.stringify(await service.download(a,b)));break;
  case 'status':break;
  default:throw Error('usage');
 }
 const status=service.status();
 console.log(JSON.stringify(status));
 if(status.damaged||(['due','now'].includes(action)&&(!status.enabled||status.targets.some(t=>!t.paused&&t.failed))))process.exitCode=1;
}catch(e){
 console.error(({busy:'다른 백업 작업을 마친 뒤 시도하세요.',private:'코드 폴더는 소유자만 열 수 있게 설정하세요.',separate:'코드는 백업·앱 데이터와 별도 폴더에 보관하세요.',access:'먼저 Google Drive에 연결하세요.',account:'지정한 Google 계정과 달라요.',usage:'BACKUP.md의 설치 방법과 명령을 확인하세요.'})[e.message]||'백업을 완료하지 못했어요. 저장 위치, 연결과 기기 보관함을 확인하세요.');
 process.exitCode=1;
}
