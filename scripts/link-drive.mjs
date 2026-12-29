import {resolve} from 'node:path';
import {link} from '../selfhost/backup/google.mjs';
import {backups} from '../selfhost/backup/service.mjs';
process.umask(0o077);
const root=resolve(process.env.POSTROOM_DATA||'postroom-data');
try{
 const [path,email]=process.argv.slice(2);
 if(path==='disconnect'){
  const b=backups(root);
  await b.choose('disconnect-drive');
  console.log('개인용 Drive 백업을 멈추고 이 기기의 개인용 연결 정보를 지웠어요. Google 계정에서도 앱 권한을 취소하세요.');
 }else{
  if(!email||!path)throw Error('client');
  console.log('지정한 Gmail 계정과 Drive의 파일별 권한을 직접 확인하세요. Google 응답을 기다리고 있어요.');
  await link(root,path,email);
  console.log('Google Drive 계정을 대조하고 기기 보관함으로 연결 정보를 암호화했어요.');
 }
}catch(e){
 console.error(({account:'지정한 Gmail 계정과 일치하지 않아요.',client:'소유자 전용 Google 데스크톱 앱 JSON 파일과 Gmail 주소를 확인하세요.',scope:'Drive 파일별 권한이 아니어서 중단했어요.',drive:'Drive API 설정을 확인하세요.',timeout:'인증 시간이 만료됐어요.'})[e.message]||'Google 연결을 마치지 못했어요. 앱 등록과 동의를 확인하세요.');
 process.exitCode=1;
}
