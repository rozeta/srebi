// Offline pilot client. The user obtains a challenge from a participating ISP.
// No connection, packet filter change, or SMTP send is performed by this command.
import {DatabaseSync} from 'node:sqlite';
import {readFileSync,statSync} from 'node:fs';
import {resolve} from 'node:path';
import {domainName} from '../core/mail-api.mjs';
import {keys} from '../selfhost/direct/mail.mjs';
import {respond} from '../selfhost/direct/permission.mjs';

async function main(){
  const [isp,file]=process.argv.slice(2);
  if(!isp||!file||process.argv.length!==4)throw Error('node scripts/line-proof.mjs isp.example <challenge.json>');
  if(statSync(file).size>8192)throw Error('통신사 요청 파일이 너무 커요.');
  const c=JSON.parse(readFileSync(file,'utf8'));
  if(c.isp!==domainName(isp))throw Error('지정한 통신사와 인증 요청이 달라요.');
  const root=resolve(process.env.POSTROOM_DATA||'./postroom-data');
  const db=new DatabaseSync(resolve(root,'postroom.sqlite'),{readOnly:true});
  try{
    const row=db.prepare("SELECT r.* FROM direct_routes r JOIN domains d ON r.domain=d.domain WHERE d.owner='local-operator' AND r.domain=?").get(domainName(c.domain));
    if(!row)throw Error('먼저 내 컴퓨터에서 도메인 검증과 DNS 값 생성을 마치세요.');
    const k=await keys(root,row.domain);
    const proof=respond(c,row,k);
    process.stdout.write(JSON.stringify(proof)+'\n');
  }finally{db.close()}
}
main().catch(err=>{console.error(err.message);process.exitCode=1});
