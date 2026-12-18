import {pathToFileURL} from 'node:url';
import {aligned} from './dkim.mjs';
import {parse} from './mime.mjs';
import {scan} from '../security/antivirus.mjs';
import {indicators} from '../../public/desk/filter.js';
import {documentKind} from '../../public/desk/attachments.js';

// The envelope recipient is supplied by the local SMTP session. The original
// bytes, not a message's Authentication-Results field, are verified here.
export async function receiveStandard(wire,recipient,{lookup,check=scan}={}){
 const m=await parse(wire,recipient);
 const flags=[];
 if(!m.ambiguous&&await aligned(wire,m.fromMailbox,{lookup}))m.authentication='dkim-aligned';
 else flags.push('발신 도메인 인증 확인 필요');
 if(m.ambiguous||m.replyMismatch)flags.push('발신 주소 또는 답장 주소 확인 필요');
 if(m.hasHtmlOnly)flags.push('일반 텍스트 본문 없음');
 if(m.hiddenParts)flags.push('숨겨진 첨부 또는 지원하지 않는 형식');
 for(const file of m.attachments){
  delete file.documentProfile;
  // Mail arriving over SMTP must not trigger signature database updates.
  file.scan=flags.length?'blocked':await check(file,{refresh:false});
  if(file.scan==='clean'&&documentKind(file))file.documentProfile=1;
 }
 m.flags=[...new Set([...flags,...indicators(m)])];
 return m;
}

export async function receiveCommand(options){
 const chunks=[];
 let total=0;
 try{
  for await(const chunk of process.stdin){
   total+=chunk.length;
   if(total>36000000){process.exitCode=65;return}
   chunks.push(chunk);
  }
  const mail=await receiveStandard(Buffer.concat(chunks),process.argv[2],options);
  process.stdout.write(JSON.stringify(mail));
 }catch(e){process.exitCode=e.code===65?65:75}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href)await receiveCommand();
