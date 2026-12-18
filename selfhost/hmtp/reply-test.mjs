// A local receiving MTA fixture feeds the same MIME parser, authentication and
// inbox API as the configured inbound bridge. Never touches the operator DB.
import {openStore} from '../store.mjs';
import {mailApi} from '../../core/mail-api.mjs';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {newId,guard} from './signature.mjs';
const local='127.0.0.1';
async function child(path,args,input,env={}){
  const p=spawn(process.env.SREBI_PYTHON||'python3',['-I','-B','-X','utf8',fileURLToPath(new URL(path,import.meta.url)),...args],{
    timeout:15000,windowsHide:true,stdio:['pipe','pipe','ignore'],env:{PATH:process.env.PATH,HOME:'/var/empty',NO_PROXY:'*',...env}
  });
  let result='';p.stdout.setEncoding('utf8').on('data',x=>result+=x);
  p.stdin.on('error',()=>{});p.stdin.end(input);
  const [code]=await once(p,'close');guard(code===0,'reply-process-failed');return result;
}
export async function replyTest({maildir,cert,key,job}){
  // The reply is prepared from the received file by the standard Python email
  // library. Its sender knows nothing about HMTP or Postroom APIs.
  const received=JSON.parse(await child('../../test/loopback.py',[],JSON.stringify({
    maildir,cert,key,scenario:'reply',mail:{action:'deliver',source:local}
  })));
  const wire=Buffer.from(received.wire,'base64');
  guard(wire.includes('In-Reply-To: <'+job.id+'@sender.test>')&&received.body==='편지를 받았습니다.');
  const db=openStore(':memory:'),ctx={db,owner:'test',bridgeKey:newId()+newId(),inboundOnly:true};
  const server=createServer(async(req,res)=>{
    try{
      guard(req.url==='/api/v1/bridge/receive'&&req.method==='POST');
      const chunks=[];let n=0;
      for await(const chunk of req){n+=chunk.length;guard(n<20000);chunks.push(chunk)}
      const response=await mailApi(new Request('http://127.0.0.1'+req.url,{
        method:'POST',headers:req.headers,body:Buffer.concat(chunks)
      }),ctx);
      res.writeHead(response.status).end(await response.text());
    }catch{res.writeHead(400).end()}
  });
  try{
    await db.prepare('INSERT INTO mailboxes(address,owner,created) VALUES(?,?,?)').bind(job.from,'test',job.created).run();
    server.listen(0,local);await once(server,'listening');
    const env={POSTROOM_URL:'http://'+local+':'+server.address().port,POSTROOM_BRIDGE_KEY:ctx.bridgeKey};
    await child('../bridge.py',['receive',job.from],wire,env);
    const response=await mailApi(new Request(env.POSTROOM_URL+'/api/v1/messages'),ctx);
    const {inbox}=await response.json();
    guard(inbox.length===1&&inbox[0].from===job.to&&inbox[0].to===job.from&&inbox[0].body.trim()===received.body);
    return {transport:'SMTP',state:'received',subject:inbox[0].subject,body:received.body,eml:received.wire};
  }finally{
    if(server.listening){server.close();server.closeAllConnections();await once(server,'close')}
    db.close();
  }
}
