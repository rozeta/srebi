import {spawnSync,spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createInterface} from 'node:readline';
const [action='doctor',target='json']=process.argv.slice(2);
const path=fileURLToPath(new URL('./postroom-mcp.mjs',import.meta.url));
const port=Number(process.env.PORT||4317);
if(!Number.isInteger(port)||port<1024||port>65535)throw Error('PORT must be 1024–65535');
const command=process.execPath,args=[path,String(port)];
const origin='http://127.0.0.1:'+port;
const json={mcpServers:{postroom:{command,args}}};
function install(){
 if(!['codex','claude'].includes(target))throw Error('install 뒤에 codex 또는 claude를 지정하세요.');
 const op=a=>spawnSync(target,['mcp',...a],{stdio:['ignore','pipe','pipe'],encoding:'utf8',timeout:30000,maxBuffer:131072});
 const check=op(['get','postroom']);
 if(check.status===0){
  if((check.stdout+check.stderr).includes(path)){console.log('기존 postroom 등록을 유지했어요.');return}
  throw Error('다른 postroom 등록이 있어 기존 설정을 유지했어요.');
 }
 if(check.error||check.status!==1||!/No MCP server named ['"]postroom['"]/i.test(check.stdout+check.stderr))
  throw Error('클라이언트 설치와 등록 상태를 확인할 수 없어 변경을 중단했어요. config json을 사용할 수 있어요.');
 const r=op(['add',...(target==='claude'?['--transport','stdio','--scope','local']:[]),'postroom','--',command,...args]);
 if(r.status!==0)throw Error('등록에 실패했어요. config json으로 경로를 확인하세요.');
 const after=op(['get','postroom']);
 if(after.status!==0||!(after.stdout+after.stderr).includes(path))throw Error('등록 결과를 확인하지 못했어요. 해당 앱에서 postroom 설정을 확인하세요.');
 console.log('Srebi를 등록했어요. AI 앱을 새로 열고 postroom_connect를 요청하세요. 메일 접근은 별도 승인 후 시작돼요.');
}
async function doctor(){
 const child=spawn(command,args,{stdio:['pipe','pipe','ignore'],env:{PATH:process.env.PATH}});
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const timer=setTimeout(()=>child.kill(),12000);
 child.stdin.on('error',()=>{});
 let next=0;
 const write=(method,params,id)=>child.stdin.write(JSON.stringify({jsonrpc:'2.0',id,method,params})+'\n');
 async function request(method,params={}){
  write(method,params,++next);
  const row=JSON.parse((await lines.next()).value);
  if(row.id!==next||row.error)throw Error('MCP 응답을 확인하세요.');
  return row.result;
 }
 try{
  const hello=await request('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'postroom-doctor',version:'1.0'}});
  write('notifications/initialized',{});
  const list=await request('tools/list'),doc=await request('resources/read',{uri:'postroom://guide'});
  const probe=JSON.parse((await request('tools/call',{name:'postroom_status',arguments:{}})).content[0].text);
  console.log('Srebi MCP '+hello.serverInfo.version+' · 도구 '+list.tools.length+'개 · 안내서 '+doc.contents.length+'개');
  if(probe.state!=='disconnected'||!probe.ok)throw Error('로컬 앱을 먼저 시작하세요. '+origin);
  console.log('연결 확인 완료. 메일 읽기와 발송 권한은 요청하지 않았어요. '+origin+'/#ai');
 }finally{clearTimeout(timer);child.stdin.end()}
}
try{
 if(action==='config'&&target==='json')console.log(JSON.stringify(json,null,2));
 else if(action==='config'&&target==='codex')console.log('[mcp_servers.postroom]\ncommand = '+JSON.stringify(command)+'\nargs = '+JSON.stringify(args));
 else if(action==='install')install();
 else if(action==='doctor')await doctor();
 else throw Error('npm run ai -- doctor | install codex | install claude | config json | config codex');
}catch(e){console.error(e.message);process.exitCode=1}
