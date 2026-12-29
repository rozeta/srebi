// Desktop OAuth, with no registration at Srebi and no third-party sync agent.
import {createServer} from 'node:http';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {createHash,randomBytes} from 'node:crypto';
import {homedir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {lstatSync,readFileSync,existsSync,unlinkSync,realpathSync} from 'node:fs';
import {atomic,secret,protect,vault} from '../security/vault.mjs';

const api='https://www.googleapis.com/drive/v3',scope='https://www.googleapis.com/auth/drive.file';
export const configFile=(root,kind='drive')=>{
 if(!['drive','standard'].includes(kind))throw Error('mode');
 return join(root,kind==='standard'?'backup-google-standard.sealed':'backup-google.sealed');
};
// A reviewed source install on macOS can read the distribution identity in
// place. Do not execute the bundle, copy its JSON or load anything from it.
export function macRegistration(base){
 let dir=base;
 for(const part of ['Srebi.app','Contents','Resources']){
  dir=join(dir,part);
  const s=lstatSync(dir);
  if(!s.isDirectory()||![0,process.getuid()].includes(s.uid)||s.mode&0o022)throw Error('client');
 }
 if(!isAbsolute(base)||realpathSync(dir)!==dir)throw Error('client');
 return join(dir,'srebi-desktop.json');
}
function desktopClient(){
 if(process.env.SREBI_DESKTOP==='1'||process.env.SREBI_COMPANION==='1')return checkedClient(process.env.SREBI_PACKAGED_OAUTH,true);
 const base=process.platform==='darwin'?join(homedir(),'Library','Application Support'):process.platform==='win32'?process.env.LOCALAPPDATA:join(homedir(),'.config');
 const local=base&&join(base,'Srebi-Backups','srebi-desktop.json');
 if(local&&existsSync(local))return checkedClient(local,false);
 if(process.platform==='darwin'){
  const apps=join(homedir(),'Applications');
  for(const dir of [join(apps,'Srebi Backup'),apps,'/Applications']){
   try{return checkedClient(macRegistration(dir),true)}catch{}
  }
 }
 throw Error('client');
}
export function standardReady(){
 try{return !!desktopClient()}catch{return false}
}
function checkedClient(file,packaged){
 const c=installed(file,packaged);
 const expected=readFileSync(new URL('./desktop-client.sha256',import.meta.url),'utf8').trim();
 const identity=createHash('sha256').update(c.project+'\n'+c.credentials.client_id).digest('hex');
 if(identity!==expected)throw Error('client');
 return c.credentials;
}
const id=()=>randomBytes(32).toString('base64url');
function save(root,state,kind='drive'){
 const path=configFile(root,kind);
 if(!vault(root))throw Error('vault');
 atomic(path,protect(root,path,JSON.stringify(state)));
}
function installed(file,packaged=false){
 const s=lstatSync(file);
 if(!isAbsolute(file)||!s.isFile()||s.nlink!==1||s.size>16000||process.getuid&&(packaged?(![0,process.getuid()].includes(s.uid)||s.mode&0o022):(s.uid!==process.getuid()||s.mode&0o077)))throw Error('client');
 const {client_id,client_secret,project_id}=JSON.parse(readFileSync(file,'utf8')).installed||{};
 if(typeof client_id!=='string'||!/^[a-z0-9-]+\.apps\.googleusercontent\.com$/i.test(client_id)||
  typeof client_secret!=='string'||!/^[a-zA-Z0-9_-]{5,256}$/.test(client_secret))throw Error('client');
 return {project:project_id,credentials:{client_id,client_secret}};
}
function launch(url){
 const [command,...args]=process.platform==='darwin'?['/usr/bin/open',url]:
  process.platform==='win32'?['rundll32.exe','url.dll,FileProtocolHandler',url]:['xdg-open',url];
 const p=spawn(command,args,{stdio:'ignore',windowsHide:true});
 return new Promise((ok,no)=>{
  p.once('error',()=>no(Error('browser')));
  p.once('exit',n=>n===0?ok():no(Error('browser')));
 });
}
export async function consent(client_id,email,open=launch,offline=true){
 const state=id(),verifier=id(),challenge=createHash('sha256').update(verifier).digest('base64url');
 const server=createServer();
 server.maxConnections=8;server.headersTimeout=10000;
 server.listen(0,'127.0.0.1');
 await once(server,'listening');
 const host='127.0.0.1:'+server.address().port,redirect_uri='http://'+host+'/';
 let timer,done=false;
 try{
  return await new Promise((ok,no)=>{
   timer=setTimeout(()=>no(Error('timeout')),900000);
   server.on('request',(req,res)=>{
    const reply=(status,msg)=>res.writeHead(status,{'Content-Type':'text/plain; charset=utf-8','Cache-Control':'no-store',
     'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'","Referrer-Policy":'no-referrer',Connection:'close'}).end(msg);
    if(done||req.method!=='GET'||req.headers.host!==host||!req.url.startsWith('/?'))return reply(404,'연결 요청을 확인하세요.');
    const q=new URLSearchParams(req.url.slice(2));
    if(q.get('state')!==state||q.getAll('state').length!==1)return reply(403,'다른 요청이에요.');
    done=true;
    if(q.has('error')||!q.get('code')||q.getAll('code').length!==1){
     reply(400,'Google 연결이 취소되었어요.');no(Error('access'));return;
    }
    reply(200,'Google 응답을 받았어요. 이 창을 닫고 Srebi에서 계정 확인 결과를 확인하세요.');
    ok({code:q.get('code'),code_verifier:verifier,redirect_uri,grant_type:'authorization_code'});
   });
   const params=new URLSearchParams({client_id,redirect_uri,response_type:'code',scope,state,code_challenge:challenge,
    code_challenge_method:'S256',access_type:offline?'offline':'online',prompt:email?'consent':'select_account consent',...(email?{login_hint:email}:{})});
   Promise.resolve(open('https://accounts.google.com/o/oauth2/v2/auth?'+params)).catch(()=>no(Error('browser')));
  });
 }finally{
  clearTimeout(timer);server.close();server.closeIdleConnections();
 }
}
export async function exchange(client,body,expected,send=fetch){
 const result=await send('https://oauth2.googleapis.com/token',{method:'POST',body:new URLSearchParams({...client,...body}),
  redirect:'error',signal:AbortSignal.timeout(30000)});
 if(!result.ok){await result.body?.cancel();throw Error('access')}
 const token=await result.json();
 if(typeof token.access_token!=='string'||!token.access_token||token.token_type!=='Bearer'||
   (token.scope!==scope&&!(body.grant_type==='refresh_token'&&token.scope===undefined)))throw Error('scope');
 async function request(endpoint,options={}){
  const u=new URL(endpoint);
  if(u.origin!=='https://www.googleapis.com'||!/^\/(upload\/)?drive\/v3\//.test(u.pathname))throw Error('endpoint');
  const response=await send(u,{...options,redirect:'error',signal:AbortSignal.timeout(900000),headers:{...options.headers,Authorization:'Bearer '+token.access_token}});
  if(!response.ok){await response.body?.cancel();throw Error('drive')}
  return response;
 }
 const who=await (await request(api+'/about?fields=user(emailAddress)')).json();
 const email=who.user?.emailAddress?.toLowerCase();
 if(typeof email!=='string'||!/^[^\s@]+@[^\s@]+$/.test(email)||email.length>254||expected!==null&&expected!==email)throw Error('account');
 return {request,refresh:token.refresh_token,email};
}
export async function link(root,file,mail){
 if(!vault(root)||!/^[a-zA-Z0-9._+-]+@gmail\.com$/i.test(mail))throw Error('account');
 const email=mail.toLowerCase(),client=installed(file).credentials;
 if(existsSync(configFile(root))&&JSON.parse(secret(root,configFile(root))).email!==email)throw Error('account');
 const {refresh}=await exchange(client,await consent(client.client_id,email),email);
 if(!refresh)throw Error('access');
 save(root,{client,refresh,email});
}
export async function temporaryDrive(root){
 if(!vault(root))throw Error('vault');
 const client=desktopClient();
 const body=await consent(client.client_id,null,launch,false);
 const {request}=await exchange(client,body,null);
 return request;
}
export async function authorizeStandard(root,open=launch){
 if(!vault(root))throw Error('vault');
 const client=desktopClient();
 const existing=[configFile(root,'standard'),configFile(root)].find(p=>existsSync(p));
 const expected=existing?JSON.parse(secret(root,existing)).email:null;
 const body=await consent(client.client_id,expected,open);
 const {email,refresh}=await exchange(client,body,expected);
 if(!refresh)throw Error('access');
 return {client,refresh,email};
}
export function installStandard(root,state){
 if(!state.refresh||!state.email||state.client?.client_id!==desktopClient().client_id)throw Error('client');
 save(root,state,'standard');
}
export async function connect(root,kind='drive'){
 const file=configFile(root,kind);
 if(!existsSync(file))throw Error('access');
 const state=JSON.parse(secret(root,file));
 const {request,refresh}=await exchange(state.client,{grant_type:'refresh_token',refresh_token:state.refresh},state.email);
 if(refresh&&state.refresh!==refresh)save(root,{...state,refresh},kind);
 return request;
}
export function disconnect(root,kind='drive'){
 const file=configFile(root,kind);
 if(existsSync(file))unlinkSync(file);
}
