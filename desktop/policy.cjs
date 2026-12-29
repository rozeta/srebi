'use strict';
const port=4318,origin='http://127.0.0.1:'+port;
function isLocal(url){
 try{
  const u=new URL(url);
  return u.origin===origin&&u.protocol==='http:'&&!u.username&&!u.password;
 }catch{return false}
}
function mayLoad(url){
 return isLocal(url)||url.startsWith('blob:'+origin+'/')||url.startsWith('data:image/');
}
// Only generated, in-app downloads and the two exact local archives.
function mayDownload(url){
 return url.startsWith('blob:'+origin+'/')||
  url===origin+'/downloads/srebi-starter.zip'||url===origin+'/downloads/srebi-recovery.zip';
}
function ready(event){
 return event?.type==='ready'&&event.origin===origin&&typeof event.ticket==='string'&&/^[0-9a-f]{64}$/.test(event.ticket);
}
function config(node,script,mode='json'){
 const args=[script,String(port)];
 return mode==='toml'?'[mcp_servers.postroom]\ncommand = '+JSON.stringify(node)+'\nargs = '+JSON.stringify(args):
  JSON.stringify({mcpServers:{postroom:{command:node,args}}},null,2);
}
module.exports={port,origin,isLocal,mayLoad,mayDownload,ready,config};
