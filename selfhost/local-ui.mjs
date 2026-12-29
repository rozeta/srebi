import {projectFile,webFiles,starterNames} from '../scripts/files.mjs';
import {starterZip,rescueZip} from "../scripts/pack.mjs";
import {fileURLToPath} from "node:url";
import {resolve,extname} from "node:path";
const root=fileURLToPath(new URL("../public/",import.meta.url));
const types={".html":"text/html; charset=utf-8",".js":"text/javascript; charset=utf-8",".css":"text/css; charset=utf-8",".jpg":"image/jpeg",".svg":"image/svg+xml",".txt":"text/plain; charset=utf-8",".json":"application/json",".zip":"application/zip"};
export function shield(res){
  res.setHeader("Cross-Origin-Resource-Policy","same-origin");
  res.setHeader("Cross-Origin-Opener-Policy","same-origin");
  res.setHeader("Permissions-Policy","camera=(), microphone=(), geolocation=(), payment=()");
  res.setHeader("Cache-Control","no-store");
  res.setHeader("X-Frame-Options","DENY");
  res.setHeader("Content-Security-Policy","default-src 'self'; script-src 'self'; connect-src 'self'; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  res.setHeader("X-Content-Type-Options","nosniff");res.setHeader("Referrer-Policy","same-origin");
}
export function assets(req,res,url){
  if(req.method!=="GET"&&req.method!=="HEAD"){res.writeHead(405).end();return}
  const name=url.pathname==="/"?"/index.html":decodeURIComponent(url.pathname);
  if(name==='/downloads/srebi-recovery.zip'){
   res.setHeader('Content-Type','application/zip');
   res.setHeader('Content-Disposition','attachment; filename="srebi-recovery.zip"');
   res.end(req.method==='GET'?rescueZip():undefined);return;
  }
  const download=starterNames.some(file=>name==='/downloads/'+file);
  if(!download&&!webFiles.includes('public'+name)){res.writeHead(404).end("Not found");return}
  res.setHeader("Content-Type",types[extname(name)]);
  if(req.method==="HEAD"){res.end();return}
  res.end(download?starterZip(resolve(root,"..")):projectFile(resolve(root,".."),'public'+name,true));
}
