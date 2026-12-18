export default {
 async fetch(req,env) {
  const url=new URL(req.url);
  if(url.pathname.startsWith("/api/v1/")){
   const owner=req.headers.get("oai-authenticated-user-id");
   return mailApi(req,{db:env.DB,owner,bridgeKey:env.POSTROOM_BRIDGE_KEY,sharedDomain:env.POSTROOM_DOMAIN,mailHost:env.POSTROOM_MX,adminId:env.POSTROOM_OPERATOR});
  }
  if(req.method!=="GET"&&req.method!=="HEAD")return new Response(null,{status:405});
  const asset=ASSETS[url.pathname==="/"?"/index.html":url.pathname];
  if(!asset)return new Response("Not found",{status:404});
  return new Response(req.method==="HEAD"?null:Uint8Array.from(atob(asset[1]),c=>c.charCodeAt(0)),{headers:{"Content-Type":asset[0],"X-Content-Type-Options":"nosniff","Referrer-Policy":"same-origin","Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'","Cache-Control":"private, no-cache"}});
 }
};
