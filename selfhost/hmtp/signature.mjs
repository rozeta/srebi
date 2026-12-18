import {protect,secret} from '../security/vault.mjs';
// Deliberately narrow, single-recipient / inline-content profile of draft-tishkin-hmtp-01.
import {createHash,createPublicKey,sign,verify,randomBytes,generateKeyPair,createPrivateKey} from 'node:crypto';
import {mkdir,writeFile,readFile,link,unlink} from 'node:fs/promises';
import {promisify} from 'node:util';
import {join} from 'node:path';
import {domainName} from '../../core/mail-api.mjs';
export const sha=bytes=>createHash('sha256').update(bytes).digest();
export const newId=()=>randomBytes(16).toString('base64url');
export const guard=(value,why='invalid-request',code=400)=>{if(!value)throw Object.assign(Error(why),{why,status:code})};
export function keyInfo(key){
  const pub=createPublicKey(key);
  const ed=pub.asymmetricKeyType==='ed25519';
  guard(ed||(pub.asymmetricKeyType==='rsa'&&pub.asymmetricKeyDetails.modulusLength>=2048));
  const data=ed?Buffer.from(pub.export({format:'jwk'}).x,'base64url'):pub.export({type:'spki',format:'der'});
  return {key,selector:'ph'+sha(data).toString('hex').slice(0,12),record:'v=DKIM1; k='+(ed?'ed25519':'rsa')+'; s=hmtp; p='+data.toString('base64')};
}
export async function httpKey(root,domain,create=false){
  const dir=join(root,'http-keys'),file=join(dir,domainName(domain)+'.pem');
  let data;
  try{data=secret(root,file)}catch(e){
    if(!create||e.code!=='ENOENT')throw e;
    await mkdir(dir,{recursive:true,mode:0o700});
    const {privateKey}=await promisify(generateKeyPair)('ed25519'),temp=file+'.'+newId();
    await writeFile(temp,protect(root,file,privateKey.export({type:'pkcs8',format:'pem'})),{flag:'wx',mode:0o600});
    try{await link(temp,file)}catch(err){if(err.code!=='EEXIST')throw err}finally{await unlink(temp)}
    data=secret(root,file);
  }
  return keyInfo(createPrivateKey(data));
}
export function envelope(from,to,wire,id=newId()){
  return Buffer.from(JSON.stringify({envelope:{id,from,to:[{address:to}]},message:{data:wire.toString('base64')}}));
}
const digest=b=>'sha-256=:'+sha(b).toString('base64')+':';
function base(uri,d,params){
  return Buffer.from(['"@method": POST','"@target-uri": '+uri,'"content-type": application/json','"content-digest": '+d,'"@signature-params": '+params].join('\n'));
}
export function signed(uri,body,domain,{key,selector},now=Date.now()){
  const t=Math.floor(now/1000),d=digest(body),ed=key.asymmetricKeyType==='ed25519';
  const alg=ed?'ed25519':'rsa-v1_5-sha256';
  const params='("@method" "@target-uri" "content-type" "content-digest");created='+t+';expires='+(t+300)+';keyid="'+selector+'";domain="'+domainName(domain)+'";alg="'+alg+'";tag="hmtp"';
  const signature=sign(ed?null:'sha256',base(uri,d,params),key).toString('base64');
  return {'content-type':'application/json','content-digest':d,'signature-input':'hmtp='+params,'signature':'hmtp=:'+signature+':'};
}
function parseKey(raw,alg){
  const fields=new Map();
  for(const item of raw.split(';').map(v=>v.trim()).filter(Boolean)){
    const p=item.indexOf('='),name=item.slice(0,p).trim();
    guard(p>0&&!fields.has(name),'signature-invalid',401);fields.set(name,item.slice(p+1).trim());
  }
  const rsa=alg==='rsa-v1_5-sha256',tags=(k,def='')=>(fields.get(k)??def).split(':').map(t=>t.trim());
  guard((fields.get('v')??'DKIM1')==='DKIM1'&&(fields.get('k')??'rsa')===(rsa?'rsa':'ed25519')&&
    tags('s','*').some(x=>x==='*'||x==='hmtp')&&!tags('t').includes('y')&&
    (!rsa||tags('h','sha256').includes('sha256')),'signature-invalid',401);
  const pub=Buffer.from((fields.get('p')||'').replace(/\s/g,''),'base64');
  guard(rsa?(pub.length>=240&&pub.length<=1200):pub.length===32,'signature-invalid',401);
  const key=rsa?createPublicKey({key:pub,format:'der',type:'spki'}):createPublicKey({key:{kty:'OKP',crv:'Ed25519',x:pub.toString('base64url')},format:'jwk'});
  guard(!rsa||(key.asymmetricKeyType==='rsa'&&key.asymmetricKeyDetails.modulusLength>=2048),'signature-invalid',401);
  return key;
}
export async function verifyRequest(uri,body,headers,resolveTxt,now=Date.now()){
  const input=headers['signature-input']||'',sig=headers.signature||'';
  guard(headers['content-type']==='application/json'&&!headers['content-encoding']);
  const m=/^hmtp=(\("@method" "@target-uri" "content-type" "content-digest"\);created=(\d{1,11});expires=(\d{1,11});keyid="([a-zA-Z0-9_-]{1,63})";domain="([a-z0-9.-]{4,220})";alg="(ed25519|rsa-v1_5-sha256)";tag="hmtp")$/.exec(input);
  const b=/^hmtp=:([A-Za-z0-9+/]{80,1500}={0,2}):$/.exec(sig);
  guard(m&&b,'signature-invalid',401);
  const [,params,start,end,selector,dom,alg]=m,t=Math.floor(now/1000);
  guard(+start<=t+30&&+end>=t-30&&+end>+start&&+end-start<=300&&domainName(dom)===dom,'signature-invalid',401);
  guard(headers['content-digest']===digest(body),'digest-mismatch');
  let keys;
  try{keys=await resolveTxt(selector+'._domainkey.'+dom)}catch(e){
    if(e.status===403)throw e;
    if(['ENOTFOUND','ENODATA'].includes(e.code))guard(false,'signature-invalid',401);
    guard(false,'key-unavailable',503);
  }
  guard(keys.length===1,'signature-invalid',401);
  const k=parseKey(keys[0].join(''),alg);
  guard(verify(alg==='ed25519'?null:'sha256',base(uri,digest(body),params),k,Buffer.from(b[1],'base64')),'signature-invalid',401);
  return dom;
}
