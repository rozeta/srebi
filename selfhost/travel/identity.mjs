import {createHash,createPublicKey,createPrivateKey,X509Certificate} from 'node:crypto';
import {chmodSync,lstatSync,readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {join} from 'node:path';
import {execFileSync} from 'node:child_process';

export const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
export const serviceName='sync.srebi.invalid';
export const localOrigin='http://127.0.0.1:4319';
function ensure(ok){
 if(!ok)throw Error('기기 카드, 지문과 파일 권한을 확인하세요.');
}
function check(path,privateFile=false,dir=false){
 const s=lstatSync(path);
 ensure(dir?s.isDirectory():s.isFile()&&s.nlink===1&&s.size<=8192);
 if(privateFile)ensure(process.platform!=='win32'&&s.uid===process.getuid()&&!(s.mode&0o077));
 if(!dir)return readFileSync(path,'utf8');
}
function browserKey(key){
 ensure(typeof key==='string'&&key.length===124);
 const pub=createPublicKey({key:Buffer.from(key,'base64'),type:'spki',format:'der'});
 ensure(pub.asymmetricKeyType==='ec'&&pub.asymmetricKeyDetails.namedCurve==='prime256v1');
 return key;
}
export function createIdentity(dir,role){
 ensure(['home','away'].includes(role)&&process.platform!=='win32');
 mkdirSync(dir,{mode:0o700});
 const cfg=join(dir,'request.cnf'),name=role==='home'?serviceName:'away.srebi.invalid';
 const purpose=role==='home'?'serverAuth':'clientAuth';
 writeFileSync(cfg,'[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n[dn]\nCN='+name+
  '\n[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage='+purpose+'\nsubjectAltName=DNS:'+name+'\n',{mode:0o600,flag:'wx'});
 execFileSync('openssl',['req','-x509','-nodes','-days','365','-sha256','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1',
  '-config',cfg,'-keyout',join(dir,'device.pem'),'-out',join(dir,'cert.pem')],{timeout:15000,stdio:'ignore'});
 chmodSync(join(dir,'device.pem'),0o600);
 writeFileSync(join(dir,'role'),role,{mode:0o600,flag:'wx'});
}
export function card(dir){
 check(dir,true,true);
 const role=check(join(dir,'role'),true);
 ensure(['home','away'].includes(role));
 const contents=JSON.stringify({v:1,role,cert:check(join(dir,'cert.pem')),
  ...(role==='away'?{browser:browserKey(check(join(dir,'browser.pub'),true))}:{})})+'\n';
 const path=join(dir,role+'.card');
 writeFileSync(path,contents,{mode:0o600,flag:'wx'});
 return {path,hash:digest(contents)};
}
export function profile(dir,role,peerFile,expected){
 check(dir,true,true);
 ensure(check(join(dir,'role'),true)===role);
 const key=check(join(dir,'device.pem'),true),cert=check(join(dir,'cert.pem'));
 ensure(new X509Certificate(cert).checkPrivateKey(createPrivateKey(key)));
 const bytes=check(peerFile);
 ensure(expected===digest(bytes));
 const peer=JSON.parse(bytes);
 ensure(peer.v===1&&peer.role===(role==='home'?'away':'home'));
 const pinned=new X509Certificate(peer.cert);
 ensure(!pinned.ca&&pinned.publicKey.asymmetricKeyType==='ec'&&pinned.publicKey.asymmetricKeyDetails.namedCurve==='prime256v1');
 const browser=browserKey(role==='home'?peer.browser:check(join(dir,'browser.pub'),true));
 return {browser,pinned:pinned.raw,config:{key,cert,ca:pinned.toString(),minVersion:'TLSv1.3',rejectUnauthorized:true}};
}
