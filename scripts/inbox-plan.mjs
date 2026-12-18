// Emit a reviewable configuration, never load a job or change the network.
import {execFileSync} from 'node:child_process';
import {readFileSync,realpathSync,statSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {X509Certificate,createPrivateKey} from 'node:crypto';
import {isIP} from 'node:net';
import {userInfo,networkInterfaces} from 'node:os';
import {normalized} from '../selfhost/direct/ip.mjs';
import {vault} from '../selfhost/security/vault.mjs';
import {domainName} from '../core/mail-api.mjs';
const env=process.env;
const required=n=>{if(!env[n])throw Error('Missing '+n);return env[n]};
const xml=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
function main(){
  const mac=process.argv[2]==='launchd';
  if(!mac&&process.argv[2]!=='check')throw Error('Expected check or launchd');
  const {username,uid}=userInfo();
  if(uid===0||!/^[a-z_][a-z0-9_.-]*$/i.test(username))throw Error('Use the local mailbox owner account');
  const cfg={
    POSTROOM_DATA:realpathSync(resolve(env.POSTROOM_DATA||'./postroom-data')),
    POSTROOM_SMTP_HOST:domainName(required('POSTROOM_SMTP_HOST')),
    POSTROOM_SMTP_DOMAIN:domainName(required('POSTROOM_SMTP_DOMAIN')),
    POSTROOM_SMTP_BIND:required('POSTROOM_SMTP_BIND'),
    POSTROOM_SMTP_CERT:resolve(required('POSTROOM_SMTP_CERT')),
    POSTROOM_SMTP_KEY:resolve(required('POSTROOM_SMTP_KEY'))
  };
  if(env.POSTROOM_VAULT_KEY_FILE)cfg.POSTROOM_VAULT_KEY_FILE=env.POSTROOM_VAULT_KEY_FILE;
  if(!vault(cfg.POSTROOM_DATA))throw Error('Initialize the protected mailbox before SMTP preflight');
  cfg.POSTROOM_NODE=process.execPath;
  const ip=cfg.POSTROOM_SMTP_BIND,host=cfg.POSTROOM_SMTP_HOST;
  if(!isIP(ip)||ip.includes('%')||Object.values(cfg).some(v=>/[\x00-\x1f]/.test(v)))throw Error('Invalid address or path');
  if(!Object.values(networkInterfaces()).flat().some(v=>normalized(v.address)===normalized(ip)))
    throw Error('Set POSTROOM_SMTP_BIND to an IP currently assigned to this machine');
  const limit=env.POSTROOM_SMTP_ARCHIVE_MIB||'0';
  if(!/^(0|[1-9][0-9]{0,6})$/.test(limit)||Number(limit)>1000000)throw Error('Invalid original archive size in MiB');
  const options=['--verify-dkim',...(limit==='0'?[]:['--archive-mib',limit])];
  const keyStat=statSync(cfg.POSTROOM_SMTP_KEY);
  if(keyStat.uid!==uid||(keyStat.mode&0o077)!==0)throw Error('Private key must be owner-only');
  const cert=new X509Certificate(readFileSync(cfg.POSTROOM_SMTP_CERT));
  if(!cert.checkHost(host,{subject:'never'})||!(Date.parse(cert.validFrom)<=Date.now()&&Date.parse(cert.validTo)>Date.now())||
     !cert.checkPrivateKey(createPrivateKey(readFileSync(cfg.POSTROOM_SMTP_KEY))))throw Error('Check TLS host, validity or private key');
  const py=execFileSync(env.SREBI_PYTHON||'python3',['-I','-B','-c','import sys;print(sys.executable)'],{encoding:'utf8'}).trim();
  cfg.PATH=dirname(py)+':/usr/bin:/bin';
  cfg.HOME=userInfo().homedir;
  const receiver=fileURLToPath(new URL('../selfhost/receive/smtp.py',import.meta.url));
  execFileSync(py,['-I','-B',receiver,'--check',...options],{env:cfg,timeout:12000,stdio:['ignore','pipe','pipe']});
  if(!mac){
    console.log(JSON.stringify({domain:cfg.POSTROOM_SMTP_DOMAIN,host,certificateNamesAndDates:true,localMailbox:true,vaultVerified:true,
      archiveMiB:Number(limit),bindAssigned:true,chainTrust:'unchecked',publicDNS:'unchecked',port25:'unchecked',activated:false}));
    return;
  }
  const args=[py,'-I','-B',receiver,'--activate','--managed',...options];
  console.log(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>local.postroom.inbound</string>
<key>UserName</key><string>${xml(username)}</string>
<key>ProgramArguments</key><array>${args.map(x=>'<string>'+xml(x)+'</string>').join('')}</array>
<key>EnvironmentVariables</key><dict>${Object.entries(cfg).map(([k,v])=>'<key>'+k+'</key><string>'+xml(v)+'</string>').join('')}</dict>
<key>Sockets</key><dict><key>SMTP</key><dict>
<key>SockType</key><string>stream</string>
<key>SockFamily</key><string>${isIP(ip)===6?'IPv6':'IPv4'}</string>
<key>SockNodeName</key><string>${xml(ip)}</string>
<key>SockServiceName</key><string>25</string>
<key>SockPassive</key><true/>
</dict></dict>
</dict></plist>`);
}
try{main()}catch(e){
  console.error(e.code||e.status?'Check local mailbox, TLS files, permissions and Python.':e.message);process.exitCode=1;
}
