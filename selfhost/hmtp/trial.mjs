import {replyTest} from './reply-test.mjs';
import {execFile,spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {generateKeyPairSync} from 'node:crypto';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mkdtemp,readFile,readdir,rm} from 'node:fs/promises';
import {once} from 'node:events';
import {receiver} from './receiver.mjs';
import {callH2,transfer} from './client.mjs';
import {envelope,keyInfo,sha,guard,signed} from './signature.mjs';
import {python,keys,seal} from '../direct/mail.mjs';
const execute=promisify(execFile);
async function smtpTrial(wire,from,to,cert,key,family){
  const addr=family===6?'::1':'127.0.0.1';
  const data={family,cert,key,scenario:'ok',mail:{action:'deliver',source:addr,host:'mail.sender.test',from,to,wire:wire.toString('base64')}};
  const cp=spawn(process.env.SREBI_PYTHON||'python3',['-I','-B','-X','utf8',fileURLToPath(new URL('../../test/loopback.py',import.meta.url))],{windowsHide:true,stdio:['pipe','pipe','ignore'],timeout:12000});
  let result='';cp.stdout.setEncoding('utf8').on('data',x=>result+=x);
  cp.stdin.on('error',()=>{});cp.stdin.end(JSON.stringify(data));
  const [code]=await once(cp,'close');
  if(code!==0)return 'unavailable';
  const output=JSON.parse(result);
  return output.state==='accepted'&&output.wire===data.mail.wire?'accepted':'failed';
}
export async function trial(){
  const root=await mkdtemp(join(tmpdir(),'postroom-roundtrip-'));
  let server;
  try{
    const host='mx.receiver.test',from='hello@sender.test',to='reader@receiver.test';
    const receipt=generateKeyPairSync('ed25519');
    const signer=keyInfo(generateKeyPairSync('ed25519').privateKey);
    const job={id:crypto.randomUUID(),from,to,created:Date.now(),subject:'Srebi · 전달 확인',body:'안녕하세요. 서명한 편지와 첨부파일을 확인합니다.',attachments:[{name:'확인.txt',data:'SGVsbG8='}]};
    const mailKey=await keys(root,'sender.test',true);
    const signedMail=seal(Buffer.from((await python({action:'render',job})).wire,'base64'),'sender.test',mailKey);
    const filename=join(root,'test.cnf');
    const {writeFile}=await import('node:fs/promises');
    await writeFile(filename,'[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n[dn]\nCN=mx.receiver.test\n[extensions]\nsubjectAltName=DNS:mx.receiver.test,DNS:mx.test,IP:127.0.0.1\nbasicConstraints=CA:TRUE\n');
    const certPath=join(root,'cert.pem'),keyPath=join(root,'key.pem');
    await execute('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-config',filename,'-keyout',keyPath,'-out',certPath,'-days','1'],{timeout:10000});
    const cert=await readFile(certPath),key=await readFile(keyPath);
    const maildir=join(root,'Maildir');
    server=receiver({receiptKey:receipt.privateKey,host,local:to,permitted:['sender.test'],root:maildir,cert,key,resolveTxt:async name=>name===signer.selector+'._domainkey.sender.test'?[[signer.record]]:[]});
    server.listen(0,'127.0.0.1');await once(server,'listening');
    const fixture={ca:cert,port:server.address().port};
    const dest={host,ip:'127.0.0.1'},call=(target,path,headers,body)=>callH2(target,path,headers,body,fixture);
    const body=envelope(from,to,signedMail);
    const go=payload=>transfer({dest,from,to,signer,call,body:payload,receiptPin:receipt.publicKey});
    const first=await go(body);
    const repeat=await go(body);
    const changed=Buffer.from(body);changed[changed.length-6]^=1;
    const path='/hmtp/v1/transfer';
    const tamper=await call(dest,path,signed('https://'+host+path,body,'sender.test',signer),changed);
    const submit=payload=>call(dest,path,signed('https://'+host+path,payload,'sender.test',signer),payload);
    const foreign=await submit(envelope(from,'someone@other.test',signedMail));
    const mismatch=await submit(envelope('different@sender.test',to,signedMail));
    const sameId=await submit(envelope(from,to,Buffer.concat([signedMail,Buffer.from('extra\r\n')]),JSON.parse(body).envelope.id));
    guard(foreign.status===403&&mismatch.status===403&&sameId.status===409);
    const count=(await readdir(join(maildir,'new'))).length;
    const {stdout}=await execute(process.env.SREBI_PYTHON||'python3',['-I','-B','-X','utf8','-c',[
      'import sys,mailbox,json','from email import policy','from email.parser import BytesParser',
      'm=mailbox.Maildir(sys.argv[1],factory=lambda f: BytesParser(policy=policy.default).parse(f),create=False)',
      'msg=next(iter(m)); print(json.dumps([str(msg["Subject"]),msg.get_body().get_content().strip(),next(msg.iter_attachments()).get_payload(decode=True).decode()]))'
    ].join('\n'),maildir],{timeout:6000});
    const [subject,text,attachment]=JSON.parse(stdout);
    guard(first.receiptVerified&&repeat.receiptVerified&&first.state==='accepted'&&repeat.state==='accepted'&&count===1&&subject===job.subject&&text===job.body&&attachment==='Hello'&&tamper.status===400);
    const saved=await readFile(join(maildir,'new',(await readdir(join(maildir,'new')))[0]));
    guard(saved.subarray(-signedMail.length).equals(signedMail));
    const [smtp4,smtp6]=await Promise.all([4,6].map(f=>smtpTrial(signedMail,from,to,certPath,keyPath,f)));
    const reply=await replyTest({maildir,cert:certPath,key:keyPath,job});
    return {receiptVerified:first.receiptVerified,reply,smtp4,smtp6,testPublicKey:mailKey.publicData,scope:'loopback',state:'accepted',protocol:'HTTP/2 TLS 1.3',recipient:'Maildir',count,attempts:2,tamper:tamper.status,foreign:foreign.status,fromMismatch:mismatch.status,idConflict:sameId.status,subject,attachment:job.attachments[0].name,hash:sha(signedMail).toString('hex'),eml:saved.toString('base64')};
  }finally{
    if(server?.listening){server.close();await once(server,'close')}
    await rm(root,{recursive:true,force:true});
  }
}
