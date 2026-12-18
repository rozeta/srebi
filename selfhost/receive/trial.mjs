import {mkdtemp,writeFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFile,spawn} from 'node:child_process';
import {once} from 'node:events';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {strict as assert} from 'node:assert';
import {openStore} from '../store.mjs';
import {mailApi} from '../../core/mail-api.mjs';
import {python} from '../direct/mail.mjs';
import {authority} from '../line/authority.mjs';

async function exchange(dir,job){
  const config=join(dir,'test.cnf');
  await writeFile(config,'[req]\ndistinguished_name=dn\nx509_extensions=extensions\nprompt=no\n[dn]\nCN=mail.receiver.test\n[extensions]\nsubjectAltName=DNS:mail.receiver.test,DNS:mail.sender.test,IP:127.0.0.1\nbasicConstraints=CA:TRUE\n');
  await promisify(execFile)('openssl',['req','-x509','-nodes','-newkey','rsa:2048','-config',config,'-keyout',join(dir,'key.pem'),'-out',join(dir,'cert.pem'),'-days','1'],{timeout:10000});
  const path=fileURLToPath(new URL('../../test/native-loop.py',import.meta.url));
  const p=spawn(process.env.SREBI_PYTHON||'python3',['-I','-B','-X','utf8',path],{timeout:30000,stdio:['pipe','pipe','pipe'],env:{PATH:process.env.PATH,HOME:'/var/empty'}});
  p.stdin.on('error',()=>{});p.stdin.end(JSON.stringify({dir,job}));
  let out='',err='';
  p.stdout.setEncoding('utf8').on('data',s=>out+=s);
  p.stderr.setEncoding('utf8').on('data',s=>err+=s);
  const [code]=await once(p,'close');
  if(code!==0)throw Error('Loopback exchange failed. '+err.slice(-420));
  return JSON.parse(out);
}
export async function nativeTrial({attachments=[{name:'확인.txt',data:'SGVsbG8='}],checkAttachments}={}){
  // No real user data, authorization, DNS queries or network policy changes.
  const dir=await mkdtemp(join(tmpdir(),'postroom-native-'));
  const dbs=[];
  let issuer;
  try{
    const {engine}=await import('../direct/engine.mjs');
    const records=new Map(),domain='sender.test',host='mail.sender.test',ip='93.184.216.34',isp='operator.test';
    const dns={resolveTxt:async n=>records.get(n)||[],resolve4:async n=>[n===host?ip:'93.184.216.35'],
      reverse:async()=>[host],resolveMx:async d=>[{exchange:'mail.'+d,priority:1}]};
    const binding={line:'fixture',epoch:'1',ip,eligible:true,dedicated:true,validUntil:Date.now()+3600000};
    const provider=()=>authority({file:join(dir,'isp.sqlite'),isp,filter:'Local-Pilot',lookup:()=>binding,dns});
    issuer=provider();
    let report,error;
    const run=async task=>{
      if(task.action==='render')return python(task);
      assert.equal(task.action,'deliver');assert.equal(task.mx,'mail.receiver.test');
      assert.equal(issuer.policy().state,'candidate');
      try{report=await exchange(dir,task);return report.sent}
      catch(e){error=e;throw e}
    };
    async function box(address){
      const d=address.split('@')[1];
      const db=openStore(join(dir,d+'.sqlite'));dbs.push(db);
      const direct=engine({db,root:dir,dns,run});
      const api=async (endpoint,body)=>{
        const response=await mailApi(new Request('http://127.0.0.1/api/v1/'+endpoint,{
          method:body?'POST':'GET',headers:{'Content-Type':'application/json'},body:body?JSON.stringify(body):undefined
        }),{db,direct,checkAttachments,dns:async n=>records.get(n)||[],owner:'local-operator'});
        const data=await response.json();
        if(!response.ok)throw Error(endpoint+' '+data.error);
        return data;
      };
      const challenge=await api('domains',{domain:d});
      records.set('_postroom-verification.'+d,[challenge.token]);
      await api('domains/verify',{domain:d});await api('addresses',{address});
      return {direct,api};
    }
    const from='hello@sender.test',to='reader@receiver.test';
    const alice=await box(from),bob=await box(to);
    const config={domain,host,ip};
    const plan=await alice.api('direct/plan',config);
    for(const r of plan.rr.filter(r=>r.type==='TXT'))records.set(r.name,[[r.value]]);
    const request=await alice.api('direct/line-request',{domain});
    assert.equal(issuer.policy().state,'default');
    const c=issuer.issue(request);
    const proof=await alice.api('direct/line-proof',{domain,isp,challenge:c,approved:true});
    // Restart the operator component to prove the nonce and grant survive.
    issuer.close();issuer=provider();
    const issued=await issuer.redeem(proof);
    await assert.rejects(issuer.redeem(proof));
    const attrs=issuer.radius(600);
    assert.equal(attrs[0],11);assert.equal(attrs[attrs[1]],27);
    const name=attrs.subarray(2,attrs[1]).toString('ascii');
    const seconds=attrs.readUInt32BE(attrs[1]+2);
    assert.equal(name,'Local-Pilot');assert.equal(seconds,600);
    await alice.api('direct/enable',{...config,approved:true});
    const id=crypto.randomUUID();
    await alice.api('messages',{from,to,id,subject:'일반 메일 왕복 시험',body:'기존 이메일로 보냅니다.',attachments});
    await alice.direct.tick();if(error)throw error;
    const first=await bob.api('messages'),second=await alice.api('messages');
    assert.equal(first.inbox.length,1);assert.equal(second.inbox.length,1);
    assert.equal(second.sent[0].state,'accepted');
    const reply=second.inbox[0];
    assert.deepEqual(first.inbox[0].attachments,attachments);
    assert.deepEqual(reply.attachments,attachments);
    assert.equal(reply.from,to);assert.equal(reply.to,from);assert.equal(reply.replyToLocalId,id);
    assert.equal(reply.authentication,'unverified');
    await alice.api('messages/ack',{ids:[reply.id]});
    assert.equal((await alice.api('messages')).inbox.length,0);
    issuer.revoke();assert.equal(issuer.radius(600),null);
    return {...report,subject:first.inbox[0].subject,body:reply.body.split('\n')[0].trim(),linked:true,
      scope:'loopback',policy:{scope:'fixture',filter:name,seconds,reuse:'rejected',revoked:true,applied:issued.applied}};
  }finally{issuer?.close();for(const db of dbs)db.close();await rm(dir,{recursive:true,force:true})}
}
