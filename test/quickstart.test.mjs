import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,writeFileSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {promisify} from 'node:util';
import {execFile} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {createServer} from 'node:http';
const run=promisify(execFile);
async function fixture(t){
 const dir=mkdtempSync(join(tmpdir(),'srebi-start-'));
 const data=join(dir,'data'),key=join(dir,'key');
 writeFileSync(key,randomBytes(32),{mode:0o600});
 const s=createServer((_,res)=>res.writeHead(200).end());
 s.listen(0,'127.0.0.1');await once(s,'listening');
 const port=s.address().port;
 const env={PATH:process.env.PATH,HOME:dir,POSTROOM_DATA:data,POSTROOM_VAULT_KEY_FILE:key,PORT:String(port)};
 const start=async(...a)=>JSON.parse((await run(process.execPath,['scripts/quickstart.mjs','--json',...a],{env,timeout:60000})).stdout);
 t.after(()=>{if(s.listening)s.close();rmSync(dir,{recursive:true,force:true})});
 return {env,start,data,free:()=>new Promise(done=>s.close(done))};
}
test('Quick start detects a different service, preserves pairing and reuses only its own running store',{skip:process.platform==='win32'},async t=>{
 const {env,start,data,free}=await fixture(t);
 await assert.rejects(start(),e=>e.stderr.includes('port-in-use'));
 assert.equal(existsSync(data),false);
 await free();
 const ready=await start('--check');
 assert.equal(ready.port,'free');
 assert.equal(typeof ready.backup.googleClientAvailable,'boolean');
 assert.equal(ready.backup.requiresOwnerConsent,true);
 assert.equal(existsSync(data),false);
 const info=await start();
 assert.equal(info.mode,'started');
 try{
  assert.equal(info.mcpHealthy,true);
  assert.equal(info.grantedAccess,false);
  assert.deepEqual(info.backup,ready.backup);
  assert.equal(info.backup.settings,info.origin+'/#settings');
  assert.equal(info.backup.recoveryKit,info.origin+'/downloads/srebi-recovery.zip');
  assert.equal((await start()).mode,'running');
  assert.equal(existsSync(join(data,'browser.pub')),false);
  env.POSTROOM_DATA=data+'-other';
  await assert.rejects(start(),e=>e.stderr.includes('port-in-use'));
  assert.equal(existsSync(env.POSTROOM_DATA),false);
 }finally{process.kill(info.startedPid,'SIGTERM')}
});
