import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtemp,mkdir,writeFile,rm,link,symlink,rename} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {finalize} from './index.mjs';
import {maildir} from './maildir.mjs';

const raw=Buffer.from('From: demo@example.test\r\nSubject: local\r\n\r\nOnly a fixture.\r\n');
const proof=createHash('sha256').update(raw).digest('hex');
function sample(){
 const state={id:'new/123.demo',remote:'immutable-object-1',proof,original:false,acked:true,cleared:false};
 const events=[];
 return {state,events,read:()=>state,verify:()=>true,remove:async r=>{events.push(r.remote);return true},commit:()=>state.cleared=true};
}
test('A missing acknowledgement, verifier, content proof or required original stops removal',async()=>{
 const s=sample();
 s.state.acked=false;
 assert.equal(await finalize(s),'waiting');s.state.acked=true;
 for(const verify of [undefined,()=>1,()=>undefined,async()=>false])assert.equal(await finalize({...s,verify}),'unverified');
 s.state.proof=null;assert.equal(await finalize(s),'unverified');s.state.proof=proof;
 s.state.original=true;
 assert.equal(await finalize(s),'unverified');
 await assert.rejects(finalize({...s,verifyOriginal:()=>{throw Error('bad copy')}}));
 assert.deepEqual(s.events,[]);
 assert.equal(await finalize({...s,verifyOriginal:()=>true}),'cleared');
});
test('Re-read catches a changed receipt or revoked ACK during verification',async()=>{
 for(const [k,v] of Object.entries({id:'different',remote:'different',acked:false,original:true,cleared:true,proof:'a'.repeat(64)})){
  const s=sample();
  s.verify=async r=>{assert.ok(Object.isFrozen(r));s.state[k]=v;return true};
  assert.equal(await finalize(s),'changed');assert.deepEqual(s.events,[]);
 }
});
test('Lost deletion response and failed local commit are safe with an idempotent adapter',async()=>{
 const s=sample(),remote=new Set([s.state.remote]);
 s.remove=async r=>{if(remote.delete(r.remote))throw Error('response lost');return !remote.has(r.remote)};
 await assert.rejects(finalize(s));
 assert.equal(s.state.cleared,false);
 assert.equal(await finalize({...s,remove:()=>undefined}),'pending');
 assert.equal(await finalize({...s,commit:()=>false}),'pending');
 assert.equal(await finalize(s),'cleared');assert.equal(await finalize(s),'done');
});
test('Maildir verifies raw bytes on disk. Bit flips, traversal, links and moved files cannot authorize deletion',{skip:process.platform==='win32'},async t=>{
 const root=await mkdtemp(join(tmpdir(),'mail-recovery-'));
 t.after(()=>rm(root,{recursive:true,force:true}));
 for(const name of ['new','cur','tmp'])await mkdir(join(root,name),{mode:0o700});
 const s=sample(),file=join(root,s.state.id);
 await writeFile(file,raw,{mode:0o600});
 s.verify=maildir(root);
 assert.equal(await maildir(root,{maxBytes:1})(s.state),false);
 assert.equal(await s.verify({...s.state,id:'new/../new/123.demo'}),false);
 assert.equal(await s.verify(s.state),true);
 await writeFile(file,Buffer.from(raw.toString().replace('Only','OnlY')));
 assert.equal(await finalize(s),'unverified');
 await writeFile(file,raw);
 const moved=join(root,'cur','123.demo:2,S');
 await link(file,moved);assert.equal(await finalize(s),'unverified');await rm(file);
 await symlink(moved,file);assert.equal(await finalize(s),'unverified');
 await rm(file);assert.equal(await finalize(s),'unverified');
 assert.deepEqual(s.events,[]);
 await rename(moved,file);assert.equal(await finalize(s),'cleared');
 assert.deepEqual(s.events,[s.state.remote]);
});
