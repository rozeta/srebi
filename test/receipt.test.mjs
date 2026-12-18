import {generateKeyPairSync} from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {newId,envelope,keyInfo} from '../selfhost/hmtp/signature.mjs';
import {acknowledge,verified,parsePin} from '../selfhost/hmtp/ack.mjs';
import {transfer} from '../selfhost/hmtp/client.mjs';
const pair=generateKeyPairSync('ed25519'),pin=parsePin(pair.publicKey.export({format:'jwk'}).x);
const from='alice@sender.test',to='bob@remote.test',body=envelope(from,to,Buffer.from('Hi')),host='mx.remote.test';
test('delivery receipt binds host, envelope bytes, queue id, time and a unique challenge',()=>{
 const reply={queueId:newId(),recipients:[{address:to,result:'accepted'}]};
 const row={body,host,reply,challenge:newId()};
 reply.receipt=acknowledge(pair.privateKey,row);
 assert(verified(pin,row));
 for(const change of [{host:'mx.other.test'},{body:Buffer.concat([body,Buffer.from(' ')])},{reply:{...reply,queueId:newId()}},{challenge:newId()}])assert(!verified(pin,{...row,...change}));
 assert(!verified(pin,row,Date.now()+130000));
 assert(!verified(generateKeyPairSync('ed25519').publicKey,row));
});
test('pinned mode refuses downgrade before sending and missing receipts after upload are uncertain',async()=>{
 let count=0,enabled=false;
 const go=()=>transfer({from,to,body,dest:{host},receiptPin:pin,signer:keyInfo(pair.privateKey),call:async(_,path)=>{
  if(path.startsWith('/.well-known'))return {status:200,data:{versions:{1:{endpoints:{transfer:{uri:'/transfer'}}}},capabilities:{'postroom-receipt-v1':enabled}}};
  count++;return {status:200,data:{recipients:[{address:to,result:'accepted'}]}};
 }});
 assert.equal((await go()).state,'blocked');assert.equal(count,0);
 enabled=true;assert.equal((await go()).state,'uncertain');assert.equal(count,1);
});
