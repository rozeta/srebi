import assert from 'node:assert/strict';
import test from 'node:test';
import {checkLine,classify} from '../selfhost/line/check.mjs';
test('line matrix distinguishes TLS, NAT, missing PTR, approval, IP change and SPF',()=>{
 const observation={state:'connected',observed:'93.184.216.34'},identity={state:'confirmed'};
 const classify4=o=>classify({family:4,observation,identity,...o});
 assert.equal(classify4({observation:{stage:'connect'}}),'inconclusive');
 assert.equal(classify4({observation:{stage:'tls'}}),'tls-unavailable');
 assert.equal(classify4({observation:{state:'connected',observed:'10.0.0.1'}}),'unknown-source');
 assert.equal(classify4({identity:null}),'no-confirmed-ptr');
 assert.equal(classify4({identity:{state:'different-ip'}}),'changed-source');
 assert.equal(classify4({}),'check-provider');
 assert.equal(classify4({staticIP:true,approved:true}),'review-spf');
 assert.equal(classify4({staticIP:true,approved:true,spf:true}),'ready-for-dns-check');
 assert.equal(classify({family:6,source:'::1'}),'no-ipv6');
});
test('line test only probes with consent, no registration or email',async()=>{
 let calls=0;
 const ip='93.184.216.34',run=async task=>{calls++;assert.equal(task.action,'probe');return {state:'connected',observed:ip}};
 const dns={resolveMx:async()=>[{exchange:'mx.gmail.test',priority:10}],resolve4:async()=>[ip],reverse:async()=>['ptr.sender.test']};
 const opts={run,dns,local:['10.0.0.1'],domain:'sender.test'};
 await checkLine(opts);assert.equal(calls,0);
 const result=await checkLine({...opts,consent:true});
 assert.equal(calls,1);assert(!JSON.stringify(result).includes(ip));assert.equal(result.trials[0].ptr,true);
 assert.equal(result.trials[1].result,'no-ipv6');
});
