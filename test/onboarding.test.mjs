import {test} from 'node:test';
import assert from 'node:assert/strict';
import {nextStep} from '../public/desk/getting-started.js';
test('Getting started is local and read-only. DNS ownership comes before addresses and personal sending',()=>{
 const s={localDirect:true};
 for(const key of ['travel','offline'])assert.equal(nextStep({...s,[key]:true}),null);
 assert.equal(nextStep({}),null);
 for(const [change,link] of [[{},'domains'],[{challenges:[{}]},'domains'],[{domains:['example.test']},'addresses'],
   [{addresses:['me@example.test']},'paths'],[{cloud:{enabled:true}},'direct'],[{manualSenders:[{}]},'settings']]){
  Object.assign(s,change);
  const before=structuredClone(s);
  assert.equal(nextStep(s)[0],link);
  assert.deepEqual(s,before);
 }
});
