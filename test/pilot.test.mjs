import {test} from 'node:test';
import assert from 'node:assert/strict';
import {summarize} from '../scripts/pilot.mjs';
test('The pilot rejects identifiers and leaves empty or incomplete samples undecided',()=>{
 const row={install:'alone',recovery:'pass',day14:'using',benefit:'verified-copy',blocker:'none'};
 for(const v of [{...row,contact:'tester'},{...row,benefit:'me@example.org'},{...row,install:'blocked'},null,[]])assert.throws(()=>summarize([v]));
 assert.equal(summarize([]).review,'incomplete');
 assert.equal(summarize(Array(5).fill({...row,day14:'pending'})).review,'incomplete');
 const pilot=summarize([row,row,{...row,day14:'stopped'},...Array(2).fill({...row,install:'assisted',day14:'stopped'})]);
 assert.equal(pilot.independentRecovery,3);assert.equal(pilot.retainedWithBenefit,2);
 assert.equal(pilot.review,'review-interviews');
 assert.equal(summarize(Array(5).fill({...row,benefit:'none'})).review,'review-scope');
});
