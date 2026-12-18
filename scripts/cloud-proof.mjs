import {screenedTrial} from '../selfhost/cloud/screened-trial.mjs';
const result=await screenedTrial();
console.log(JSON.stringify(result,null,2));
if(!result.ok)process.exitCode=1;
