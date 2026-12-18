import {trial} from '../selfhost/cloud/trial.mjs';
const report=await trial();
console.log(JSON.stringify(report,null,2));
if(!report.ok)process.exitCode=1;
