import {standardTrial} from '../selfhost/receive/standard-trial.mjs';
console.log(JSON.stringify(await standardTrial({home:true}),null,2));
