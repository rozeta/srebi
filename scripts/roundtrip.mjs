// No external accounts or connections. Only non-sensitive evidence is printed.
import {trial} from '../selfhost/hmtp/trial.mjs';
const {eml,testPublicKey,reply,...r}=await trial();
console.log(JSON.stringify({...r,reply:{transport:reply.transport,state:reply.state,subject:reply.subject}},null,2));
if([r.smtp4,r.smtp6,r.state].includes('failed'))process.exitCode=1;
