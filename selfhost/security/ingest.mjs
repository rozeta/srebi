import {vault} from './vault.mjs';
const [, ,root,mid,addr]=process.argv;
if(!/^[a-f0-9]{64}$/.test(mid)||!/^[a-z0-9._+@-]{3,254}$/.test(addr))process.exit(2);
const chunks=[];let n=0;
for await(const chunk of process.stdin){n+=chunk.length;if(n>36000000)process.exit(2);chunks.push(chunk)}
const scope=process.argv[5]==='original'?'smtp-original:':'in:';
process.stdout.write(vault(root).seal(scope+mid+':'+addr,Buffer.concat(chunks)));
