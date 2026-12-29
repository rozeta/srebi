import {fileURLToPath} from 'node:url';
import {mkdirSync,writeFileSync,renameSync,lstatSync} from 'node:fs';
import {join} from 'node:path';
import {randomUUID,createHash} from 'node:crypto';
import {starterZip,recoveryZip,rescueZip} from './pack.mjs';
import {projectFile} from './files.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const version=JSON.parse(projectFile(root,'package.json')).version;
if(!/^\d+\.\d+\.\d+$/.test(version))throw Error('invalid release version');
let dir=root;
for(const part of ['outputs','Srebi-'+version+'-pilot']){
 dir=join(dir,part);
 try{mkdirSync(dir,{mode:0o700})}catch(e){if(e.code!=='EEXIST')throw e}
 if(!lstatSync(dir).isDirectory())throw Error('unsafe output folder');
}
const artifacts=new Map([['srebi-source.zip',starterZip(root)],['mail-recovery.zip',recoveryZip(root)],['srebi-recovery.zip',rescueZip()],
 ['PILOT.md',projectFile(root,'PILOT.md')],['README.md',projectFile(root,'README.md')]]);
const manifest=[...artifacts].map(([name,bytes])=>createHash('sha256').update(bytes).digest('hex')+'  '+name).join('\n')+'\n';
artifacts.set('SHA256SUMS',Buffer.from(manifest));
for(const [name,bytes] of artifacts){
 const temp=join(dir,'.'+randomUUID());
 writeFileSync(temp,bytes,{flag:'wx',mode:0o600});
 renameSync(temp,join(dir,name));
}
console.log('Local release candidate in outputs/Srebi-'+version+'-pilot');
