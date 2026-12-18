import {trial} from '../selfhost/peer/trial.mjs';
import {mkdir,writeFile} from 'node:fs/promises';
import {join} from 'node:path';
const {original,reply,...evidence}=await trial();
if(process.argv[2]){
 const dir=process.argv[2];
 await mkdir(dir,{recursive:true});
 for(const [file,wire] of [['original.eml',original],['reply.eml',reply]])
   await writeFile(join(dir,file),Buffer.from(wire,'base64'),{flag:'wx',mode:0o600});
 await writeFile(join(dir,'evidence.json'),JSON.stringify(evidence,null,2)+'\n',{flag:'wx'});
}
console.log(JSON.stringify(evidence,null,2));
