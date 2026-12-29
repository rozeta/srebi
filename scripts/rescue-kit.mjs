import {projectFile} from './files.mjs';
import {writeFileSync,mkdirSync,lstatSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
const root=fileURLToPath(new URL('../',import.meta.url));
const read=name=>projectFile(root,name).toString('utf8').replace(/\r\n/g,'\n');
export function kit(){
 const codec=read('public/desk/rescue.js').replace(/^export /gm,'');
 const script=codec+'\n'+read('selfhost/backup/restore-ui.js');
 if(/<\/script/i.test(script))throw Error('unsafe embedded source');
 const digest=createHash('sha256').update(script).digest('base64');
 return new Map([
  ['Srebi-Recovery.html',read('selfhost/backup/restore.html').replace('DIGEST_GOES_HERE',digest).replace('OFFLINE_SOURCE',()=>script)],
  ['restore.mjs',codec+'\n'+read('selfhost/backup/restore-cli.mjs')],
  ['BACKUP.md',read('BACKUP.md')],['PRIVACY.md',read('PRIVACY.md')],['LICENSE',read('LICENSE')]
 ]);
}
if(process.argv[1]===fileURLToPath(import.meta.url)){
 const out=join(root,'outputs','Srebi-Recovery');
 mkdirSync(out,{recursive:true,mode:0o700});
 if(!lstatSync(out).isDirectory())throw Error();
 for(const [name,content] of kit()){
  const p=join(out,name);
  try{const s=lstatSync(p);if(!s.isFile()||s.nlink!==1)throw Error()}catch(e){if(e.code!=='ENOENT')throw e}
  writeFileSync(p,content,{mode:0o600});
 }
 console.log('outputs/Srebi-Recovery');
}
