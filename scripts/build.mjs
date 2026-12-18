import {projectFile,webFiles,starterNames} from './files.mjs';
import {mkdirSync, readFileSync, lstatSync,renameSync, writeFileSync, existsSync, copyFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join, extname} from 'node:path';
import {starterZip} from './pack.mjs';
const root=fileURLToPath(new URL('../',import.meta.url));
const publicDir=join(root,'public');
const downloads=join(publicDir,'downloads');
mkdirSync(downloads,{recursive:true});
if(!lstatSync(downloads).isDirectory())throw Error('invalid build path');
const zip=starterZip(root);
for(const file of starterNames){
 const tmp=join(downloads,'build-'+crypto.randomUUID());
 writeFileSync(tmp,zip,{flag:'wx'});
 renameSync(tmp,join(downloads,file));
}
const assets={};
const mime={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.jpg':'image/jpeg','.svg':'image/svg+xml','.json':'application/json','.txt':'text/plain; charset=utf-8','.zip':'application/zip'};
for(const path of webFiles)assets[path.slice(6)]=[mime[extname(path)],projectFile(root,path,true).toString('base64')];
const [current,legacy]=starterNames.map(name=>'/downloads/'+name);
assets[current]=[mime['.zip'],zip.toString('base64')];
const dist=join(root,'dist');
mkdirSync(join(dist,'server'),{recursive:true});
const core=readFileSync(join(root,'core/mail-api.mjs'),'utf8').replace(/^export /gm,'');
const adapter=readFileSync(join(root,'worker/index.mjs'),'utf8');
const alias='ASSETS['+JSON.stringify(legacy)+']=ASSETS['+JSON.stringify(current)+'];';
writeFileSync(join(dist,'server/index.js'),'const ASSETS='+JSON.stringify(assets)+';\n'+alias+'\n'+core+'\n'+adapter);
if(existsSync(join(root,'.openai/hosting.json'))){
 mkdirSync(join(dist,'.openai'),{recursive:true});
 copyFileSync(join(root,'.openai/hosting.json'),join(dist,'.openai/hosting.json'));
}
console.log('Built '+Object.keys(assets).length+' web assets and the self-host installer.');
