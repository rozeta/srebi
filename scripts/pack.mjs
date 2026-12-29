import {kit} from './rescue-kit.mjs';
import {sourceFiles,webFiles,projectFile} from './files.mjs';
const table=Array.from({length:256},(_,n)=>{for(let i=0;i<8;i++)n=(n>>>1)^((n&1)?0xedb88320:0);return n>>>0;});
function crc(bytes){let n=0xffffffff;for(const x of bytes)n=(n>>>8)^table[(n^x)&255];return(n^0xffffffff)>>>0;}
export function recoveryZip(root){
 const files=new Map([['LICENSE','LICENSE']]);
 for(const file of sourceFiles)if(file.startsWith('lib/mail-recovery/'))files.set(file.slice('lib/mail-recovery/'.length),file);
 return zip([...files.keys()].sort(),path=>projectFile(root,files.get(path)),false);
}
export function rescueZip(){
 const files=kit();
 return zip([...files.keys()].sort(),name=>Buffer.from(files.get(name)),false);
}
export function starterZip(root){
 return zip([...sourceFiles,...webFiles].sort(),path=>projectFile(root,path),false);
}
// Separate entry point. No user-controlled paths, scripts or file reads.
export function privateZip(files){
 if(!(files instanceof Map)||files.size>54)throw Error('invalid maildir');
 for(const path of files.keys())if(!/^Maildir\/(?:cur\/|tmp\/|new\/(?:\d+\.[0-9a-f]{64}\.srebi)?)?$/.test(path))throw Error('invalid maildir');
 return zip([...files.keys()],path=>files.get(path),true);
}
function zip(paths,bytes,privateMode){
 const files=[],central=[];let offset=0;
 for(const path of paths){const n=Buffer.from(path),v=bytes(path),c=crc(v),h=Buffer.alloc(30);
 h.writeUInt32LE(0x04034b50);h.writeUInt16LE(20,4);h.writeUInt16LE(33,12);h.writeUInt32LE(c,14);h.writeUInt32LE(v.length,18);h.writeUInt32LE(v.length,22);h.writeUInt16LE(n.length,26);
 const d=Buffer.alloc(46);d.writeUInt32LE(0x02014b50);d.writeUInt16LE((3<<8)|20,4);d.writeUInt32LE(((privateMode?(path.endsWith("/")?0o40700:0o100600):(path.endsWith(".command")?0o100755:0o100644))*65536)>>>0,38);d.writeUInt16LE(20,6);d.writeUInt16LE(33,14);d.writeUInt32LE(c,16);d.writeUInt32LE(v.length,20);d.writeUInt32LE(v.length,24);d.writeUInt16LE(n.length,28);d.writeUInt32LE(offset,42);
 files.push(h,n,v);central.push(d,n);offset+=h.length+n.length+v.length;}
 const dir=Buffer.concat(central),end=Buffer.alloc(22);end.writeUInt32LE(0x06054b50);end.writeUInt16LE(paths.length,8);end.writeUInt16LE(paths.length,10);end.writeUInt32LE(dir.length,12);end.writeUInt32LE(offset,16);return Buffer.concat([...files,dir,end]);
}
