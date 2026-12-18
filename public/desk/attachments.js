// Treat the extension and MIME label as hints. This gate limits what the AV may
// process and what the UI may save. Never preview active content or load it as HTML.
export const maxBytes=20_000_000,maxTotal=25_000_000,maxFiles=10;
const lazy=new WeakMap();
export function rememberFile(file,info){lazy.set(file,info);return file}
export function fileInfo(file){return lazy.get(file)}
export function bytesOf(data){
 if(Uint8Array.fromBase64)return Uint8Array.fromBase64(data);
 const raw=atob(data),bytes=new Uint8Array(raw.length);
 for(let i=0;i<raw.length;i++)bytes[i]=raw.charCodeAt(i);
 return bytes;
}
export function validFiles(files){
 if(!Array.isArray(files)||files.length>maxFiles)return false;
 let n=0;
 return files.every(a=>typeof a?.name==='string'&&a.name.length<=160&&typeof a.data==='string'&&a.data.length%4===0&&a.data.length<=26666668&&fileBytes(a)<=maxBytes&&(n+=fileBytes(a))<=maxTotal&&/^[A-Za-z0-9+/]*={0,2}$/.test(a.data));
}
export const documentKind=a=>/\.(pdf|docx|xlsx)$/i.exec(a?.name||'')?.[1].toLowerCase()||'';
export const checkedFile=a=>a?.scan==='clean'&&(!documentKind(a)||a.documentProfile===1)&&filePolicy(a);
const maxPixels=16000000;
function sizeOK(w,h){return w>0&&h>0&&w<=8192&&h<=8192&&w*h<=maxPixels}
function png(b){
 if(!b.startsWith('\x89PNG\r\n\x1a\n'))return false;
 const u32=i=>b.charCodeAt(i)*16777216+b.charCodeAt(i+1)*65536+b.charCodeAt(i+2)*256+b.charCodeAt(i+3);
 let image=false;
 for(let pos=8,n=0;pos+12<=b.length&&n++<1024;){
  const len=u32(pos),kind=b.slice(pos+4,pos+8),end=pos+len+12;
  if(end>b.length||!/^([A-Za-z]){4}$/.test(kind))return false;
  if(pos===8){
   if(kind!=='IHDR'||len!==13||!sizeOK(u32(pos+8),u32(pos+12)))return false;
  }else if(kind==='IHDR'||kind==='acTL'||kind==='fdAT')return false;
  if(kind==='IDAT'&&len)image=true;
  if(kind==='IEND')return image&&!len&&end===b.length&&b.endsWith('IEND\xaeB\x60\x82');
  pos=end;
 }
 return false;
}
function jpeg(b){
 if(!b.startsWith('\xff\xd8\xff')||!b.endsWith('\xff\xd9'))return false;
 const u16=i=>b.charCodeAt(i)*256+b.charCodeAt(i+1);
 let frame=false;
 for(let p=2,n=0;p+4<b.length&&n++<1024;){
  if(b.charCodeAt(p)!==255)return false;
  while(b.charCodeAt(p)===255)p++;
  const code=b.charCodeAt(p++),len=u16(p);
  if(len<2||p+len>b.length-2)return false;
  if(code===0xc0||code===0xc1||code===0xc2){
   if(frame||len<11||!sizeOK(u16(p+5),u16(p+3)))return false;
   frame=true;
  }else if(code===0xda)return frame&&len>=8&&p+len<b.length-2;
  p+=len;
 }
 return false;
}
export function fileBytes(a){
 if(lazy.has(a))return lazy.get(a).size;
 const d=a.data;
 return d.length/4*3-(d.endsWith('==')?2:d.endsWith('=')?1:0);
}
export function byteLabel(n){return n>=1000000?(n/1000000).toLocaleString('ko',{maximumFractionDigits:2})+' MB':n<1024?n+' B':(n/1000).toLocaleString('ko',{maximumFractionDigits:1})+' KB'}
export function filePolicy(a){
 if(lazy.has(a))return lazy.get(a).allowed;
 if(typeof a?.name!=='string'||typeof a.data!=='string'||!a.data||a.data.length>26666668||a.data.length%4||fileBytes(a)>maxBytes)return false;
 const name=a.name.normalize('NFKC');
 if(name.length>160||name.trim()!==name||/[\\/:*?"<>|\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/.test(name))return false;
 const parts=/^([^.]+(?:\.\d[^.]*)*)\.(txt|png|jpe?g|pdf|docx|xlsx)$/i.exec(name);
 if(!parts||!a.name.toLowerCase().endsWith('.'+parts[2].toLowerCase()))return false;
 try{
  const b=atob(a.data);
  if(btoa(b)!==a.data)return false;
  if(/\.png$/i.test(name))return png(b);
  if(/\.jpe?g$/i.test(name))return jpeg(b);
  // Preliminary signature checks only. The paired server must still parse the
  // complete document and scan the original bytes before delivery.
  const kind=documentKind(a);
  if(kind==='pdf')return /^%PDF-(?:1\.[0-7]|2\.0)[\r\n]/.test(b)&&/%%EOF[\r\n\t ]*$/.test(b.slice(-1024));
  if(kind)return b.startsWith('PK\x03\x04')&&b.slice(-22,-18)==='PK\x05\x06'&&b.includes('[Content_Types].xml')&&
   b.includes(kind==='docx'?'word/document.xml':'xl/workbook.xml');
  const text=new TextDecoder('utf-8',{fatal:true}).decode(bytesOf(a.data));
  return text.length>0&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]|<\s*(?:!doctype|html|svg|script|iframe|object|embed|form)\b|^\s*(?:#!|MZ|%PDF-|\[InternetShortcut\])/i.test(text);
 }catch{return false}
}
export function attachmentPolicy(files){
 return Array.isArray(files)&&files.length<=maxFiles&&files.every(filePolicy)&&files.reduce((n,a)=>n+fileBytes(a),0)<=maxTotal;
}
