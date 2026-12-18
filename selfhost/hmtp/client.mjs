import {capability,verified} from './ack.mjs';
import {newId} from './signature.mjs';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {connect as h2connect} from 'node:http2';
import {connect as tlsconnect} from 'node:tls';
import {domainName} from '../../core/mail-api.mjs';
import {internet4,resolver,norm} from '../direct/dns.mjs';
import {internet6} from '../direct/ip.mjs';
import {guard,signed} from './signature.mjs';

function genericRecord(raw){
  const match=/^\\#\s+(\d+)\s+([\dA-Fa-f\s]+)$/.exec(raw);
  if(!match)return null;
  const bytes=Buffer.from(match[2].replace(/\s/g,''),'hex');
  guard(bytes.length===+match[1]&&bytes.length>=4);
  let i=2;const labels=[];
  while(i<bytes.length&&bytes[i]){
    const n=bytes[i++];guard(n<=63&&i+n<=bytes.length);
    const label=bytes.subarray(i,i+n).toString('latin1');
    guard(/^[a-z0-9-]+$/i.test(label));labels.push(label);i+=n;
  }
  guard(i<bytes.length&&bytes[i++]===0);
  const params=new Map();
  while(i<bytes.length){
    guard(i+4<=bytes.length);
    const type=bytes.readUInt16BE(i),n=bytes.readUInt16BE(i+2);i+=4;
    guard(!params.has(type)&&i+n<=bytes.length);
    params.set(type,bytes.subarray(i,i+n));i+=n;
  }
  const alpn=params.get(1)||Buffer.alloc(0),protocols=[];
  for(let j=0;j<alpn.length;){
    const n=alpn[j++];guard(n>0&&j+n<=alpn.length);
    protocols.push(alpn.subarray(j,j+n).toString('latin1'));j+=n;
  }
  const port=params.get(3);
  return {priority:bytes.readUInt16BE(0),host:labels.join('.'),supported:!params.has(0)&&protocols.includes('h2')&&(!port||(port.length===2&&port.readUInt16BE()===443))};
}
export function parseSVCB(stdout,domain){
  const status=/status: (\w+),/.exec(stdout)?.[1];
  if(status==='NXDOMAIN')return null;
  guard(status==='NOERROR'&&!/flags:.*\btc\b/.test(stdout),'discovery-unavailable',503);
  const rows=stdout.split('\n').filter(x=>x&&!x.startsWith(';'));
  if(!rows.length)return null;
  // A cautious subset: reject aliases, unresolved mandatory parameters, cross-domain
  // targets, nonstandard ports and load-balanced records instead of guessing.
  guard(rows.length===1,'unsupported-record',422);
  const rr=/^(\S+)\s+\d+\s+IN\s+(?:TYPE64|SVCB)\s+(.+)$/i.exec(rows[0]);
  guard(rr&&norm(rr[1])==='_hmtp.'+domain,'unsupported-record',422);
  let info=genericRecord(rr[2]);
  if(!info){
    const m=/^(\d+)\s+(\S+)\s+(.+)$/.exec(rr[2]);guard(m,'unsupported-record',422);
    const opts=m[3].trim().split(/\s+/);
    const alpn=opts.filter(x=>/^alpn=/.test(x));
    info={priority:+m[1],host:m[2],supported:alpn.length===1&&alpn[0].slice(5).replace(/"/g,'').split(',').includes('h2')&&
      opts.every(x=>/^(alpn=|port=443$|ipv4hint=|ipv6hint=|no-default-alpn$)/.test(x))};
  }
  const host=norm(info.host);
  guard(info.priority>0&&info.supported&&(host===domain||host.endsWith('.'+domain)),'unsupported-record',422);
  return domainName(host);
}
export async function discover(domain){
  domain=domainName(domain);
  guard(!/\.(?:local|internal|example|test|invalid|localhost|home|arpa|onion)$/.test(domain),'unsupported-domain',422);
  const {stdout}=await promisify(execFile)('dig',['+time=3','+tries=1','+nosearch','+noall','+comments','+answer','_hmtp.'+domain+'.','TYPE64'],{timeout:6000,maxBuffer:32768,env:{PATH:process.env.PATH,HOME:"/var/empty",LC_ALL:"C"}});
  return parseSVCB(stdout,domain);
}
export async function endpoint(domain,dns=resolver){
  const host=await discover(domain);
  if(!host)return null;
  const [four,six]=await Promise.allSettled([dns.resolve4(host),dns.resolve6(host)]);
  const ip=four.value?.find(internet4)||six.value?.find(internet6);
  guard(ip,'no-public-address',422);
  return {host,ip};
}
// The actual destination socket is fixed to a checked numeric IP. No redirects,
// credentials, external content downloads or user-entered URL are supported.
export function callH2({host,ip},path,headers={},body,fixture=null){
  guard(fixture?ip==='127.0.0.1'&&host==='mx.receiver.test':internet4(ip)||internet6(ip));
  return new Promise((resolve,reject)=>{
    const session=h2connect('https://'+host,{createConnection:()=>tlsconnect({
      host:ip,port:fixture?.port||443,servername:host,ca:fixture?.ca,minVersion:'TLSv1.3',rejectUnauthorized:true,ALPNProtocols:['h2']
    }),settings:{enablePush:false}});
    let sent=false,done=false,stream;
    const timer=setTimeout(()=>finish(Error('timeout')),body?65000:12000);
    function finish(err,value){
      if(done)return;done=true;clearTimeout(timer);session.destroy();
      if(err)reject(Object.assign(err,{uncertain:sent}));else resolve(value);
    }
    session.on('error',finish);
    session.on('close',()=>{if(!done)finish(Error('peer closed'))});
    session.once('connect',()=>{
      if(done)return;
      try{
        guard(session.alpnProtocol==='h2','http2-required');
        stream=session.request({':method':body?'POST':'GET',':scheme':'https',':authority':host,':path':path,...headers});
        let resHeaders,total=0;const chunks=[];
        stream.once('response',h=>{resHeaders=h});
        stream.on('error',finish);
        stream.on('data',b=>{total+=b.length;if(total>65536)return finish(Error('oversized'));chunks.push(b)});
        stream.once('end',()=>{
          try{
            guard(resHeaders&&stream.rstCode===0);
            const status=resHeaders[':status'];
            if(status!==200)return finish(null,{status});
            guard(/^application\/json(?:\s*;|$)/i.test(resHeaders['content-type']||''));
            finish(null,{status,data:JSON.parse(Buffer.concat(chunks).toString('utf8'))});
          }catch(e){finish(e)}
        });
        stream.once('close',()=>{if(!done)finish(Error('stream closed'))});
        if(body){sent=true;stream.end(body)}
      }catch(e){finish(e)}
    });
  });
}
export async function negotiate(dest,call=callH2){
  const r=await call(dest,'/.well-known/hmtp');
  guard(r.status===200,'capabilities-unavailable',r.status);
  const options=r.data?.versions?.['1']?.endpoints?.transfer;
  guard(typeof options?.uri==='string','unsupported-transfer',422);
  const uri=new URL(options.uri,'https://'+dest.host+'/.well-known/hmtp');
  guard(uri.origin==='https://'+dest.host&&!uri.username&&!uri.password&&!uri.hash&&!uri.search&&
    /^\/[A-Za-z0-9._~/-]{1,300}$/.test(uri.pathname)&&!uri.pathname.startsWith('//'),'unsafe-endpoint',422);
  return {supportsReceipt:r.data?.capabilities?.[capability]===true,uri:uri.href,path:uri.pathname,limits:{...r.data.limits,...options.limits}};
}
export async function transfer({dest,body,from,to,signer,call=callH2,receiptPin}){
  let phase='hmtp-discovery';
  try{
    const {uri,path,limits,supportsReceipt}=await negotiate(dest,call);
    if(receiptPin&&!supportsReceipt)return {state:'blocked',stage:'hmtp-receipt'};
    if(limits.maxRequestSize<body.length||limits.maxMessageSize<Buffer.from(JSON.parse(body).message.data,'base64').length)
      return {state:'blocked',stage:'hmtp-size'};
    const headers=signed(uri,body,from.split('@')[1],signer);
    const challenge=receiptPin?newId():null;
    if(challenge)headers['postroom-challenge']=challenge;
    phase='hmtp-send';
    const {status,data}=await call(dest,path,headers,body);
    if(status!==200)return {state:status>=500||status===429?'deferred':status>=400?'rejected':'uncertain',stage:phase,code:status};
    const rows=data?.recipients;
    const row=rows?.[0];
    if(!Array.isArray(rows)||rows.length!==1||row.address!==to||!['deferred','rejected','accepted'].includes(row.result))
      return {state:'uncertain',stage:phase,code:status};
    if(receiptPin&&row.result==='accepted'){
      if(!verified(receiptPin,{host:dest.host,body,reply:data,challenge}))return {state:'uncertain',stage:'hmtp-receipt'};
      return {state:'accepted',stage:'hmtp-verified',code:status,receiptVerified:true};
    }
    return {state:row.result,stage:phase,code:status,enhanced:/^[45]\.\d{1,3}\.\d{1,3}$/.test(row.problem?.smtpStatus)?row.problem.smtpStatus:''};
  }catch(e){
    return {state:e.uncertain?'uncertain':e.status>=400&&e.status<500&&e.status!==429?'blocked':'deferred',stage:phase};
  }
}
