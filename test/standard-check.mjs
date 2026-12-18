// Only the independent loopback fixture invokes this entry point. No live DNS.
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {receiveCommand} from '../selfhost/receive/standard.mjs';
await receiveCommand({lookup:async name=>{
 if(name!=='fixture._domainkey.receiver.test')throw Error('unexpected name');
 return [['v=DKIM1; k=rsa; p=',readFileSync(join(process.env.HOME,'public.der')).toString('base64')]];
}});
