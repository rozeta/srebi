import {createPrivateKey} from 'node:crypto';
// Explicitly configured pilot receiver only. Never started by Postroom's web app.
import {readFileSync} from 'node:fs';
import {isIP} from 'node:net';
import {resolveTxt} from 'node:dns/promises';
import {receiver} from '../selfhost/hmtp/receiver.mjs';
const {HMTP_LISTEN:listen,HMTP_HOST:host,HMTP_RECIPIENT:local,HMTP_MAILDIR:root,HMTP_ALLOW:allowed,HMTP_CERT:cert,HMTP_KEY:key}=process.env;
if(!isIP(listen)||!host||!local||!root||!allowed||!key||!cert){
  console.error('See selfhost/hmtp/README.md. All receiver settings must be explicit.');process.exit(2);
}
process.umask(0o077);
const receiptKey=process.env.HMTP_RECEIPT_KEY?createPrivateKey(readFileSync(process.env.HMTP_RECEIPT_KEY)):null;
receiver({host,local,root,receiptKey,permitted:allowed.split(','),cert:readFileSync(cert),key:readFileSync(key),resolveTxt}).listen(443,listen,()=>console.log('HMTP pilot receiving for one local mailbox. No relay.'));
