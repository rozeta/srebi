import {readFileSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {createPrivateKey} from 'node:crypto';
import {secret,vault} from '../security/vault.mjs';
import {screen,scanner} from '../security/screen.mjs';
import {recovery} from '../security/recovery.mjs';
import {collector} from './sync.mjs';
import {spfKind} from '../direct/temporary-spf.mjs';
export function startCloud(root){
 const file=join(root,'cloud.json');
 if(!existsSync(file))return null;
 const v=vault(root);
 if(!v)throw Error('보호 저장소가 필요합니다.');
 const cfg=JSON.parse(v.open('cloud-config',readFileSync(file,'utf8')));
 cfg.mac=Buffer.from(cfg.mac,'base64');
 cfg.key=createPrivateKey(secret(root,join(root,'reply-pilot','device.pem')));
 const c=collector({root,cfg,box:v,seal:v.seal,inspect:screen,verifyCopy:recovery(root).verifiedReceipt});
 c.primary=cfg.primary;
 c.status.scanner=!!scanner();
 if(cfg.bounces&&cfg.profile==='screened-v1'){
  c.status.spfMailbox=cfg.primary;
  c.status.spfKind=spfKind(root,cfg.primary);
  c.status.spfStored=!!c.status.spfKind;
 }
 c.poll().catch(()=>{});
 const timer=setInterval(()=>c.poll().catch(()=>{}),15000);
 timer.unref();
 return c;
}
