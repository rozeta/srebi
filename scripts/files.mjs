// Explicit manifest shared by the local HTTP server, hosted build and starter.
// A private file copied underneath public/ must never become a download.
import {lstatSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
const group=(prefix,words,ext='')=>words.split(/\s+/).map(w=>prefix+w+ext);
// Keep existing download links working without duplicating the ZIP in the hosted bundle.
export const starterNames=['srebi-starter.zip','postroom-starter.zip'];
export const webFiles=[
 'public/desk/getting-started.js','public/desk/rescue.js','public/desk/backup-ui.js',
 ...group('public/','index.html favicon.svg llms.txt openapi.json sw.js docs/inbox.txt docs/travel.txt docs/operator.txt desk/sky.jpg desk/style.css desk/workspace.css'),
 ...group('public/desk/','travel-pair peer library maintenance continuity ai-tools ai-panel ai-mail workspace mailbox block app attachments device direct filter lab native paths privacy receipt vault','.js')
];
export const sourceFiles=[
 'BACKUP.md','PRIVACY.md','scripts/backup.mjs','scripts/link-drive.mjs','scripts/rescue-kit.mjs','test/backup.test.mjs',
 ...group('selfhost/backup/','service.mjs targets.mjs google.mjs desktop-client.sha256 restore-cli.mjs restore-ui.js restore.html'),
 'selfhost/maintenance.mjs','test/maintenance.test.mjs',
 'scripts/quickstart.mjs','test/quickstart.test.mjs','INSTALL.md','llms.txt','README.en.md',
 '.github/workflows/verify.yml','CONTRIBUTING.md','PILOT.md','scripts/pilot.mjs','test/pilot.test.mjs',
 'scripts/verify-release.py','scripts/release.mjs',
 'scripts/onboard.mjs','test/onboarding.test.mjs','GUIDE.md',
 'selfhost/direct/reports.mjs','selfhost/receive/dsn.py',
 ...group('lib/mail-recovery/','README.md package.json index.mjs maildir.mjs recovery.test.mjs'),
 'test/recovery.test.mjs',
 'scripts/compatibility.mjs','test/compatibility.test.mjs','COMPATIBILITY.md',
 'selfhost/gate/README.md',
 'scripts/gate-runtime.mjs','scripts/spf-gate.mjs','selfhost/gate/client.mjs','selfhost/gate/worker.mjs','test/gate.test.mjs',
 'selfhost/origin/client.mjs','selfhost/origin/provider.py','selfhost/origin/trial.mjs','selfhost/origin/README.md',
 'scripts/cloud-proof.mjs','scripts/cloud-policy.mjs','selfhost/cloud/README.md','test/cloud-policy.test.mjs',
 'scripts/origin-proof.mjs','test/origin.test.mjs','test/origin-device.mjs','test/origin-site.py','test/origin-store.py',
 'selfhost/local-ui.mjs','scripts/travel.mjs','scripts/travel-proof.mjs','test/travel.test.mjs',
 ...group('selfhost/travel/','identity.mjs client.mjs sync.mjs trial.mjs README.md'),
 ...group('selfhost/peer/','identity.mjs wire.mjs mail.mjs service.mjs trial.mjs README.md'),
 'selfhost/receive/mime.mjs','selfhost/receive/dkim.mjs','selfhost/receive/originals.mjs','selfhost/receive/standard.mjs','selfhost/receive/standard-trial.mjs',
 'selfhost/direct/readiness.mjs','scripts/standard-proof.mjs','scripts/home-proof.mjs','scripts/home-dns.mjs','test/standard-loop.py','test/standard-check.mjs','scripts/peer-proof.mjs',
 'LICENSE','CONTINUITY.md','SECURITY.md','UX-RESEARCH.md','.gitignore', ...group('desktop/','main.cjs policy.cjs icon.svg icon.png installer.nsi runtimes.json fetch.py build.py release.py site.html README.md'),
 'AI.md','README.md','AGENTS.md','CLAUDE.md','Start Srebi.command','package.json','drizzle/0000_postroom.sql','core/mail-api.mjs','worker/index.mjs',
 ...group('scripts/','continuity ai postroom-mcp build check-line evidence files inbox-plan key-backup line-lab line-proof native-proof operator pack receive-hmtp recover-mail roundtrip setup setup-cloud setup-spf','.mjs'),
 ...group('selfhost/','ai/broker.mjs bridge.py start.mjs store.mjs direct/smtp.py receive/decode.py receive/smtp.py security/keychain.py security/document.py security/vendor/pypdf-7.3.1-py3-none-any.whl security/vendor/pypdf-LICENSE.txt'),
 ...group('selfhost/','direct hmtp line postfix receive','/README.md'),
 ...group('selfhost/cloud/','dns-plan provision start sync worker trace originals trial policy screened-trial link-spf','.mjs'),
 ...group('selfhost/direct/','dns engine ip lab mail permission home gateway manual temporary-spf','.mjs'),
 ...group('selfhost/hmtp/','ack client receiver reply-test service signature trial','.mjs'),
 ...group('selfhost/line/','authority check','.mjs'),
 'selfhost/receive/trial.mjs','selfhost/receive/library.mjs','selfhost/receive/library.py',
 ...group('selfhost/security/','antivirus document ingest pair recovery screen storage vault windows','.mjs'),
 ...group('test/','manual home standard peer ai cloud continuity desktop direct dns-plan documents flow line-check native paths provision receipt screen vault packaging workspace','.test.mjs'),
 ...group('test/','browser-migration.mjs documents.py loopback.py native-loop.py')
];
const paths=new Set([...webFiles,...sourceFiles]);
export function projectFile(root,file,webOnly=false){
 if(!paths.has(file)||webOnly&&!webFiles.includes(file))throw Error('unlisted asset');
 let p=root;
 for(const part of file.split('/')){
  p=join(p,part);
  if(lstatSync(p).isSymbolicLink())throw Error('symbolic link denied');
 }
 const stat=lstatSync(p);
 if(!stat.isFile()||stat.size>12000000||stat.nlink!==1)throw Error('invalid asset');
 const bytes=readFileSync(p);
 if(file.endsWith('.whl')&&createHash('sha256').update(bytes).digest('hex')!=='2068a8b29c28e498eb1c1fe531c53ef8f9be323252cb42fb9b3d1d3190ea91c3')throw Error('unexpected document reader');
 if(/(?:GOCSPX-|1\/\/)[\w-]{24,}|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\bpr1\.[A-Za-z0-9+/]{50,}/.test(bytes.toString()))throw Error('private material in '+file);
 return bytes;
}
