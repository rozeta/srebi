import {identity,inspectCard,sha,need} from './identity.mjs';
import {MAX} from './wire.mjs';
import {scan} from '../security/antivirus.mjs';
import {space} from '../security/recovery.mjs';
import {python} from '../direct/mail.mjs';
import {parse} from '../receive/mime.mjs';
import {documentKind} from '../../public/desk/attachments.js';
import {indicators} from '../../public/desk/filter.js';
import {vault} from '../security/vault.mjs';

export async function decodeLetter(local,remote,id,wire,inspect=scan){
 const end=wire.indexOf('\r\n\r\n');
 need(end>0&&end<65536&&wire.length<=MAX);
 const head=wire.subarray(0,end).toString('latin1').replace(/\r\n[ \t]+/g,' ').split('\r\n');
 const exact=(name,value)=>{
  const matches=head.filter(h=>h.toLowerCase().startsWith(name+':'));
  need(matches.length===1&&matches[0].slice(name.length+1).trim()===value);
 };
 exact('from',remote);exact('to',local);exact('message-id','<'+id+'@'+remote.split('@')[1]+'>');
 need(!head.some(h=>/^(?:sender|reply-to|cc|bcc|resent-[^:]+|return-path):/i.test(h)));
 const m=await parse(wire,local);
 need(!m.ambiguous&&!m.replyMismatch&&m.from===remote&&m.fromMailbox===remote&&m.to===local);
 const reasons=[];
 if(m.hiddenParts||m.hasHtmlOnly)reasons.push('일반 텍스트 또는 첨부 형식 확인 필요');
 for(const file of m.attachments){
  file.scan=reasons.length?'blocked':await inspect(file);
  if(file.scan==='clean'&&documentKind(file))file.documentProfile=1;
 }
 m.transport='peer';
 m.authentication='peer-pinned';
 m.flags=[...new Set([...reasons,...indicators(m)])];
 return m;
}

export function mailbox({db,root,storage,owner='local-operator',checkDisk=space}){
 need(vault(root)&&storage&&db.commitPeer);
 const first=(q,...v)=>db.prepare(q).bind(...v).first();
 const run=(q,...v)=>db.prepare(q).bind(...v).run();
 async function owns(local){
  const domain=local?.split('@')[1];
  need(domain&&await first('SELECT address FROM mailboxes WHERE address=? AND owner=?',local,owner)
   &&await first('SELECT domain FROM domains WHERE domain=? AND owner=?',domain,owner),'내 도메인의 인증된 주소만 사용할 수 있어요.',403);
 }
 const token=(local,remote)=>sha(JSON.stringify([local,remote]));
 async function list(){
  const rows=(await db.prepare('SELECT id,local,contact,(SELECT count(*) FROM outgoing WHERE peer_link=peer_links.id AND state=?) AS waiting FROM peer_links WHERE local IN (SELECT address FROM mailboxes WHERE owner=?)').bind('queued',owner).all()).results;
  return rows.map(({id,local,contact,waiting})=>{
   const {remote,pin,expires}=JSON.parse(storage.decode('peer',id,local,contact));
   return {id,local,remote,pin,expires,waiting};
  });
 }
 async function get(id){
  need(typeof id==='string'&&/^[0-9a-f]{64}$/.test(id));
  const row=await first('SELECT * FROM peer_links WHERE id=?',id);
  need(row,'등록한 상대를 확인하세요.',409);
  const {local,contact}=row;
  await owns(local);
  const saved=JSON.parse(storage.decode('peer',id,local,contact)),peer=inspectCard(saved.card);
  need(saved.pin===peer.pin&&token(local,peer.remote)===id);
  const me=await identity(root,local);
  need(saved.mine===me.pin,'내 기기 키가 바뀌었어요.',409);
  return {me,peer,local,contact};
 }
 async function card(local){
  await owns(local);
  const {card,pin,expires}=await identity(root,local,true);
  return {card,pin,expires};
 }
 async function pair(local,card,pin){
  await owns(local);
  const other=inspectCard(card),me=await identity(root,local);
  need(other.remote!==local&&other.pin!==me.pin&&other.pin===pin,'상대 주소와 지문을 확인하세요.',409);
  const id=token(local,other.remote);
  const packed=storage.encode('peer',id,local,JSON.stringify({remote:other.remote,pin,card,expires:other.expires,mine:me.pin}));
  const inserted=await run('INSERT OR IGNORE INTO peer_links(id,local,contact) SELECT ?,?,? WHERE (SELECT count(*) FROM peer_links)<100',id,local,packed);
  need(inserted.meta.changes,'이미 등록한 주소이거나 100명 한도에 도달했어요.',409);
  return {id};
 }
 async function cancel(job){
  need(typeof job==='string'&&/^[0-9a-f-]{36}$/.test(job));
  const r=await run(`UPDATE outgoing SET state=CASE WHEN tries>0 THEN 'uncertain' ELSE 'blocked' END,
      detail=CASE WHEN tries>0 THEN '추가 교환 중단 · 상대 저장 여부 미확인' ELSE '전달 전 취소' END,payload=NULL,updated=?
      WHERE id=? AND owner=? AND lane='peer' AND state='queued'`,Date.now(),job,owner);
  need(r.meta.changes,'이미 교환된 편지이거나 취소할 수 없어요.',409);
 }
 async function remove(id){
  const row=await first('SELECT local FROM peer_links WHERE id=?',id);
  need(row);
  await owns(row.local);
  // A queued letter must never be silently transferred to a replacement key.
  await run("UPDATE outgoing SET state=CASE WHEN tries>0 THEN 'uncertain' ELSE 'blocked' END,detail='직접 교환 연락처 해제 · 이미 받은 편지는 회수할 수 없음',payload=NULL,updated=? WHERE lane='peer' AND peer_link=? AND state='queued'",Date.now(),id);
  await run('DELETE FROM peer_links WHERE id=?',id);
 }
 async function enqueue(job,pin){
  const id=token(job.from,job.to),entry=await get(id);
  need(entry.peer.pin===pin,'현재 등록된 상대의 기기 키를 다시 확인하세요.',409);
  need(!checkDisk(root).low,'디스크 여유 공간이 부족해요.',507);
  const {wire}=await python({action:'render',job});
  const bytes=Buffer.from(wire,'base64');
  need(bytes.length&&bytes.length<=MAX,'전송할 원문은 36MB까지예요.',413);
  // Ensure our own renderer is inside the receiving parser's bounded profile.
  if(!job.attachments.length&&job.body.length>49000){
   try{await parse(bytes,job.to)}catch{need(false,'메일 원문이 길어요. 본문을 줄여 주세요.',413)}
  }
  const payload=storage.encode('out',job.id,job.from,JSON.stringify({wire,pin,mine:entry.me.pin}));
  const now=Date.now();
  const result=await run(`INSERT OR IGNORE INTO outgoing(id,owner,address,payload,state,created,updated,lane,peer_link,detail)
    SELECT ?,?,?,?,'queued',?,?,'peer',?,'다음 기기 연결 때 전달'
    WHERE EXISTS(SELECT 1 FROM peer_links WHERE id=? AND contact=?)
    AND (SELECT count(*) FROM outgoing WHERE owner=? AND created>?)<50
    AND (SELECT count(*) FROM outgoing WHERE owner=? AND created>?)<5`,
    job.id,owner,job.from,payload,now,now,id,id,entry.contact,owner,now-86400000,owner,now-60000);
  need(result.meta.changes,'발송 한도 또는 등록한 상대를 확인하세요.',409);
  return {id:job.id,state:'queued'};
 }
 async function link(id){
  const {local,me,peer}=await get(id),{remote,pin}=peer;
  const incomingId=job=>sha(JSON.stringify(['peer1',local,remote,pin,job]));
  return {me,peer,local,remote,pin,
   async next(){
    const row=await first("SELECT id,payload FROM outgoing WHERE owner=? AND lane='peer' AND peer_link=? AND state='queued' ORDER BY created,id LIMIT 1",owner,id);
    if(!row)return null;
    const data=JSON.parse(storage.decode('out',row.id,local,row.payload));
    need(data.pin===pin&&data.mine===me.pin);
    const offered=await run("UPDATE outgoing SET tries=tries+1 WHERE id=? AND owner=? AND lane='peer' AND peer_link=? AND state='queued'",row.id,owner,id);
    need(offered.meta.changes);
    return {id:row.id,wire:Buffer.from(data.wire,'base64')};
   },
   async delivered(job){
    const r=await run("UPDATE outgoing SET state='accepted',payload=NULL,detail='지정한 상대 기기 저장 확인',updated=? WHERE id=? AND owner=? AND lane='peer' AND peer_link=? AND state='queued'",Date.now(),job,owner,id);
    need(r.meta.changes);
   },
   async seen(job,digest){
    const row=await first('SELECT digest FROM peer_seen WHERE id=?',incomingId(job));
    if(row)need(row.digest===digest,'같은 편지 번호에 다른 원문이 도착했어요.',409);
    return !!row;
   },
   async store(job,digest,wire,active){
    need(!checkDisk(root).low&&sha(wire)===digest);
    const m=await decodeLetter(local,remote,job,wire);
    const mid=incomingId(job);
    m.id=mid;m.peerPin=pin;
    const payload=storage.encode('in',mid,local,JSON.stringify(m));
    active();
    db.commitPeer(mid,digest,local,payload);
   }
  };
 }
 return {pair,remove,cancel,list,link,card,enqueue};
}
