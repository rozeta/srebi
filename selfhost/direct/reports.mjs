// A DSN is attacker-controlled, even when the identifiers match. Hints can
// inform a human. They never change acceptance, routing, retry or trust.
const lifetime=30*86400000;
const correlation=(box,envelope,to,id)=>box.fileId(JSON.stringify(['dsn-v1',envelope,to,id]));
export async function remember({box,exec,row,envelope,to,now}){
 const domain=row.address.split('@')[1];
 const key=correlation(box,envelope,to,'<'+row.id+'@'+domain+'>');
 await exec('DELETE FROM manual_reports WHERE expires<=?',now);
 await exec('INSERT INTO manual_reports(id,match_key,expires) VALUES(?,?,?)',row.id,key,now+lifetime);
}
export function applyReport(sql,box,local,report,now){
 if(!report||!box||!['delayed','failed'].includes(report.action))return false;
 const {action,code,envelope,to,id}=report;
 if(![envelope,to,id,code].every(s=>typeof s==='string'&&s.length<=320)||!(/^[45]\.\d{1,3}\.\d{1,3}$/.test(code))||
    !envelope.match(/\+srb[a-f0-9]{32}@/)||envelope.replace(/\+srb[a-f0-9]{32}@/,'@')!==local||
    (action==='delayed')!==(code[0]==='4'))return false;
 const key=correlation(box,envelope,to,id);
 const result=sql.prepare("UPDATE manual_reports SET action=?,code=? WHERE match_key=? AND expires>? AND (action IS NULL OR (action='delayed' AND ?='failed')) AND id IN (SELECT id FROM outgoing WHERE owner='local-operator' AND address=? AND lane='manual' AND state IN ('processing','accepted','uncertain'))")
  .run(action,code,key,now,action,local);
 return result.changes===1;
}
export async function notices(rows,owner,now){
 return rows("SELECT r.id,r.action,r.code FROM manual_reports r JOIN outgoing o ON o.id=r.id WHERE o.owner=? AND o.lane='manual' AND o.state IN ('accepted','uncertain') AND r.expires>? AND r.action IN ('delayed','failed') ORDER BY o.created DESC LIMIT 200",owner,now);
}
