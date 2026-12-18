// View state is separate from immutable messages, delivery receipts and AI results.
// The same physical keys can report Hangul jamo or "Process" on macOS.
// Call this only outside text entry controls.
export function shortcutKey({key,code,shiftKey}){
 if(code==='Slash'&&(!key||key==='Process'||key==='Unidentified'))return shiftKey?'?':'/';
 if(/^Key[CJKPX]$/.test(code)&&(!/^[a-z]$/i.test(key)||key==='Process'))return code.slice(-1).toLowerCase();
 return key.toLowerCase();
}
export function marksFrom(data={}){
 return {read:new Set(data.read),starred:new Set(data.starred),blocked:new Set(data.blocked),
  archived:new Set(data.archived),snoozed:new Map(data.snoozed)};
}
export const markData=state=>Object.fromEntries(Object.entries(state).map(([k,v])=>[k,[...v]]));
export function applyChanges(state,changes){
 const undo=[];
 for(const {field,id,value,expected} of changes){
  const timed=field==='snoozed';
  if(!['read','starred','archived','snoozed'].includes(field)||typeof id!=='string'||!/^[a-zA-Z0-9_-]{1,128}$/.test(id)||
   (timed?(!Number.isSafeInteger(value)||value<0||value>8640000000000000):typeof value!=='boolean'))throw Error('잘못된 표시예요.');
  const group=state[field],previous=timed?group.get(id)||0:group.has(id);
  if(expected!==undefined&&expected!==previous)throw Error('다른 창에서 바뀐 표시가 있어요. 목록을 다시 확인하세요.');
  if(previous===value)continue;
  undo.push({field,id,value:previous,expected:value});
  if(!value)group.delete(id);
  else if(timed)group.set(id,value);
  else group.add(id);
 }
 return undo.reverse();
}
export const isUnread=(m,flags)=>m.folder==='inbox'&&!flags.read?.has(m.id);
export function inFolder(m,folder,flags,now=Date.now()){
 if(m.folder==='quarantine')return folder==='quarantine';
 if(folder==='all')return true;
 if(folder==='starred')return !!flags.starred?.has(m.id);
 if(folder==='files')return !!m.attachments?.length;
 if(m.folder!=='inbox')return m.folder===folder;
 const snoozed=flags.snoozed?.get(m.id)>now,archived=flags.archived?.has(m.id);
 return folder==='snoozed'?snoozed:folder==='archived'?!!archived&&!snoozed:folder==='inbox'&&!archived&&!snoozed;
}
const normalize=v=>String(v??'').normalize().toLowerCase();
const fields=['from','to','subject','filename','after','before'];
export function tokens(query){
 // Non-recursive scanner. Literal unmatched quotes are allowed while typing.
 const parts=[];let token='',quoted=false;
 for(const char of query.trim()){
  if(char==='"')quoted=!quoted;
  else if(!quoted&&/\s/.test(char)){if(token)parts.push(token);token=''}
  else token+=char;
 }
 if(token)parts.push(token);
 return parts.map(word=>{
  const i=word.indexOf(':'),key=normalize(word.slice(0,i)),value=word.slice(i+1);
  if(i>0&&value&&(fields.includes(key)||key==='has'&&value==='attachment'||key==='is'&&['read','unread','starred'].includes(value)))return [key,value];
  return ['',word];
 });
}
export const term=(key,value)=>(key?key+':':'')+(/\s/.test(value)?'"'+value+'"':value);
export function searchParts(query){
 const result={text:[]};
 for(const [key,val] of tokens(query)){
  if(fields.includes(key)&&!result[key])result[key]=val;
  else result.text.push(term(key,val));
 }
 return {...result,text:result.text.join(' ')};
}
export const fileTypes={pdf:'PDF',docx:'Word',xlsx:'Excel',image:'이미지',txt:'텍스트'};
export function fileMatches(a,kind){
 return !kind||(kind==='image'?/\.(jpg|jpeg|png)$/i.test(a.name):normalize(a.name).endsWith('.'+kind));
}
export function compileSearch(query,flags,filter){
 const filters=new Set(Array.isArray(filter)?filter:[filter]);
 const fileType=Array.from(filters).find(key=>Object.hasOwn(fileTypes,key));
 const terms=tokens(query),fullText=terms.some(([key])=>!key);
 const rules=terms.map(([key,val])=>{
  const v=normalize(val);
  if(key==='has')return m=>!!m.attachments?.length;
  if(key==='is')return m=>v==='starred'?flags.starred?.has(m.id):v==='unread'?isUnread(m,flags):m.folder==='inbox'&&!isUnread(m,flags);
  if(key==='after'||key==='before'){
   const time=/^\d{4}-\d\d-\d\d$/.test(val)?Date.parse(val+'T00:00:00'):NaN;
   return m=>key==='after'?m.created>=time:m.created<time;
  }
  return (m,values)=>(key?values[key]:values.all).some(str=>str.includes(v));
 });
 return m=>{
  if(filters.has('unread')&&!isUnread(m,flags)||filters.has('files')&&!m.attachments?.length||
   filters.has('starred')&&(m.hiddenContent||!flags.starred?.has(m.id)))return false;
  if(fileType&&!m.attachments?.some(a=>fileMatches(a,fileType)))return false;
  if(!rules.length)return true;
  if(m.hiddenContent)return false;
  const values={from:[normalize(m.from)],to:[normalize(m.to),normalize(m.deliveredTo)],
   subject:[normalize(m.subject)],filename:(m.attachments||[]).filter(a=>fileMatches(a,fileType)).map(a=>normalize(a.name))};
  if(fullText)values.all=[...Object.values(values).flat(),normalize(m.body)];
  return rules.every(rule=>rule(m,values));
 };
}
export function demoMailbox(now=Date.now()){
 const examples=[
  ['한서윤','seoyun','겨울 전시 초대장, 최종 시안 보내요','창가에 비치는 오후 빛을 담은 버전으로 정리했어요.\n\n안녕하세요, 윤하 님.\n두 번째 표지의 푸른색을 조금 더 깊게 하고 뒷면의 지도는 한눈에 보이게 키웠어요. 금요일 오전까지 의견을 주시면 인쇄소에 넘길게요.\n\n늘 고맙습니다.\n서윤 드림','겨울 전시 초대장.pdf',8],
  ['윤지호','jiho','금요일 촬영 일정 확인 부탁드려요','오전 10시에 서촌 작업실에서 만날까요? 따뜻한 차와 간단한 간식도 준비할게요.\n\n자연광이 가장 좋은 시간이라 첫 장면부터 촬영할 예정입니다.',null,42],
  ['스튜디오 모래','studio','12월 프로젝트 정산 내역','이번 달 작업 내역과 제작비를 정리해 보내드립니다. 비용 항목별로 시트를 나누었어요.','12월 제작비.xlsx',105],
  ['서가 편집부','books','책장 너머의 풍경을 기록하는 사람들','이번 주에는 오래된 책방을 새로 단장한 부부를 만났어요. 고요한 오후의 인터뷰를 전합니다.',null,225],
  ['오유진','yujin','브랜드 워크숍 회의록 공유','지난 회의에서 정리한 내용과 다음 주에 함께 결정할 사항입니다. 빠진 내용이 있으면 알려 주세요.','워크숍 회의록.docx',370],
  ['김하늘','haneul','주말 산책과 필름 사진','지난번에 찍은 필름을 드디어 현상했어요. 함께 걷던 강변에 벌써 첫눈이 내렸다고 하네요.',null,1450],
  ['이정원','garden','작업실 식물 관리 안내','겨울 동안에는 물 주는 간격을 조금 늘려주세요. 햇빛이 잘 드는 곳에 놓아두면 좋아요.',null,1670],
  ['한서윤','seoyun','겨울 전시 포스터 문구','지난번 고른 짧은 문구가 가장 잘 어울려요. 다음 시안에 반영할게요.',null,3100],
  ['윤지호','jiho','촬영 장비 목록','대여할 장비 목록을 정리했어요. 금요일에 만나요.',null,4800]
 ];
 const records=examples.map(([name,email,subject,body,file,min],i)=>({id:'sample-'+i,from:name+' <'+email+'@studio.example>',to:'yunha@paper.example',subject,body,folder:'inbox',created:now-min*60000,attachments:file?[{name:file}]:[]}));
 return {records,flags:marksFrom({read:records.slice(3).map(m=>m.id),starred:['sample-0','sample-4'],archived:['sample-8']})};
}
