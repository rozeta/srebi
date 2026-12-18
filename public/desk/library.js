const normalize=s=>String(s||'').normalize('NFKC').toLowerCase();
export function libraryHits(items,search){
 const words=normalize(search).trim().split(/\s+/).filter(Boolean);
 return items.filter(m=>{
  if(!words.length)return true;
  const value=normalize([m.from,m.to,m.subject,m.date,m.body,...m.files].join('\n'));
  return words.every(word=>value.includes(word));
 });
}
function base64(bytes){
 if(bytes.toBase64)return bytes.toBase64();
 let value='';
 for(let i=0;i<bytes.length;i+=3*8192)value+=btoa(String.fromCharCode(...bytes.subarray(i,i+3*8192)));
 return value;
}
export function library({api,esc,icon,ready}){
 let generation=0,list=[],status='',phrase='',count=50;
 function clear(){generation++;list=[];status='';phrase='';count=50}
 function panel(){
  return `<div class="titleBar"><div><h1>이전 메일 찾기</h1><p>다른 앱에서 저장한 편지를 이 기기에서만 잠시 열어요.</p></div></div>
   <section class="box libraryBox"><div class="actions">
    <label class="btn">${icon('tray')}파일 선택<input hidden type="file" id="libraryInput" multiple accept=".eml,.mbox,.mbx"></label>
    <button class="quiet" data-act="libraryClear">목록 비우기</button>
   </div><p class="hint">EML · MBOX 파일 합계 24 MiB, 최대 50개 파일과 2,000통까지 읽어요. 새 선택은 이전 목록을 대체해요. 제목·주소·텍스트·첨부 이름만 검색해요. HTML과 첨부 내용은 열지 않아요.</p>
   <p class="hint">발신자는 인증되지 않았어요. 화면을 벗어나면 목록이 사라져요. 받은편지함과 AI에 추가하지 않아요.</p>
   <div id="libraryStatus" role="status">${esc(status)}</div></section>
   <section id="libraryView" ${list.length?'':'hidden'}>
    <input id="librarySearch" type="search" maxlength="250" aria-label="이전 메일 검색" value="${esc(phrase)}" placeholder="제목, 주소, 본문, 첨부 이름 검색">
    <div id="libraryRows">${rows()}</div></section>`;
 }
 function rows(){
  const hits=libraryHits(list,phrase);
  return `<p class="hint">검색 결과 ${hits.length}통</p>`+hits.slice(0,count).map(m=>
   `<details class="libraryLetter"><summary><strong dir="auto">${esc(m.subject||'(제목 없음)')}</strong>
   <span><bdi>${esc(m.from)}</bdi>　${esc(m.date)}</span></summary>
   <p class="hint">받는 사람　<bdi>${esc(m.to)}</bdi></p>
   ${m.files.length?'<p class="hint">첨부 이름　'+m.files.map(n=>'<bdi>'+esc(n)+'</bdi>').join(', ')+'</p>':''}
   <div dir="auto" class="mailBody">${esc(m.body||'읽을 수 있는 일반 텍스트가 없어요.')}</div>
   ${m.truncated?'<p class="hint">본문 또는 첨부 목록 일부 생략</p>':''}</details>`).join('')+
   (hits.length>count?'<button class="quiet" data-act="libraryMore">50통 더 보기</button>':'');
 }
 function search(value){
  if(value===undefined)count+=50;else{count=50;phrase=value}
  const out=document.getElementById('libraryRows');
  if(out&&ready())out.innerHTML=rows();
 }
 async function load(files){
  if(!files.length||!ready())return;
  if(files.length>50||files.reduce((n,f)=>n+f.size,0)>24*1048576||files.some(f=>!/\.(eml|mbox|mbx)$/i.test(f.name)))
   throw Error('EML과 MBOX 파일을 합계 24 MiB, 50개 이하로 선택하세요.');
  clear();
  const id=generation,output=document.getElementById('libraryStatus');
  document.getElementById('libraryView').hidden=true;
  document.getElementById('libraryRows').replaceChildren();
  document.getElementById('librarySearch').value='';
  const hashes=new Set();
  let skipped=0,dupes=0,partial=0,budget=2000000;
  const active=()=>id===generation&&ready()&&output.isConnected;
  for(const [i,file] of files.entries()){
   if(!active())return;
   output.textContent=`${i+1} / ${files.length}개 파일 읽는 중…`;
   try{
    const data=base64(new Uint8Array(await file.arrayBuffer()));
    if(!active())return;
    const r=await api('local/library',{data});
    if(!active())return;
    skipped+=r.skipped;partial+=+r.partial;
    for(const item of r.items){
     if(hashes.has(item.hash)){dupes++;continue}
     if(list.length>=2000||budget<item.body.length){partial++;break}
     budget-=item.body.length;hashes.add(item.hash);list.push(item);
    }
   }catch{skipped++}
  }
  if(!active())return;
  status=`${list.length}통 열림 · 중복 ${dupes}건 · 읽기 실패 ${skipped}건${partial?' · 읽기 한도로 일부 생략':''}`;
  output.textContent=status;
  document.getElementById('libraryView').hidden=!list.length;search('');
 }
 return {load,clear,panel,search};
}
