const $=id=>document.getElementById(id);
let generation=0;
function lock(){
 generation++;$('list').replaceChildren();$('prefs').onclick=null;$('filter').oninput=null;
 $('summary').textContent='';$('notice').textContent='';$('results').hidden=true;$('unlock').disabled=false;
 for(const k of ['code','codeFile','archive','filter'])$(k).value='';
}
function save(name,data){
 const a=document.createElement('a'),u=URL.createObjectURL(new Blob([data],{type:'application/octet-stream'}));
 a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),15000);
}
$('close').onclick=lock;window.addEventListener('pagehide',lock);
$('unlock').onclick=async()=>{
 const blob=$('archive').files[0],file=$('codeFile').files[0],manual=$('code').value;
 lock();const run=generation;$('unlock').disabled=true;$('notice').textContent='백업 전체를 검증하고 있어요…';
 try{
  if(!blob||file?.size>256||!!file===!!manual||!crypto.subtle)throw Error();
  const key=file?await file.text():manual;
  const entries=[];
  const result=await readBackup(blob,key,(m,index)=>{
   if(run!==generation)throw Error();
   entries.push({subject:m.subject||'(제목 없음)',from:m.from||'',created:m.created,index});
  });
  if(run!==generation)return;
  $('summary').textContent=new Date(result.created).toLocaleString('ko')+' · 편지 '+result.count+'통 · 첨부 '+result.attachments+'개';
  $('prefs').onclick=()=>save('settings.json',JSON.stringify(result,null,2));
  const list=$('list');
  for(const e of entries.sort((a,b)=>b.created-a.created)){
   const d=document.createElement('details'),label=document.createElement('summary'),body=document.createElement('div');
   label.textContent=e.subject+' · '+e.from+' · '+new Date(e.created).toLocaleDateString('ko');
   d.append(label,body);list.append(d);
   let epoch=0;
   d.ontoggle=async()=>{
    const token=++epoch;body.replaceChildren();if(!d.open)return;
    body.textContent='편지를 여는 중…';
    try{
     let row;
     await readBackup(blob,key,(m,n)=>{if(run!==generation||epoch!==token)throw Error();if(n===e.index)row=m});
     if(run!==generation||epoch!==token)return;
     const p=document.createElement('pre');p.textContent='받는 사람　'+(row.to||'')+'\n\n'+row.body+'\n\n첨부 '+(row.attachments?.length||0)+'개';
     const b=document.createElement('button');b.textContent='첨부 포함 EML 저장';b.onclick=()=>save('letter-'+e.index+'.eml',toEML(row));
     body.replaceChildren(p,b);
    }catch{if(token===epoch)body.textContent='다시 열어 주세요.'}
   };
  }
  $('filter').oninput=()=>{for(const el of list.children)el.hidden=!el.firstChild.textContent.toLowerCase().includes($('filter').value.toLowerCase())};
  $('notice').textContent='전체 검증을 통과했어요.';$('results').hidden=false;
 }catch{if(run===generation)$('notice').textContent='백업 파일과 복구 코드 하나를 선택한 뒤 최신 브라우저에서 다시 시도하세요.'}
 finally{if(run===generation)$('unlock').disabled=false}
};
