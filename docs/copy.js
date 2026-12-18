const button=document.getElementById('copy');
if(navigator.clipboard?.writeText){
 button.hidden=false;
 button.addEventListener('click',async()=>{
  const prompt=document.getElementById('prompt');
  const result=document.getElementById('result');
  try{
   await navigator.clipboard.writeText(prompt.innerText);
   result.textContent=button.dataset.done;
  }catch{
   const selection=window.getSelection();
   selection.selectAllChildren(prompt);
   result.textContent=button.dataset.error;
  }
 });
}
