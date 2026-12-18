import {proof} from './device.js';
const button=document.querySelector('button'),status=document.querySelector('[role=status]');
button.onclick=async event=>{
 if(!event.isTrusted)return;
 button.disabled=true;
 try{
  const path='/api/v1/state';
  const res=await fetch(path,{headers:await proof('GET',path),cache:'no-store',redirect:'error'});
  if(!res.ok||!(await res.json()).paired)throw Error();
  status.textContent='등록했어요. 터미널에서 이동 기기 카드와 지문을 확인한 뒤 이 창을 닫으세요.';
 }catch{status.textContent='등록하지 못했어요. 터미널에서 등록 시간과 카드 생성 상태를 확인하세요.'}
};
