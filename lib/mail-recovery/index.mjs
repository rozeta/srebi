// No storage, network, provider or Srebi dependencies. One immutable remote
// object per call. The caller serializes attempts and owns durable receipts.
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const key=x=>typeof x==='string'&&x.length>0&&x.length<=1024&&!/[\x00-\x1f\x7f]/.test(x);
function snapshot(value){
 if(!value)return null;
 const {remote,id,proof,original,acked,cleared}=value;
 if(!key(remote)||!key(id)||typeof original!=='boolean'||typeof acked!=='boolean'||typeof cleared!=='boolean')return null;
 return Object.freeze({remote,id,proof,original,acked,cleared});
}
export async function finalize({read,verify,verifyOriginal,remove,commit}){
 if(typeof read!=='function'||typeof remove!=='function'||typeof commit!=='function')throw TypeError('missing adapter');
 const item=snapshot(await read());
 if(!item||!item.acked)return 'waiting';
 if(item.cleared)return 'done';
 if(!digest(item.proof)||typeof verify!=='function'||(await verify(item))!==true)return 'unverified';
 if(item.original&&(typeof verifyOriginal!=='function'||(await verifyOriginal(item))!==true))return 'unverified';
 // A changed acknowledgement, proof, key or archive requirement invalidates
 // this verification. Do not hold a DB transaction across network I/O.
 const check=snapshot(await read());
 if(!check||Object.keys(item).some(k=>check[k]!==item[k]))return 'changed';
 if(await remove(item)!==true)return 'pending';
 if(await commit(item)!==true)return 'pending';
 return 'cleared';
}
