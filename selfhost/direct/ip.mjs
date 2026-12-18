import {isIPv4,isIPv6,BlockList} from 'node:net';
import {networkInterfaces} from 'node:os';
const special=new BlockList();
for(const [start,n] of [['2001::',23],['2001:db8::',32],['2002::',16],['3fff::',20]]){
  special.addSubnet(start,n,'ipv6');
}
export function internet6(addr){
  return typeof addr==='string'&&!addr.includes('%')&&!addr.includes('.')&&isIPv6(addr)&&/^[23]/i.test(addr)&&!special.check(addr,'ipv6');
}
export function normalized(addr) {
  if(typeof addr!=='string'||!isIPv6(addr)||addr.includes('%'))return addr;
  return new URL('http://['+addr+']/').hostname.slice(1,-1);
}
export function reverse6(addr){
  const parts=normalized(addr).split('::'),p=s=>s?s.split(':'):[];
  const left=p(parts[0]),right=p(parts[1]);
  return [...left,...Array(8-left.length-right.length).fill('0'),...right]
    .map(s=>s.padStart(4,'0')).join('').split('').reverse().join('.')+'.ip6.arpa';
}
export function installed6() {
  return Object.values(networkInterfaces()).flat().filter(n=>!n.internal&&internet6(n.address)).map(n=>normalized(n.address));
}

const special4=new BlockList();
for(const range of ['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16',
  '172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16',
  '198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3']){
  const [ip,len]=range.split('/'); special4.addSubnet(ip,Number(len));
}
export const internet4=ip=>typeof ip==='string'&&isIPv4(ip)&&!special4.check(ip);
