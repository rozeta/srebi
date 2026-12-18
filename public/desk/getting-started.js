// Derive next steps from authenticated state only. Never select a route.
export function nextStep(me){
 if(!me?.localDirect||me.travel||me.offline)return null;
 if(!me.domains?.length)return me.challenges?.length
  ?['domains','TXT 확인하기','기존 MX와 SPF를 유지하세요. 발급받은 TXT 한 건을 공개 DNS에 추가한 뒤 소유권을 확인하세요.']
  :['domains','내 도메인 연결','보조 도메인으로 시작하세요. TXT 확인값을 발급해도 메일 수신처는 바뀌지 않아요.'];
 if(!me.addresses?.length)return ['addresses','메일 주소 만들기','소유권을 확인한 도메인에서 이 기기에 사용할 이름을 정하세요.'];
 if(!me.cloud?.enabled&&!me.bridgeReady&&!me.smtpOnly)return ['paths','수신 방식 살펴보기','내부 왕복부터 시험하세요. 꺼진 동안 받을 때는 설치 폴더의 selfhost/cloud/README.md에서 수신 설정을 확인하세요.'];
 if(!me.manualSenders?.length&&!me.directDomains?.length&&!me.bridgeReady)return ['direct','발신 설정 살펴보기','직접 발송이 허용된 회선인지 확인하세요. DKIM만 사용하면 DNS 편집 토큰이 필요 없어요.'];
 return ['settings','보안과 복구 확인','메일함 백업과 복구 사본을 점검하세요. 상대 서버 접수와 실제 도착은 따로 확인해야 해요.'];
}
