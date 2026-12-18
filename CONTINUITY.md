# Srebi 0.9 수신 점검과 편지 이동

**범위**　개인 컴퓨터 한 대에서 사용하는 시험판이다. 다음 기능은 소스와 설치본에 포함된다. 기존 Cloudflare Worker, 메일 라우팅 규칙, 회선 정책을 업데이트하지 않는다. 주 사서함으로 전환하기 전에는 별도 시험 환경에서 설치, 저장, 복구, 외부 수신과 장기 발송을 각각 확인해야 한다.

## 1. 먼저 장애를 재현한다

앱에서 **메일 점검 → 장애 6가지 시험**을 누르거나 소스 폴더에서 `npm run continuity`를 실행한다. 명령은 성공 시 JSON의 `ok`가 참이고 종료 상태는 0이다. `npm test`에는 세부 회귀 시험도 들어 있다. 임시 키, 임시 SQLite, 합성 주소와 메시지를 만든다. 내장 Worker, 복호화, MIME 해석, 검사와 수집기 코드를 실행하고 외부 저장소와 시간, 디스크 상태, 브라우저 저장 확인은 모의한다. 정상 종료 시 임시 공간을 정리한다.

| 재현할 일 | 정상 결과 |
|---|---|
| PC의 여유 공간이 부족하다 | 원격 두 건을 지우지 않고 대기한다 |
| 같은 편지가 두 번 들어온다 | 두 수신 시도와 한 통의 저장 결과를 구분한다 |
| 기기 저장 확인 직전에 수집기가 재시작한다 | 암호화한 원본을 다시 열어 합성 원문과 대조한다. 확인 전 원격 삭제는 없다 |
| 첫 원격 삭제 요청이 실패한다 | 확인된 로컬 결과를 유지한다 |
| 원격 저장소가 복구된다 | 다음 수집에서 정리를 다시 시도한다. 메일을 다시 만들지 않는다 |
| PC가 세 번째 편지를 보기 전에 8일이 지난다 | 시도 기록만 남은 한 건을 기한 경과로 분류한다 |

이 시험은 실제 전원 차단이나 클라우드 사업자의 장애를 재현하지 않는다. 실제 SMTP 수락과 받은편지함 배치, 답장 수신도 측정하지 않는다. 실제 브라우저와 복구 사본은 **기기에서 확인**으로 따로 비교한다.

## 2. 비어 있는 메일함의 의미를 구분한다

[일반 수신 모드](selfhost/cloud/README.md)는 기존 기본 주소 하나에서 여러 발신자의 메일을 받는다. 새 모드의 암호문은 최대 30일 보관한다. 이전 메일과 별칭은 7일을 유지한다. `npm run cloud:proof`는 모드 전환, 8일 뒤 수집, 인증 실패 격리, 저장 후 변조에 따른 삭제 중지, 기존 모드 복귀를 임시 데이터로 확인한다. 실제 라우팅과 메일 수락은 별도로 검증해야 한다.

기본 Cloudflare 시험 수신은 지정한 발신 주소를 대상으로 한다. 원문은 Cloudflare가 처음에 처리한다. 수신 Worker는 기기 공개키로 보호한 편지를 KV에 최대 7일간 두고, 앱은 로컬 사서함과 기기 복구 사본을 저장한 뒤 조기 삭제를 요청한다. 이 처리에는 발신자부터 수신자까지의 종단 간 암호화가 적용되지 않는다.

**선택형 시도 기록**은 비어 있는 편지함에서 한 단계 더 확인할 수 있게 해 준다. Worker가 먼저 시간·무작위 패킷 식별자와 해당 사서함에 묶인 HMAC 인증값을 별도 KV 키로 쓴다. 다음으로 암호화된 원문을 쓴다. 원문이 사라져도 시도 기록은 최대 30일간 남는다. 보낸 사람, 주소 문자열, 제목, 본문과 첨부는 기록에 넣지 않는다. 시간대, 건수, 기본 주소와 별칭의 구분 및 패킷 간 연결은 드러날 수 있다.

| 화면에서 본 내용 | 해석과 다음 행동 |
|---|---|
| 시도 기록만 보임 | 두 저장이 모두 성공했는지 알 수 없다. 목록 전파를 기다리고 이후에도 남으면 수신 상태와 할당량을 확인한다 |
| 원문 확인 후 저장 대기 | 기기에서 복호화했으나 해석·검사·저장 과정이 아직 완료되지 않았다. 공간과 앱 오류를 확인한다 |
| 기기 대기열에 도착 | 기기에 사본이 있어도 브라우저 저장 확인이 남았다. 잠금을 풀고 동기화한다 |
| 기한 경과 | 원문을 쓰지 못했거나 수집하지 못했을 가능성이 있다. 시각을 기준으로 발신자에게 확인한다. 이 표시만으로 분실을 확정할 수 없다 |
| 로컬 저장 확인 | 기기 저장 확인이 기록됐다. 현재도 읽을 수 있는지 복구 사본을 대조한다 |
| 원격 삭제 요청 완료 | 삭제 응답 또는 원격에 이미 없다는 응답을 받았다. 사업자의 모든 복제본 삭제를 증명하지 않는다 |

기기와 Worker 시계의 차이와 전파 지연을 고려해 최초 5분은 확인 중으로, 예상 기한 후 5분부터 경과로 분류한다. 하루 이내 남은 건을 표시한다. 앱이 꺼져 있는 동안에는 알림을 보내지 않는다. 목록에 새 항목이 늦게 나타날 수 있으며, 최근 30일을 표시한다. 기기에서 확인한 일반 수신 미완료 기록은 만료 후 최대 7일 더 표시한다. PC가 원격 기록을 보기 전에 두 키 모두 없어졌거나 Worker에 도달하지 않은 메일은 알 수 없다. 키를 잃어버리거나 관리자 권한이 탈취되면 보호 수준도 달라진다. 기록은 같은 사업자의 같은 KV 공간에 있으며 독립적인 외부 증인은 없다. 동일한 송달 원문과 로컬 주소에 대해 로컬 편지는 한 통으로 합쳐진다. 시도 수와 서로 다른 편지 수가 다를 수 있다.

**도입 조건**　기본값은 꺼짐이다. 새 시험 환경에서만 기존 `setup-cloud` 계획과 승인된 적용 양쪽에 `SREBI_RECEIPT_DAYS=30`을 동일하게 지정한다. 계획에는 보관 기간, 메시지당 쓰기 2회와 변경된 검토 코드가 표시된다. Worker 환경의 `RECEIPT_DAYS`는 배포 시 문자열 `30`으로 설정된다. 기존 설치에는 강제 적용하지 않는다. 이전 수집기는 새 기록 형식을 모를 수 있어 수집기부터 갱신해야 한다. 기존 설치의 자동 원격 업그레이드는 지원하지 않는다. 30일 메타데이터 처리와 비용에 동의하는 운영자만 별도로 배포한다.

추가 KV 쓰기와 키가 한 통에 하나씩 생기며, 기록 수에 따라 목록 페이지 수도 늘어난다. 추가 기록을 쓰지 못하면 Worker는 원문을 쓰기 전에 실패한다. 시도 기록이 성공하고 다음 쓰기가 실패해도 시도는 남는다. 반송 또는 재전송 여부는 사업자 동작에 달려 있다. [Workers KV 한도](https://developers.cloudflare.com/kv/platform/limits/)와 [키 쓰기](https://developers.cloudflare.com/kv/api/write-key-value-pairs/), [목록 조회](https://developers.cloudflare.com/api/resources/kv/subresources/namespaces/subresources/keys/methods/list/), [변경 전파 특성](https://developers.cloudflare.com/kv/concepts/how-kv-works/)을 검토한다.

## 3. 원본 보관과 기기 대조

- **메일 점검 → 원본 보관**은 로컬 Cloudflare 수신기가 설정된 프로필에만 나타난다. 기본값은 꺼짐이며 켜면 초기 한도는 128 MiB이다. 상한은 10,000통과 사용자가 지정한 공간 중 먼저 도달하는 쪽이다. 일반 복구 사본과 별도의 공간이고 SQLite 자체의 오버헤드는 더 든다.
- 활성화한 뒤 새로 수집해 검사에 통과한 편지만 대상으로 한다. 원본은 Worker가 건넨 MIME 바이트다. 로컬 사서함과 원문을 묶은 식별자를 계산하고 기기 키로 암호화한다. 원본과 수신 대기열을 같은 트랜잭션에 저장한다. 원본을 보관한 건은 원격 삭제 직전에도 복호화하고 식별자를 다시 계산한다. 실패하면 원격 조기 삭제를 요청하지 않는다. 원격의 7일 자동 만료는 멈출 수 없다.
- 한도가 모자라면 원본 보관을 요청한 편지의 수집을 미룬다. 기한 전에 한도를 늘리거나 보관을 끈다. 끈 뒤 다시 처리하는 분량은 별도 원본 없이 수집될 수 있다. 기존 원본은 유지되며 자동 정리하지 않는다. 일반 편지 백업에 원본 DB는 포함되지 않는다. 같은 디스크의 원본은 별도 장치 백업을 대신할 수 없다.
- **기기에서 확인**은 로컬 수신 대기열에 저장 확인이 남은 최근 250통까지 대상으로 한다. 브라우저가 주소·시각·제목·본문·첨부 이름과 데이터 등을 정해진 순서로 SHA-256 요약한다. 기기에서 별도 복구 사본을 복호화해 대조한다. 원본 저장 표시가 있으면 원본도 확인한다. 읽음, 별표, 보관 같은 화면 상태는 비교하지 않는다. 복구 사본이 없거나 다르면 현재 프로필과 기기 키를 보존하고 기존 백업을 검토한다. 자동 덮어쓰기는 없다.
- 한 통은 읽기 화면에서 **원본 EML**, 여러 통은 목록에서 선택해 **Maildir ZIP 저장**을 사용한다. 최대 50통, 암호화된 원본 합계 48 MiB다. ZIP에는 `Maildir/tmp`, `cur`, `new` 구조와 독립된 원본 파일을 담는다. 실시간 동기화나 읽음 표시 이관은 지원하지 않는다. 자동으로 기존 앱의 프로필에 쓰지 않는다. 내보낸 파일은 평문이며 원래 HTML과 링크가 포함될 수 있다. 외부 앱의 원격 콘텐츠 차단을 유지하고 안전한 폴더에 보관한다.
- **이전 메일 찾기**는 사용자 선택 파일을 로컬 서명 요청으로 메모리에서 읽는다. 단일 EML과 흔한 날짜 형식의 From 구분자를 사용하는 MBOX 일부를 지원한다. 파일 합계 24 MiB, 최대 50개, 2,000통, 한 통의 텍스트 10만 자와 파일명 20개까지다. 각 파일은 헤더 등을 포함한 별도 처리 예산으로 더 일찍 잘릴 수 있다. 합계 본문 200만 자까지 검색한다. HTML과 첨부 원본은 반환하지 않는다. 결과는 임시 열람용이며 이동하거나 목록을 비우면 버린다. 인증·답장·AI 도구에 사용하지 않는다.

## 4. 구현을 바꾼 연구와 선례

| 근거 | 제품 결정 | 남은 한계 |
|---|---|---|
| [Saltzer, Reed, Clark의 종단 검증 연구](https://cyber.harvard.edu/msdoj/endtoend.pdf) | 전송 중 성공 응답과 도착지 사본 검사를 분리했다 | 양쪽이 함께 손상되거나 동일한 잘못된 데이터에서 출발하는 경우까지 증명할 수 없다 |
| [Bairavasundaram 외, FAST 2008](https://www.usenix.org/conference/fast-08/analysis-data-corruption-storage-stack) | 저장 후에도 실제 바이트와 식별자를 다시 확인한다 | 장치 고장률을 추정하는 도구는 없다 |
| [Mohan 외, OSDI 2018](https://www.usenix.org/conference/osdi18/presentation/mohan) | 기록·재시작·정리 경계를 잘게 나눠 짧은 장애 시험을 만들었다 | 파일시스템 자체에 강제 전원 손실을 주는 실험은 하지 않았다 |
| [Whittaker 외, CHI 2011](https://research.ibm.com/publications/am-i-wasting-my-time-organizing-email-a-study-of-email-refinding) | 검색과 대화 재탐색에 집중했다. [RFC 5322](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)의 Message-ID와 In-Reply-To가 일치하고 같은 두 주소일 때만 연결한다 | 다자간 대화, 식별자가 불명확하거나 생략된 답장은 일부 끊긴다 |
| [Hu와 Wang, USENIX Security 2018](https://www.usenix.org/conference/usenixsecurity18/presentation/hu) | 발신 도메인 확인과 사용자 신원·본문 안전을 구분했다. 확인하지 않은 기록과 격리 메일은 대화에 넣지 않는다 | 실제 환경에서의 탐지 정확도를 측정하지 않았다 |
| [Gmail의 취소 시간](https://support.google.com/mail/answer/2819488?hl=en)과 [원문 저장](https://support.google.com/mail/answer/9261412?hl=en) | 대기 시간 중에는 초안만 남긴다. 첨부 누락·처음 쓰는 수신처·중복 가능성을 안내한다 | 발송 대기열 접수 후 회수할 수 없다. 경고는 휴리스틱이다 |
| [Maildir 형식](https://www.courier-mta.org/maildir.html), [Thunderbird의 차이](https://support.mozilla.org/en-US/kb/maildir-thunderbird), [RFC 4155](https://datatracker.ietf.org/doc/html/rfc4155) | EML과 Maildir 파일 이동, 임시 MBOX 검색을 제공한다 | 모든 사서함 변형과 호환되지는 않는다 |
| [cf-email-inbox](https://github.com/ulliiiiiiiii/cf-email-inbox)와 [Mailbridge의 장애 복구 논의](https://github.com/imrasalghul/mailbridge/issues/21) | 기존 수집과 암호화에 시도 기록, 대조, 재현 실험을 연결했다 | 최초 발명이나 무손실을 주장할 근거는 없다 |

연구에서 가져온 것은 설계와 시험 방법이다. 각 논문의 실험 결과가 Srebi의 성능이나 안전성을 입증하지 않는다. 경쟁 제품의 소스와 실제 사용자 메일은 시험 데이터로 쓰지 않는다.

## 0.17 • Recovery adapter

The collector now uses [mail-recovery](lib/mail-recovery/README.md). A missing legacy proof, verifier, acknowledgement or required original holds cleanup. A persisted cleanup intent survives a lost response. On later polls the app can recheck up to eight outstanding immutable keys even if listing no longer shows them. It repeats the authenticated local checks before asking for idempotent removal. Absence from a listing never marks a receipt cleared. An upstream confirmation reports deletion or absence, never secure erasure or guaranteed preservation. Provider expiry still applies. Use the paired installation and keep an independent encrypted backup before an upgrade.
