# Srebi • Extended guide

처음 주소를 만드시나요? [개인 도메인 이메일 설정 가이드](https://rozeta.github.io/custom-domain-email/)에서 Gmail로 전달하는 방법과 내 컴퓨터에 저장하는 방법을 비교하세요. [이미 메일을 쓰고 있다면](https://rozeta.github.io/custom-domain-email/#existing) 현재 수신 설정을 먼저 확인하세요.

내 도메인 주소로 이 기기에서 상대 메일 서버에 직접 보냅니다. 상대방은 Gmail, 네이버, Outlook 등 기존 앱을 그대로 사용합니다. Srebi 계정과 공용 발송 서버가 필요 없습니다.

## 고정 IP 없이 앱에서 보내기

직접 SMTP가 허용된 회선에서 **메일 쓰기 → 고정 IP 없이 보내기 설정**을 한 번 선택하세요. 이미 인증한 주소와 이 기기의 DKIM 서명이 필요합니다. 보내기를 누를 때마다 현재 IPv4와 서명을 확인하고 한 번만 시도합니다. 25번 포트 차단, 공인 IP 확인 실패 또는 상대 서버의 거절이 있으면 멈춥니다. 자동 재시도는 없습니다.

기본 모드는 DNS를 수정하지 않아 SPF 경고가 남을 수 있습니다. [임시 SPF 설정과 복원](selfhost/direct/README.md)은 [별도 관리 Worker](selfhost/gate/README.md), 반송 주소 수신과 별도 동의가 필요한 실험입니다. 실제 SPF 결과는 받는 쪽에서 확인하세요.

## Cloudflare 수신과 기기 직접 발신 · 0.17

[수신 설정과 비용 안내](selfhost/cloud/README.md)에 따라 받을 때만 Cloudflare를 사용할 수 있습니다. 내 기기가 꺼져 있어도 수신 Worker가 편지를 처리하고 암호화해 임시 보관합니다. 기존 지정 발신자 시험 설정은 최대 7일, 선택형 일반 수신은 최대 30일입니다. 기존 설치의 DNS, Worker, 수신 범위를 자동으로 바꾸지 않습니다.

직접 발신은 Cloudflare 발송 서비스를 쓰지 않습니다. 회선이 직접 발송을 허용해야 합니다. 앱은 소유자 기준 최근 1분에 5통과 최근 24시간에 50통까지 발송 대기열에 넣습니다. 메일 점검에서 잔여량과 수신 상태를 확인하세요. `npm run cloud:proof`로 임시 환경에서 수신, 격리, 저장 확인, 복구 및 전환을 시험할 수 있습니다. 완전 직접 수신과 아래 연구 기능은 별도 선택지입니다.

## 집 컴퓨터 없이 송수신하기 · 0.14 연구용

[발신 서버에서 직접 가져오기](selfhost/origin/README.md)는 상대방의 메일 서버가 편지를 보관하고, 내 노트북이 접속해서 편지를 받는 방식입니다. 상대방은 보통의 SMTP 메일 앱을 사용합니다. 내 기기에는 외부 수신 포트가 필요 없고 집 서버나 제삼자 중계 계정도 두지 않습니다.

**상대편 서버가 새 기능을 지원해야 합니다.** 미리 지정한 한 서버를 대상으로 한 기기 내부 실험입니다. 기존 Gmail이나 네이버 사용자를 상대로 곧바로 사용할 수 있는 기능은 아닙니다. `npm run origin:proof` 또는 직접 송수신 → 집 컴퓨터 없이 시험에서 확인하세요. 실행 중인 기존 수신 설정을 바꾸지 않습니다.

## 카페와 테더링에서 쓰는 이동 메일함 · 0.13

내 서버가 기존 메일 서버와 직접 송수신하고, 이동 중에는 노트북이 내 서버와만 동기화합니다. 노트북의 주소가 바뀌거나 연결이 끊겨도 서버에서 새 편지와 답장을 받을 수 있습니다. 카페 와이파이에 공인 IP나 인바운드 설정이 필요하지 않습니다.

- **내 기기에서 시험**　앱의 직접 송수신 → 이동 중 연결 끊김 시험 또는 `npm run travel:proof`로 확인합니다. 임시 기기만 사용합니다.
- **실제 사용 조건**　[이동 메일함 설정](selfhost/travel/README.md)을 참고하세요. macOS·Linux 소스 설치용입니다. 본인이 운영하는 서버, 허용된 SMTP 회선과 TCP 25, 이동 노트북에서 내 서버까지 지정한 동기화 포트(HTTPS 443 또는 8443)로 직접 연결이 필요합니다. 회선 제약이 없는 기기 한 대가 계속 켜져 있어야 상시 수신할 수 있습니다.
- **한계**　[SMTP의 MX 검색](https://www.rfc-editor.org/rfc/rfc5321.html#section-5.1)과 [수신 방식](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.4.2)에 따라 외부 발신 서버가 수신 서버로 연결합니다. 도메인에 연결 가능한 수신 지점이 전혀 없으면 송신자가 [재시도](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.4.1)하다가 반송할 수 있습니다. 인터넷 접속만으로 모든 환경에서 전달을 보장할 수 없습니다.

## 고정 IP 없는 가정용 회선 실험

직접 송수신에서 **유동 IP 변경 시험**을 선택하거나 `npm run home`을 실행합니다. 기존 수신에 영향을 주지 않는 기기 내부 시험입니다. 상대방은 표준 SMTP를 사용합니다. 단독 유동 공인 IPv4에서 서버 운영과 TCP 25 양방향 연결이 허용되는 경우 [하위 도메인 준비와 실제 사용 조건](selfhost/receive/README.md)을 확인하세요.

메일 서버 이름과 발신 정책은 유지하고 A 레코드 한 개만 갱신합니다. 웹앱이 자동으로 회선을 변경하지 않습니다. 주소 재할당 뒤 예전 IP에 메일이 전달되거나 그 IP가 SPF를 통과할 위험이 있습니다. 공유 주소망의 수신 경로나 상대 서버의 직접 발신 거절은 해결하지 않습니다.

## 일반 이메일 직접 송수신

1. `npm run internet`으로 인터넷 연결 없이 표준 SMTP 왕복을 시험합니다. 임시 도메인과 기기 내부 소켓을 사용합니다. 상대편은 Python 기본 메일 도구와 OpenSSL로 새 편지와 답장을 보냅니다. DKIM 일치, 위조·변조 격리, 중복 방지, 암호화 저장, EML과 Maildir 원본 내보내기를 검사합니다. 실제 수신처는 바뀌지 않습니다.
2. 기존 수신을 사용 중이면 같은 폴더에서 기존 방식으로 시작합니다. 새 독립 설치는 `npm run standalone`으로 시작할 수 있습니다. 이 모드는 Cloudflare 수집기, 외부 브리지, 기기 간 전송과 HMTP를 사용하지 않습니다. 이전 DNS와 설정 파일은 남습니다. 기존 Cloudflare 수신을 쓰던 프로필에서 이 모드로 바꾸면 원격 대기열의 수집이 멈추며 보관 기한을 넘긴 메일이 사라질 수 있습니다. 기존 메일함을 유지하려면 앱을 중복 실행하거나 원래 브라우저 주소를 바꾸지 마세요.
3. [직접 송수신](http://127.0.0.1:4317/#native)에서 **기기 점검**은 현재 기기의 주소와 최근 수신기 실행 신호를 봅니다. **DNS 조회**는 검증한 도메인의 수신 경로와 호스트를 조회합니다. 설정 변경, 포트 개방, 편지 발송은 하지 않습니다.
4. [수신 설정과 분리 시험](selfhost/receive/README.md)과 [발송 설정](selfhost/direct/README.md)을 따릅니다. 단독 공인 IP와 통신사 허용, TCP 25 양방향 연결, 인증서 및 DNS 구성이 필요합니다. 내 컴퓨터가 꺼져 있으면 직접 받을 수 없습니다. 상대 서버가 재시도할 수 있지만 보관 기간과 전달은 보장되지 않습니다.

## 선택 실험 · 기기 간 메일

**설정 → 기기 간 메일 → 내 기기에서 왕복 시험** 또는 `npm run peer`를 실행하세요. 두 사람이 각자 소유한 컴퓨터를 직접 연결해 메일과 답장을 교환합니다. 한쪽만 연결을 수락할 수 있어도 양방향으로 전달합니다. 발신 기기가 오프라인 상대의 편지를 보관하고 저장 확인이 유실된 경우에는 상대와 원문 지문을 대조합니다. 메일 중계 업체나 Cloudflare 수신 설정이 필요 없는 명시적 선택 경로입니다.

두 기기가 동시에 켜지고 직접 통신할 수 있어야 합니다. 상대도 같은 규격을 지원해야 합니다. Gmail 등 일반 메일에는 SMTP와 수신 MX가 여전히 필요합니다. 실제 네트워크 동작은 등록한 상대와 사용자가 선택한 한 IP에만, 승인한 시간 동안 실행합니다. [두 기기 연결 방법, 보안과 전송 규격](selfhost/peer/README.md)

## 0.9에서 먼저 해 볼 일

- **메일 점검 → 장애 6가지 시험**에서 도메인 없이 수신과 재시작, 삭제 실패, 기한 경과를 재현하세요. 소스에서는 `npm run continuity`를 실행합니다. 실제 서비스 연결과는 별개입니다.
- **메일 점검 → 기기에서 확인**으로 최근 수신 기록 최대 250통과 복구 사본을 대조합니다. 발송 전 취소 시간은 5·10·20·30초 중에서 고릅니다. 기본은 10초입니다. 대기 중 화면을 벗어나거나 탭을 숨기면 취소합니다. 대기 시간이 끝나면 회수할 수 없습니다.
- **이전 메일 찾기**에서 EML·MBOX 파일을 일시적으로 읽고 검색합니다. 파일 선택 한 번에 24 MiB, 50개 파일, 최대 2,000통이며 긴 자료는 일부만 표시합니다. HTML·첨부 본문·AI 접근·자동 이관은 지원하지 않습니다.
- **연결된 대화**는 확인을 통과한 같은 두 주소 사이에서 답장 식별자가 정확히 일치할 때 표시합니다. 제목만 일치하는 메일은 합치지 않습니다.
- 선택형 Cloudflare 수신에 **원본 보관**을 켜면 새로 검사에 통과한 메일을 EML 한 통 또는 여러 통의 Maildir ZIP으로 내보낼 수 있습니다. 원본 보관은 별도 공간을 쓰고 기본적으로 꺼져 있습니다. 내보낸 파일은 평문입니다.
- [실험 근거와 운용 한계](CONTINUITY.md)에서 7일 또는 30일의 원문 보관과 선택형 30일 시도 기록의 차이를 확인하세요. 구버전 Worker는 자동으로 바뀌지 않습니다.

## 설치형 데스크톱

[설치·업데이트·빌드 안내](desktop/README.md) · [악용 방지와 보안](SECURITY.md) · [AGPL-3.0-only](LICENSE)

macOS용 DMG, Windows용 설치 EXE, Debian 계열 Linux용 DEB를 빌드할 수 있습니다. 설치본에는 Node.js와 Python을 포함합니다. 기존 브라우저와 다른 앱 전용 메일함을 생성합니다. 아래 Quick start의 런타임 설치와 터미널 명령은 소스 실행용입니다.

**기존 사용자 안내**  
Postroom의 새 이름은 Srebi입니다. 기존 폴더에서 `Start Srebi.command`를 실행하고 같은 브라우저와 주소를 사용하세요. 메일함과 키를 계속 사용할 수 있도록 `postroom-data`, 키체인 항목, `POSTROOM_*` 환경 변수, DNS 인증 레코드와 MCP 등록 이름은 그대로 유지합니다. 이름 변경을 위해 도메인을 다시 연결하거나 브라우저를 초기화할 필요가 없습니다.

## 메일함 사용하기

도메인을 연결하기 전에는 **샘플 메일로 둘러보기**를 열어 보세요. 샘플의 주소와 파일명은 예시입니다. 답장과 다운로드가 차단되고 종료하면 샘플에서 한 정리는 사라집니다. 사용 가이드나 빠른 작업에서도 다시 열 수 있습니다.

- **읽기**　넓은 창에서 메일을 열면 목록 옆에 본문이 나타납니다. 좁은 창은 한 번에 한 화면을 보여 줍니다. 제목 오른쪽 버튼으로 목록 밀도를 전환합니다.
- **찾기**　`/` 또는 `⌘ K`(`Ctrl K`)로 검색창에 이동합니다. 조절 버튼에서 보낸 사람, 받는 사람, 제목, 파일명, 시작일과 종료일을 조합합니다. 기본 범위는 현재 편지함이며 **전체 메일**도 선택할 수 있습니다. 격리함은 검색에서 제외됩니다.
- **검색 예시**　`from:한서윤 subject:"겨울 전시" filename:pdf`. 띄어 쓴 조건을 모두 만족해야 합니다. `to:`, `has:attachment`, `is:unread`, `is:read`, `is:starred`를 지원합니다. `after:2026-01-01 before:2026-02-01`은 기기 시간으로 1월 1일을 포함하고 2월 1일은 제외합니다.
- **정리**　목록의 체크박스로 받은 메일을 골라 읽음, 중요, 보관, 나중에 보기를 적용합니다. 알림의 **실행 취소**로 방금 바꾼 표시를 되돌릴 수 있습니다. 보관함에서 다시 받은편지함으로 옮길 수 있습니다. 미룬 편지는 지정 시각 이후 목록이 갱신될 때 돌아옵니다. 앱이 닫혀 있을 때는 다음 실행 때 돌아옵니다. OS 알림이나 예약 발송은 없습니다.
- **첨부파일**　모아보기에서 PDF, Word, Excel, 이미지, 텍스트로 좁힙니다. 작성 화면에 파일을 끌어 놓아도 동일한 형식·용량·검사 기준이 적용됩니다. 받는 주소 후보는 이 프로필에서 상대 서버가 수락한 최근 발송 기록 최대 50개입니다. 복원한 편지는 후보에서 제외합니다.
- **빠른 작업**　입력란 밖에서 `?`로 명령을 찾고 `J`와 `K`로 목록을 이동합니다. `Enter`로 열고 `X`로 선택하며 `Esc`로 닫습니다. `C`로 작성을 시작합니다.

메일을 열면 읽음으로 바뀝니다. 받은 메일을 다시 안 읽음으로 바꿀 수도 있습니다. 읽음, 별표, 보관과 나중에 보기 표시는 현재 프로필에 따로 암호화해 저장합니다. 편지 백업과 기기 복구 사본에는 포함되지 않습니다. [제품 조사와 설계 결정](UX-RESEARCH.md)

## AI에 연결하기

메일함에서 **AI 연결**을 열어 검색, 읽기와 초안 작성을 개별적으로 허용할 수 있습니다. 로컬 앱 실행 후 `npm run ai -- doctor`로 점검하세요. [AI 설치와 사용 안내](AI.md)에 클라이언트별 등록 명령, 권한과 실제 요청 예시가 있습니다.

## Quick start
Start with [INSTALL.md](INSTALL.md) and `npm run srebi`. A new Linux quickstart creates its key outside the data directory. Keep this key in a separately protected location. The following manual commands are alternatives.

Use Node.js 22.13+ and Python 3.10+. No dependency install is needed for the app. On macOS, unzip and open **Start Srebi.command**. The launcher uses the macOS login keychain. In a terminal use `npm run doctor`, `npm run setup -- init`, then `npm start`. On other platforms, provide `POSTROOM_VAULT_KEY_FILE` first. This must be an absolute path outside the checkout and data directory to a private, owner-only file containing exactly 32 random bytes. Preserve this file securely. Keep it separate from disk backups.

Use http://127.0.0.1:4317 in one trusted browser. The first browser to sign a state request within five minutes of startup is enrolled. Close other clients during enrollment. To replace that browser, stop Srebi, run `node scripts/setup.mjs pair-reset --reset-local-browser` and restart. Re-enrollment does not transfer browser mail. Never expose the web service or its credentials through a proxy. The web app uses the browser profile and origin. A hosted preview has its own signed-in identity and lacks the local keychain, recovery and collector.

Upgrade only after protecting the previous profile and data directory. Stop the earlier version, keep the same path, account, origin and browser, then start the new version. Existing local mail payloads and private keys are migrated in place. Keep the original vault.info and keychain item together with the data. Do not run an old binary against the new data. If the browser reports a pending migration, keep its site data intact, save drafts and close older Srebi tabs. New delivery uses a separate encrypted mailbox and resumes merging when the old one opens. The earlier copy is retained under its own protection. Verify both drafts and quarantined mail before removing any old profile.

## 보호와 복구
- [설정](http://127.0.0.1:4317/#settings)에서 **암호 설정과 백업·복원**을 열어 잠금 암호를 정하세요. 기본 모드는 같은 브라우저에서 자동으로 열립니다. 암호 모드는 브라우저 메일함을 열 때 암호가 필요하며 10분간 활동이 없으면 잠깁니다. 잠금을 켜기 전에 열어 둔 다른 창도 닫으세요. 브라우저 저장소와 별개로 로컬 앱은 수신, 보낸 편지, 초안의 최신 복구 사본을 기기 키로 암호화합니다.
- 암호화된 편지 백업을 다른 장치에도 보관하세요. 복원할 때 같은 번호의 편지를 덮어쓰지 않으며 수신 편지는 다시 격리합니다. `npm run recover-mail -- --count`로 복구 사본을 확인합니다. `npm run recover-mail -- /safe/letter`는 새 암호로 백업을 만들어 검증합니다. 생성된 파일들을 설정에서 차례로 복원하세요. 기기 전체 분실에는 같은 디스크의 사본만으로 대응할 수 없습니다.
- 별도 터미널에서 `npm run key-backup -- export /safe/keys.encrypted.json`을 실행하고 다른 긴 암호를 정하세요. `verify /safe/keys.encrypted.json`으로 확인하고 `restore /safe/keys.encrypted.json /safe/new-directory`로 새 경로에만 복원합니다. 개인키 백업은 DNS, Cloudflare 인증 정보와 수신 설정, 사용자 계정 또는 편지를 복원하지 않습니다. 암호와 키를 대화창이나 명령 인수에 쓰지 마세요.
- 로그인된 기기를 제어하는 악성 프로그램은 열린 편지에 접근할 수 있습니다. 주소, 시간, 전송 상태 등 메타데이터는 평문으로 남을 수 있습니다. 디스크 전체 암호화와 운영체제 업데이트를 유지하세요. 로컬 복구 사본은 최대 1만 건이고 초기 용량 한도는 128MiB입니다. 용량에 도달해도 기존 메일을 지우지 않습니다. 여유 공간이 512MiB 미만이면 경고하고 64MiB 미만이면 새 사본과 클라우드 가져오기를 보류합니다.
- 수신 본문은 텍스트로만 표시합니다. 발신 인증 미확인, 의심 링크, AI에 대한 지시, 위험한 첨부는 격리할 수 있습니다. 자동 검사는 로컬에서 처리합니다. AI 연결을 직접 승인하면 허용한 조회 결과가 연결한 모델의 서비스로 전달될 수 있습니다. 수신 첨부는 파일 형식 검사와 로컬 ClamAV 검사를 모두 통과해야 합니다. 필요하면 `POSTROOM_CLAMSCAN`에 최신 서명 데이터가 있는 clamscan 실행 파일의 절대 경로를 지정하세요. 미설치 또는 검사 오류 시 첨부 저장을 차단합니다. 정상 판정도 안전을 보증하지 않습니다.

### 저장 공간과 백업 관리

설정의 **저장 공간과 용량 설정**에서 브라우저와 복구 사본의 한도를 각각 바꿀 수 있습니다. 한도 단위인 1MiB는 1,048,576바이트입니다. 개인 메일함의 0은 브라우저가 허용하는 범위를 사용합니다. 복구 사본은 1~1,000,000MiB 사이에서 선택합니다. 사용량보다 낮게 줄이거나 여유 공간을 예약하지 않습니다. 브라우저와 디스크의 실제 제약이 우선합니다. 표시는 암호화한 데이터 기준이며 파일 시스템과 데이터베이스 부가 공간은 별도입니다.

두 저장소는 서로 다른 키로 첨부를 암호화하고 각 저장소 안에서만 같은 바이트를 한 번 저장합니다. 이름과 검사 결과는 메일마다 유지합니다. 편집 후 참조가 하나도 없는 첨부만 정리합니다. 전송 대기열, 별도 백업 파일과 다른 기기는 독립적입니다. 이전 버전 메일함은 처음 잠금을 풀 때 대조하고 변환합니다. 다른 탭을 닫고, 기존 브라우저·데이터·키를 보존하세요. 업그레이드한 저장소를 이전 버전으로 열지 마세요.

큰 백업은 여러 개의 독립된 암호화 파일로 나뉩니다. 모두 내려받아 보관하고 복원할 때 같은 암호로 하나씩 불러오세요. 첨부 한도가 커도 복구 사본이나 디스크 공간이 부족하면 수신 확인을 보류합니다. Cloudflare 보관 기한이 지나기 전에 공간을 확보하고 동기화하세요.

### 간단한 파일 주고받기
메일 쓰기에서 파일을 하나씩 또는 여러 개 선택하세요. 최대 10개, 파일당 20MB, 합계 25MB까지 지원합니다. 첨부 한도는 인코딩 전 파일 크기이며 1MB는 1,000,000바이트입니다. 본문 없이 파일만 보내거나 목록에서 개별 파일을 뺄 수 있습니다. UTF-8 텍스트와 일반 PNG, JPEG, PDF, Word(.docx), Excel(.xlsx)을 지원합니다. 가로·세로 각각 8,192픽셀 이하, 전체 1,600만 픽셀 이하인 정지 이미지를 사용하세요. 확장자 위장, 중복 확장자, 위험한 실행 문구, 검사 실패와 확인되지 않은 발신자는 차단될 수 있습니다.

전송 인코딩으로 크기가 늘어납니다. 앱의 직접 SMTP 경로는 전체 메일 36,000,000바이트까지 처리합니다. 상대 서버 한도가 작으면 첨부를 나눠 보내세요. [Cloudflare 수신](https://developers.cloudflare.com/email-service/platform/limits/)과 [KV 단일 값](https://developers.cloudflare.com/kv/platform/limits/)은 각각 25MiB로 제한됩니다. Srebi 수신 Worker는 암호화 정보로 1KiB를 여유로 두므로 메일 원문 전체 한도는 26,213,376바이트입니다. 일반 첨부는 합계 18MB 이하를 권장하며 본문이나 헤더가 크면 더 작아야 합니다. Worker의 CPU와 저장 한도도 적용됩니다. 큰 메일은 별도 웹 링크나 외부 파일 저장소로 자동 전환하지 않습니다.

문서는 등록된 로컬 앱에서만 첨부합니다. 파일을 고를 때 문서 구조를 검사하고, 보내거나 받을 때 다시 검사한 뒤 ClamAV로 원본을 확인합니다. 구형 DOC·XLS, 매크로, 암호화, 외부 연결과 내장 파일은 지원하지 않습니다. 보수적인 검사로 정상 문서 중 일부도 거절될 수 있습니다. 단순한 새 문서로 내보내거나, 문서 안의 외부 링크를 제거하고 다시 시도하세요. 파일 확장자만 바꾸면 안 됩니다.

- PDF는 200쪽 이내의 단일 저장본을 처리합니다. 양식과 일부 이미지 압축 방식, 변경 이력이 추가된 파일은 거절할 수 있습니다. [pypdf 7.3.1](https://pypi.org/project/pypdf/7.3.1/)과 라이선스가 설치본에 들어 있습니다. 실행 전 SHA-256을 확인합니다. PDF 처리기를 갱신할 때는 [읽기 제한](https://pypdf.readthedocs.io/en/stable/user/security.html)과 문서 회귀 테스트를 확인하세요.
- DOCX·XLSX는 내부 항목 256개 이하, 압축 해제 후 합계 25MB 이내, XML 합계 4MiB·개별 XML 2MiB 이내를 처리합니다. 기본 산술식과 일부 함수는 허용하지만 계산하지 않습니다. 검사 통과가 안전을 보장하지 않습니다.
- AI는 본문과 별도 문서 권한을 승인했을 때만 요청한 파일에서 텍스트를 추출합니다. 원본을 AI에 보내거나 별도 검색용 문서 사본을 저장하지 않습니다. [AI 안내](AI.md)에서 세부 범위를 확인하세요.

로컬 발신 시 첨부 검사가 끝나야 큐에 들어갑니다. Cloudflare 수신 경로는 메일 인증과 첨부 검사를 통과한 뒤 받은편지함의 파일 버튼으로 저장할 수 있습니다. 격리된 메시지, 이전에 검사하지 않은 첨부와 백업에서 복원한 수신 첨부는 자동으로 허용하지 않습니다. 직접 발송 회선 준비는 별도입니다.

설치 ZIP에 백신 실행 파일이나 서명 DB는 포함되지 않습니다. 시스템에 ClamAV와 공식 서명을 설치하거나 POSTROOM_CLAMSCAN을 설정하세요. 앱이 사용자 전용 ~/.local/share/postroom/av 설치본을 찾으면 첨부 검사 시 필요에 따라 FreshClam으로 서명을 갱신합니다. 갱신 요청에 메일이나 첨부파일은 포함하지 않습니다. 검사기가 없거나 DB가 7일보다 오래되면 첨부를 차단합니다. 내용 없는 일반 메일은 보낼 수 없습니다.

## 설치와 DNS 검토
1. `npm run setup -- plan me@example.org`로 TXT 추가 예정 목록을 봅니다. 소유 인증 전에는 인증값만, 인증 후에는 DKIM과 DMARC만 대상으로 합니다. DNS 변경은 별도 승인 후 진행하세요. 이미 있는 MX, SPF, 수신처, DMARC는 바꾸지 않습니다.
2. 해당 영역 전용 `POSTROOM_DNS_TOKEN`과 `POSTROOM_ZONE_ID`를 별도 터미널 환경에서 지정합니다. 계획을 다시 확인하고 `npm run setup -- apply me@example.org REVIEW`를 실행합니다. REVIEW는 직전 계획의 검토 코드입니다. 검토 코드나 DNS 상태가 달라지면 중단합니다. Cloudflare DNS를 사용하지 않는 경우 공급자 화면에서 직접 추가하세요.
3. TXT 전파 후 `npm run setup -- verify me@example.org`로 확인과 주소 발급을 진행합니다. 발신 키를 준비하려면 plan을 다시 실행하세요. 회선 승인과 전송 활성화는 별도입니다.
4. `npm run line-check`는 외부 접속 없이 회선을 확인합니다. 승인된 각 회선에서 `node scripts/check-line.mjs --gmail-tls example.org > report.json`으로 Gmail TLS와 역방향 DNS를 확인합니다. 메일은 발송하지 않습니다. `node scripts/check-line.mjs --compare a.json b.json`은 회선별 판정을 비교합니다. 이 결과만으로 고정 IP나 통신사 허가를 확인할 수 없습니다.

### Optional Cloudflare pilot
This requires an already active Cloudflare Email Routing domain, a verified local mailbox and one approved test sender. It leaves DNS and existing routes alone. The edge sees the original SMTP message. The email Worker seals up to 26,213,376 bytes of raw MIME for this computer, authenticates the packet, and stores it in KV for up to seven days. This is provider-assisted receipt. Messages can expire if the computer stays offline or cannot pull. While running, the local service checks roughly every three minutes, backs off on connectivity errors and waits for the browser to save before requesting early cloud deletion. Check storage, authentication and provider quotas if the status shows an error. No automatic startup service is installed.

For a new pilot, use a separate shell with a temporary scoped Cloudflare deployment token in `POSTROOM_CLOUDFLARE_TOKEN`, the exact `POSTROOM_ZONE_ID` and an installed Wrangler CLI path ending in `/wrangler/bin/wrangler.js` in `POSTROOM_WRANGLER`. Review the account, zone, Workers scripts, KV and email routing permissions and costs first. Use `npm run setup-cloud -- plan me@example.org friend@example.net`. Only with approval, repeat with `apply` in place of `plan` and append the review code. The installer creates one KV namespace, an email-only Worker, and one recipient rule. It refuses an existing configuration. On an interrupted deployment inspect the pending setup and remote resources before retrying. Remove the deployment token from the runtime environment. Supply an independently scoped KV read/write token via `POSTROOM_KV_TOKEN` for collection or use an authenticated Wrangler installation on the same computer. The latter can carry broader account privileges. Restart the app and check the live receipt status.

## Personal SMTP receive and send in 0.5

For the older two-mailbox and operator exercise run `npm run native`. This exercises the actual inbound receiver and outgoing queue with temporary loopback listeners, a standard SMTP reply client, temporary DNS fixtures and independent SQLite stores. It also tests an operator-side approval adapter with synthetic bindings. It does not change network access or send Internet messages.

For a controlled private pilot, see [the Korean SMTP guide](selfhost/receive/README.md). The optional built-in receiver accepts one verified domain and stores decoded mail directly in the local queue. It starts separately and requires real SMTP reachability and a valid certificate. Use `--verify-dkim` to enable the restricted inbound DKIM check. Full SPF, DMARC and production spam filtering remain outside this pilot. Never expose the web interface. The mode below using Postfix remains available. Use one listener per address.

The separate [operator policy adapter](selfhost/line/README.md) produces candidate RADIUS attributes for the operator under its own policies. No participating operator is assumed. Sender consent and authorization remain mandatory.

## Test before connecting a domain

Open http://127.0.0.1:4317/#paths and select **전송 시험 시작**, or run `npm run proof`. Node, Python and OpenSSL are required. This trial creates its own temporary keys, sender, recipient and test inbox, sends three copies on separate loopback transports, and reads a standard SMTP reply. No external DNS or email traffic is needed. A missing IPv6 loopback is reported separately.

For an experimental HTTPS transfer based on draft-tishkin-hmtp-01, see [the Korean 0.3 guide](selfhost/hmtp/README.md). Both the recipient's published SVCB and a compatible receiving server are essential. Public discovery uses dig. Use this only with cooperating servers. The optional receiver is a one-mailbox pilot adapter. No public receiving service starts with the web UI.

## Domain setup
1. Open **도메인**. Request a challenge for the domain you control.
2. Add the displayed TXT to the authoritative DNS provider. The relative DNS name is `_postroom-verification`. The challenge is account-specific and valid for 24 hours. This verification does not change existing website or mail routing.
3. Press **소유권 확인**. Create the local part in **내 메일 주소**. Domain control and transport readiness are separate.
4. For service-issued addresses the operator must first verify the service domain. On a private Sites deployment configure `POSTROOM_OPERATOR` with the authenticated operator's site-scoped user ID and `POSTROOM_DOMAIN` with the verified domain. Standalone uses the local operator automatically.

## Send from this computer
Use the local web UI at http://127.0.0.1:4317/#direct after verifying the domain. The built-in sender requires Node.js 22.13+ and Python 3.10+ on a trusted single-user machine. It has no external package dependencies. No Postfix hostname or shared relay is required for sending. See [Korean setup and experiment guide](selfhost/direct/README.md). The fixed profile uses an authorized static address with working forward and reverse DNS. An explicitly authorized single diagnostic can use the current public IP with live source checks and verified DNS as described in AGENTS.md section 4. It does not enable the queue. Outbound delivery targets TCP 25 on the recipient MX. The optional Gmail connection test does not send a message. There is no automated DNS write. Keep existing MX records until separately ready for inbound.
 
If upgrading, stop the old app, back up the existing postroom-data folder and browser profile, use the same data directory and web origin, and keep the DKIM private key safe. Back up the entire data directory before migration. The local direct queue is distinct from the bridge. Temporary failures retry, final rejections do not, and unclear post-DATA outcomes need review. A remote 250 does not establish inbox placement. This experimental sender uses one address family per domain, requires authenticated STARTTLS to the chosen MX and implements only a conservative subset of DNS checks. Review limitations in the Korean guide before production use.

Run `npm test` with OpenSSL available to exercise local test fixtures, including a loopback SMTP server. `npm run lab` runs an offline prototype of ISP-authorized access. No ISP supports this prototype by implication. It cannot open a blocked port. Membership is not implemented in this local test edition.

## Inbound mail and optional Postfix sending
For the optional combination of local sending and Postfix receiving on the same machine set POSTROOM_INBOUND_ONLY=1 along with POSTROOM_BRIDGE_KEY and POSTROOM_MX. Configure the receive pipe but do not run bridge.py poll. Without that flag, configuring a bridge key selects the older Postfix sending mode. The rest of this section documents the bridge path.
See **selfhost/postfix/README.md** for the local web connection, recipient lookup tables, and pipe transport configuration.

Use a Linux SMTP host with a stable public IP, inbound and outbound port 25, forward DNS, PTR, and TLS. Postfix handles queues and retries and delivers directly to destination MX. Configure Rspamd or an equivalent DKIM signer with a domain-aligned key for each active sending domain, publish its DNS selector, SPF and DMARC. Confirm sender authentication on independent receiving accounts. Domain verification alone does not prove transport or inbox placement.

- Set `POSTROOM_MX` to the real mail hostname (without a trailing dot), and generate a random `POSTROOM_BRIDGE_KEY` on the operator's machine. Place the same secret in the web service environment and in the bridge service's protected environment. The browser must never receive it. Use `POSTROOM_URL` on the bridge for the HTTPS web origin, or the loopback URL when colocated. An owner-private Sites deployment also requires its platform service-access credential in `POSTROOM_SITE_ACCESS`.
- On the Postfix host, run `python3 selfhost/bridge.py recipients` to export the current list of valid envelope recipients. Keep it synchronized (atomically replace the lookup table only following a successful export), including after each mailbox activation. Configure only the verified mail domains as destinations, reject unknown recipients and unauthorized relay, and use the list for recipient validation. Preserve any existing domain's mail service until its operator approves cutover.
- Deliver a recognized message to a dedicated, nonprivileged Postfix pipe service which runs the absolute path of `python3 selfhost/bridge.py receive` with the verified envelope recipient as a separate argument. Feed the original MIME on stdin. The service must load the bridge environment from a file readable only by its service account. It returns temporary failure when the web service is unreachable. Use one-recipient delivery per invocation. Cap the SMTP message size to the bridge's supported 36 MB. This release supports text and up to 3 attachments totalling 1 MiB.
- Run `python3 selfhost/bridge.py poll` under a supervisor. It polls for an authenticated, address-bound outbound job and submits it using the host's Postfix sendmail interface. The app enables outgoing mail after a recent poll. Verify the actual network path separately. Submitting to the local Postfix queue does not confirm recipient-server acceptance. In ambiguous cases inspect Postfix logs before replaying.
- Only after registration and authorization, set the domain's inbound MX to this host. Send to and reply from external mailboxes that you control. Inspect the actual destination folder and authentication headers. Keep backups, log rotation, storage quotas, and abuse handling appropriate for a production service. The built-in app limits new submissions per owner to five per rolling minute and 50 per rolling day.
- The operator's Postfix host, DNS records, Cloudflare Domain Connect template and public provider approvals are not provisioned by installing the web app. The TXT flow is manual. No external email is sent by the local tests.

## Browser backup and service boundary
Incoming messages queue server-side while the browser is closed. The content is removed from that queue only after a successful browser-storage commit and acknowledged receipt. The receipt ID is retained to reject duplicate relay delivery. Outgoing content is cleared once the handoff result is reported. Data in browser storage is accessible to someone with access to that browser profile. Full disk encryption and protected backups remain the user's choice.

## Agents
Read /llms.txt and /openapi.json. Ask the user before changing an existing MX record or sending any external test message. The private hosted preview requires owner access; a user with access can download the starter and supply it to an agent locally. Standalone requests use a paired browser. Local-only endpoints are unavailable on the hosted preview.
