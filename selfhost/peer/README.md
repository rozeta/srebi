# Srebi 기기 간 메일

실험 규격 `srebi-mail/1` · 2026년 12월

내가 작성한 편지는 내 컴퓨터의 보낼 편지함에서 상대 컴퓨터의 수신 대기열로 바로 이동합니다. 상대가 꺼져 있으면 내 기기가 원문을 암호화해서 보관합니다. 연결을 받을 수 있는 쪽 하나만 정하면, 두 사람이 같은 연결에서 양쪽 메일과 답장을 주고받을 수 있습니다. 발신자와 연결 개시자는 서로 달라도 됩니다. Srebi 운영자 계정, 중계 서버, Cloudflare Worker, 웹훅, 메일 호스팅 요금제는 이 경로에 필요 없습니다.

## 먼저 시험하기

Srebi 왼쪽의 **기기 간 메일 → 내 기기에서 왕복 시험**을 누르세요. 터미널에서는 `npm run peer` 또는 `npm run peer -- 새폴더`를 실행합니다. 두 번째 명령은 생성한 편지 두 통을 .eml 파일로 저장합니다. Node.js 22.13 이상, Python 3.10 이상, OpenSSL 명령이 필요합니다.

시험은 가상 도메인의 TXT 확인, 기기 등록, 발신 대기, 발신 앱 재시작, 상대의 접속과 수신, 저장 직후 응답 유실, 상대 재시작, 재접속 시 중복 억제, 답장 연결까지 실행합니다. 임시 저장소 두 개와 127.0.0.1만 사용합니다. 실제 Gmail 수락, 받은편지함, 답장 여부를 측정하지 않습니다.

## 두 컴퓨터에서 쓰기

1. 양쪽에서 각자 소유한 도메인과 메일 주소를 준비하세요. Srebi의 TXT 소유권 확인 절차는 유지합니다. 로컬 앱은 컴퓨터에 설정된 DNS 재귀 리졸버로 TXT와 MX를 조회합니다. 이 경로만 쓸 때는 MX, SPF, DKIM을 바꾸지 않습니다.
2. 각자 **기기 간 메일 → 내 카드 준비**에서 공개 카드를 만듭니다. 최초 생성에는 OpenSSL 명령이 필요합니다. 이 카드는 주소와 공개 인증서만 포함합니다. 직접 만나거나 신뢰하는 경로에서 교환하고 상대의 기기 지문 64자 전체를 별도로 대조한 뒤 등록하세요. 카드 자체는 상대 도메인의 소유권을 증명하지 않습니다.
3. 등록한 상대를 선택하고 **메일 쓰기**로 평소처럼 편지를 작성합니다. 직접 경로를 명시적으로 선택한 편지만 대기합니다. 실제 발신 확인과 취소 시간, 기존 첨부파일 제한과 검사, 분당 5통 및 하루 50통 제한이 적용됩니다. 일반 SMTP는 기본값으로 유지됩니다. 등록한 상대에게 직접 받은 편지의 답장은 같은 기기가 선택됩니다.
4. 같은 네트워크에서 먼저 시험하세요. **연결을 받는 쪽**에서 허가된 기기 IP 하나를 선택하고 **5분간 기다리기**를 누릅니다. 다른 기기에서 해당 IP를 직접 입력하고 **지금 연결**을 누릅니다. 각각 승인한 한 주소, 한 상대, TCP 48483 하나만 사용합니다. 두 기기 사이에 이 포트로 직접 연결 가능한 경로가 있어야 합니다. 허가 여부가 불명확하면 연결하지 마세요. 공유기·방화벽·DNS를 프로그램이 변경하지 않습니다.
5. 연결 중 양방향 대기열을 계속 확인합니다. **지금 종료**를 누르거나 5분이 지나면 연결을 닫습니다. 화면을 닫아도 로컬 프로세스가 살아 있으면 이 시간 동안 교환이 계속될 수 있습니다. 추가 전송을 중지하려면 교환을 종료하고 보낸편지함에서 대기 메일의 **전달 취소**를 누르세요. 상대가 이미 받은 원문을 회수할 수 없습니다.

## 어디까지 가능한가

| 상황 | 직접 교환 |
| --- | --- |
| 같은 네트워크에 있고 한 기기만 연결 수락 가능 | 가능. 같은 Wi-Fi라도 기기 간 격리가 있으면 불가능 |
| 서로 다른 네트워크, 한쪽만 허가된 외부 도달 IP가 있음 | 해당 기기가 상대의 접속을 받을 수 있는 경우에 한해 가능 |
| 양쪽 모두 외부에서 접근할 수 없고 직접 경로가 없음 | 원격 교환 불가 |
| 두 기기가 켜져 있는 시간이 전혀 겹치지 않음 | 발신 기기에서 대기. 자동 중계 없음 |
| Gmail, Outlook 등 호환되지 않는 일반 상대 | 기존 SMTP와 수신 MX 사용. 직접 교환으로 대체할 수 없음 |

직접 교환은 양쪽에 이 기능이 있어야 합니다. 일반 인터넷 메일의 직접 발송에는 해당 회선의 허용, 발신 IP와 역방향 DNS, 발신 인증과 수신자 정책 등이 여전히 중요합니다. 일반 답장을 자체 수신하려면 연락 가능한 수신 MX가 필요합니다. 기존 선택형 Cloudflare 수신 설정은 그대로입니다. 직접 교환을 시작해도 외부 서비스가 처리 중인 기존 MX 경로를 끄지 않습니다.

## 보안과 한계

- 양쪽이 미리 확인한 인증서로 TLS 1.3 상호 인증을 수행하고 카드의 인증서 지문까지 확인합니다. 주소, 카드와 인증서를 함께 확인하세요. 기기 확인은 발신자 본인이나 DMARC 인증을 뜻하지 않습니다.
- 기존 암호화 보관소를 사용합니다. 기기 개인키는 `http-keys` 내부에 암호화되어 있습니다. 메일함, 데이터 폴더와 키체인 접근 권한을 함께 보존하세요. 별도의 메일 백업이나 키 백업만으로 상대 등록 및 인증서까지 복구되지 않습니다. 첫 실험판의 인증서 유효 기간은 730일이며 자동 갱신과 분실 기기 원격 폐기는 지원하지 않습니다. 키 분실 시 상대가 기존 등록을 해제해야 합니다.
- 첨부는 파일당 20 MB, 합계 25 MB, 최대 10개이며 MIME 원문은 36 MB 이하입니다. 받는 쪽에서도 구조 및 백신 검사와 의심 메시지 격리를 적용합니다. 기존 로컬 백신은 정의 파일 갱신을 위해 네트워크를 사용할 수 있습니다. 메일과 첨부를 백신 업체로 업로드하지 않습니다.
- 수신 대기열 저장 확인은 읽음이나 받은편지함 배치의 증거가 아닙니다. 격리된 메일도 기기에 저장할 수 있습니다. 수신 대기열은 저장용량과 일일 수신 한도를 적용합니다. 외부 보안 감사와 다른 네트워크에서의 상호운용 시험은 아직 필요합니다.
- 기존 관리용 HTTP 포트와 직접 교환용 포트는 분리됩니다. 관리용 포트를 외부에 노출하지 마세요. 기기 간 메일은 AI 도구에 자동 공개하지 않습니다.

## Wire protocol for implementers

This is an experimental bilateral transfer of RFC 5322/MIME messages. Ordinary SMTP is unchanged. Earlier [on-demand SMTP with ATRN](https://www.rfc-editor.org/rfc/rfc2645.html) uses role reversal with a provider. This profile exchanges each participant's own outgoing messages directly, with no third mailbox, forwarding or subscription. See [SMTP](https://www.rfc-editor.org/rfc/rfc5321.html) and [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html). No priority or standards claim is made.

* Each card is `srebi1:address:base64url(DER)` with no padding, a lowercase address and a self-signed RSA-2048 X.509 certificate. CN is `srebi-` plus the first 40 lowercase hex digits of SHA-256 of the ASCII address, then `.invalid`. Compare the full SHA-256 DER digest independently. Each side trusts only the exact preselected peer certificate and requires mutual TLS 1.3 with ALPN `srebi-mail/1`. Use a single explicit IP and experimental TCP port 48483, no automatic discovery or fallback.
* A control frame is a two-byte unsigned big-endian byte count followed by a compact ASCII JSON array, at most 1024 bytes. Both send `["srebi-mail/1",local,remote]` and require the reverse. Each round starts with a turn by the connector, followed by a turn by the listener. Repeat after 2.5 seconds until stopped, disconnected or expired.
* A turn sends `["idle"]` or `["offer",id,octets,sha256]`. The ID is a lowercase UUID string. The digest is lowercase hex over the exact CRLF MIME bytes. The receiver answers `["send",id]` to request exactly that many bytes with no frame header. At most 36,000,000 bytes. The From, To and Message-ID must match the selected pair and `<id@sender-domain>`. Prohibit other reply or onward delivery targets.
* A receiver stores the encrypted incoming payload and deduplication record in a single durable transaction before replying `["stored",id,sha256]`. Previously committed offers with matching identity, ID and digest go directly to this response. Conflicting digests, invalid frames and rejected envelopes close the session. The sender retains identical original bytes until the matching acknowledgement. Only a later authorized connection retries an unanswered offer. The receiver retains the deduplication entry when the local browser finishes recovery and collection.
* This is at-least-once transfer with duplicate suppression per persistent receiver. Deleting receipt state, losing device keys, a dishonest peer or diverging restores can violate assumptions. A peer can lie about storage. There is no independent delivery attestation or third-party durability guarantee.
