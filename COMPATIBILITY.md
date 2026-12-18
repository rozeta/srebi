# Delivery evidence • 실제 송수신 검증

Run `npm run compatibility` offline. It exercises a local TLS server, missing IP echo, address drift, invalid certificates, refusal, ambiguous final reply, signed temporary DNS requests, cleanup and header parsing. Provider labels in fixtures exercise the file format only.

| Receiver | Observed by maintainer on 2026-12-19 | Still unknown |
| --- | --- | --- |
| Gmail | Earlier single diagnostic with zone-token SPF reached Inbox. Gmail reported SPF, DKIM and DMARC pass. Reply collected. Temporary A removed via API. | New gate, current app Send button and other networks |
| Naver | Outbound STARTTLS succeeded but the greeting did not identify the public source. A separate SMTP and HTTPS check agreed, but cannot prove the Naver path. Stopped before MAIL FROM. One new message sent from Naver reached the local inbox through Cloudflare and remained after reload. | Outbound submission, placement, authentication and threaded reply |
| Outlook, Yahoo | No live attempt | All |

A sample of one is insufficient for reputation or placement claims. No subscription policy was inferred. Do not retry after a refusal. For a connection behind NAT an HTTPS address cannot establish the SMTP address. See [SMTP greetings](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1.1.1) and [Naver's connection guidance](https://help.naver.com/service/30029/contents/21286?osType=COMMONOS).

## One voluntary trial

Use a secondary domain you control and an allowed network. Obtain permission for every live probe, DNS change and real letter. The user writes and submits one ordinary test in the paired browser. No other recipient, MX or port if it fails. Record each item locally. Keep unknowns explicit.

1. Receiver family and mode (DKIM, legacy SPF or gate), network permission, signed-in paired UI, visible Sent entry and unique test ID.
2. Note TLS/source checks, SMTP stage and numeric result. A 250 after DATA establishes acceptance only. Note uncertain handoff separately.
3. Inspect Inbox and junk in the actual receiving account. Download just that original if the provider supports it. Identify the receiving service's trusted Authentication-Results ID independently. If unavailable leave unknown.
4. Run locally with real values. The UUID is the original outgoing Message-ID before @. Supply the exact DKIM selector. The last argument is the user-observed folder (inbox, junk, other or unknown). Shell history can contain sender details. Never post the command, raw logs or original.
   
   `node scripts/compatibility.mjs gmail mx.google.com me@example.org 6a18756b-d232-46d3-bbac-89d7611a7a11 pr0123456789ab inbox < selected.eml`

   Provider choices are gmail, outlook, naver, yahoo or other. Reads a bounded header prefix from stdin and prints only fixed categories. Multiple results, unsupported syntax, a different service ID and omitted fields can yield unknown. A file can be forged. This is an observation by the user, never proof of delivery or authentication. See [RFC 8601 trust boundaries](https://www.rfc-editor.org/rfc/rfc8601.html#section-7).
5. Reply manually and separately check import, thread association, recovery verification and remote cleanup. Observe any delayed reports for 48 hours. Check temporary A removal through authorized administration separately from cache expiry. Record missing evidence without repeating a send.

네이버처럼 서버 인사에서 발신 IP를 확인하지 못하면 보내기 전에 멈춥니다. HTTPS에서만 확인한 IP로 대신 보내지 않습니다. 본인 소유 계정에서 받은 원본만 분석하세요. 메일 접수, 실제 폴더, 인증, 반송, 답장과 DNS 정리를 각각 기록하세요. 주소, 원본, 메일 식별자와 IP는 공유하지 마세요.
