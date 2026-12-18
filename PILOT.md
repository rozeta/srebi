# Private local pilot • 로컬 참여 안내

No signup, external contact, telemetry or real mail required. Participation is voluntary. Use an empty private directory and a secondary address only if you later opt into mail trials. Do not replace an existing installation.

## Day 0 • 첫날

1. Verify SHA256SUMS against a copy from your trusted distributor, for example `shasum -a 256 -c SHA256SUMS` in the original kit. Unzip each archive into a different new directory. Check for Node.js 22.13+, Python 3.10+ and OpenSSL.
2. In mail-recovery run `node --test recovery.test.mjs`. On POSIX check that the Maildir corruption test runs. Windows skips that adapter. In srebi-source run `npm run onboard`. Time the process and note the first step that required help. Stop here for an offline evaluation. No credentials, domain, mailbox or editor token needed.
3. Optional developer check in srebi-source uses `npm run verify:release`. Compare both generated ZIP hashes to the distributor's values. Optional local app instructions are in the source README. Live mail trials have separate consent and network requirements in COMPATIBILITY.md. Never send to another participant.

## Day 14 • 2주 뒤

Decide whether you still use the feature. What would you miss if it disappeared? Is verification useful enough to adopt in an existing project? A private interview is optional. Keep identifying details, original mail, personal domains, IPs, IDs, DNS output, vault data, screenshots and logs out of feedback.

## Local tally • 로컬 집계

Each volunteer can choose the categories below. A coordinator maintains one anonymous row per consenting participant in a private JSON array outside the source tree. Replace the same row after follow-up. Do not count a synthetic trial. Empty input data is `[]`. Run `node scripts/pilot.mjs < /private/path/rows.json` from the source folder. Nothing is transmitted. Even small aggregate results can be identifying. Review locally before sharing.

```json
[{"install":"pending","recovery":"pending","day14":"pending","benefit":"pending","blocker":"pending"}]
```

| Field | Allowed values |
| --- | --- |
| install | alone, assisted, blocked, pending |
| recovery | pass, fail, pending |
| day14 | using, stopped, pending |
| benefit | verified-copy, offline-receive, local-storage, direct-send, none, pending |
| blocker | runtime, instructions, permissions, disk, dns, network, other, none, pending |

Proposed review threshold for five completed participants is three independent installs with recovery checks passing and two people still using a verified installation with a named benefit after 14 days. Review their reasons privately before deciding whether to expand the app or focus on the component. This pilot cannot estimate general adoption or deliverability.

참여자는 가입이나 실제 발송 없이 두 압축본을 별도 폴더에서 검증할 수 있습니다. 혼자 설치할 수 있었는지와 사본 손상 시험을 통과했는지 각각 기록하세요. 2주 뒤에도 쓸 이유가 있는지 확인하세요. 실사용자가 없으면 빈 배열을 유지합니다. 집계 도구는 동의 여부와 중복 참여를 확인할 수 없으므로 진행자가 직접 확인하세요.
