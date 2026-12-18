# Srebi · local-first email for your own domain

[한국어](https://srebi.com/) · [English](https://srebi.com/en/) · [Downloads](https://github.com/rozeta/srebi/releases/latest) · [Install with AI](INSTALL.md) · [MCP](AI.md) · [Delivery evidence](COMPATIBILITY.md)

**0.18 developer alpha** for individuals who want a custom-domain inbox on their own computer. No Srebi account. Optional Cloudflare inbound mail, experimental direct SMTP and a local MCP server for supervised drafts. No promise of inbox placement. Use a secondary address.

## AI에게 설치 맡기기

> 스레비 메일을 설치해 줘. https://github.com/rozeta/srebi 의 INSTALL.md를 따라 공식 배포본을 검증하고 기존 메일과 설정을 유지한 채 로컬 앱만 실행해 줘.

In a reviewed source release, use Node.js 22.13+ and Python 3.10+ (`python3`). No npm install.

```sh
npm run srebi
```

Open the printed loopback address in your trusted browser within five minutes for first pairing. For agents use `node scripts/quickstart.mjs --json`. The command checks your setup and MCP connectivity. Mail access, external checks, DNS changes and real letters require separate approval.

## What makes recovery different?

**Check the local recovery copy before deleting remote mail.** Cloudflare can hold encrypted incoming mail while your computer is off. When you reconnect, Srebi imports it, waits for local storage and verifies the recovery copy before requesting remote deletion.

**내 컴퓨터가 꺼진 동안 받은 메일을 다시 켤 때 내려받습니다.** 로컬 저장과 복구 사본을 확인한 뒤 원격 삭제를 요청합니다. 수신 업체는 암호화 전 원문을 처리합니다. 일반 수신은 최대 30일, 지정 발신자 시험은 최대 7일간 임시 보관합니다. 만료와 기기 분실에 대비해 별도 백업을 유지하세요.

## Try it offline • 도메인 없이 시험하기

Use Node.js 22.13+, npm, Python 3.10+ as python3, and OpenSSL. No dependency install, real mailbox, public DNS or provider login. From the extracted folder run

```sh
npm run onboard
```

This runs a real file corruption test on POSIX, simulated recovery after interruption, and local encrypted mail intake. [Standalone recovery library and Maildir example](lib/mail-recovery/README.md) · [Failure scenarios](CONTINUITY.md) · [Receiver compatibility](COMPATIBILITY.md)

## Start locally • 내 주소로 시작하기

1. Extract into a private directory. On macOS use the login Keychain, on Windows the local Windows key store. For new Linux installs the quickstart command creates a separate key under `~/.config/srebi/keys`. For an existing manually supplied key set `POSTROOM_VAULT_KEY_FILE` to the absolute path of an owner-only file containing exactly 32 random bytes outside this folder and the data folder. Keep it safe. [Storage and migration](GUIDE.md#quick-start)
2. Run `npm run srebi`. Open the printed loopback URL in your own browser. Keep the original browser profile, origin and postroom-data when upgrading. Do not reset pairing.
3. 앱의 **설정 → 설치 가이드**에서 다음 단계를 확인하세요. 보조 도메인의 TXT 소유권 확인 후 주소를 만드세요. 기존 MX와 발신 정책을 보존하세요. [Cloudflare 수신 설정과 비용](selfhost/cloud/README.md)
4. [개별 발신](selfhost/direct/README.md)은 선택 사항입니다. 통신사가 직접 SMTP를 허용하는 회선에서 한 통씩 검토하세요. DKIM 발신에는 DNS 편집 토큰이 필요 없습니다. [제한형 임시 SPF](selfhost/gate/README.md)는 별도 운영 실험입니다.

Outbound SMTP is experimental. TCP 25, source verification, PTR, DNS and recipient policy can prevent delivery. A matching public IP over HTTPS alone is insufficient. A server can accept a message and later return it. Never assume Inbox placement. Use a secondary address for evaluation.

## 메일 점검과 백업

**메일 점검 → 예방 점검**에서 직접 수신 인증서, 디스크와 복구 사본 한도, 임시 SPF 정리 지연을 확인할 수 있어요. 선택한 주소만 한 번 또는 하루 한 번 공개 DNS를 확인합니다. 자동 조회는 기본으로 꺼져 있어요. 암호화 백업은 별도 저장소에 내려받은 뒤 전체 조각을 선택해 비교하세요. 파일 대조 기록은 현재 브라우저에만 남습니다.

[Full guide • 상세 안내](GUIDE.md) · [AI permissions](AI.md) · [Security](SECURITY.md) · [Contribute](CONTRIBUTING.md) · [Local pilot](PILOT.md) · [AGPL-3.0-only](LICENSE)
