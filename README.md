# 스레비 Srebi · 개인 도메인 메일과 암호화 백업

[English guide](README.en.md) · [설치](INSTALL.md) · [백업과 복구](BACKUP.md) · [AI 연동](AI.md) · [다운로드](https://github.com/rozeta/srebi/releases/latest)

**스레비는 개인 도메인으로 받은 메일을 내 컴퓨터에 보관하는 오픈소스 앱입니다.** 앱을 켜 두면 편지와 첨부를 암호화해 매일 내 폴더나 Google Drive에 백업합니다. 사본과 별도의 복구 코드가 있으면 스레비 없이도 메일을 EML 파일로 꺼낼 수 있습니다.

## 개인 도메인으로 무료 이메일 만드는 법

이미 도메인이 있다면 `hello@example.com` 같은 주소로 무엇을 할지 먼저 정하세요. [내 조건에 맞는 설정 찾기](https://rozeta.github.io/custom-domain-email/#tool)에서 설치 없이 체크리스트를 받을 수 있습니다.

- **Gmail에서 받기** — [Cloudflare Email Routing으로 무료 전달 설정하기](https://rozeta.github.io/custom-domain-email/#forward). 기존 메일이 있다면 MX를 바꾸기 전에 현재 수신처부터 확인하세요.
- **같은 주소로 답장하기** — [발신 주소와 SMTP 설정 확인하기](https://rozeta.github.io/custom-domain-email/#send). 수신 전달만 설정하면 답장에 개인 Gmail 주소가 표시될 수 있습니다.
- **메일과 첨부를 내 컴퓨터에 보관하기** — [스레비로 수신하고 백업하기](https://rozeta.github.io/custom-domain-email/#local). 앱은 무료입니다. 직접 발신에는 통신사의 허용과 TCP 25번 포트 연결이 필요하며 상대 서버가 거절할 수 있습니다.

도메인 구입·갱신, 별도 발신 서비스와 무료 사용량 초과 비용은 따로 확인하세요.

> **AI에게 설치 맡기기**　https://github.com/rozeta/srebi 의 INSTALL.md에 따라 스레비를 설치해 줘. 배포 파일을 검증하고 기존 메일과 브라우저를 유지해 줘. 백업 설정 화면까지 안내해 줘. 최초 등록과 Google 동의는 내가 할게.

Srebi is a local-first, open-source email app for custom domains with encrypted backups, offline EML recovery and optional MCP tools for Codex and Claude. The [desktop builds](https://github.com/rozeta/srebi/releases/tag/v0.19.1) include optional Google Drive backup. [Source setup](INSTALL.md), [privacy](PRIVACY.md#english), [MCP](AI.md) and [offline recovery](BACKUP.md) are available here.

## 0.19.1 설치 파일 · Downloads

| 내 환경 | GitHub에서 받기 | 시작 방법 |
| --- | --- | --- |
| Mac · Apple Silicon | [Mac용 DMG](https://github.com/rozeta/srebi/releases/download/v0.19.1/Srebi-0.19.1-mac-arm64.dmg) | 응용 프로그램 폴더에 복사 |
| Windows · x64 | [Windows 설치 파일](https://github.com/rozeta/srebi/releases/download/v0.19.1/Srebi-0.19.1-windows-x64-setup.exe) | 설치 후 시작 메뉴에서 실행 |
| Debian 계열 Linux · amd64 | [Linux용 DEB](https://github.com/rozeta/srebi/releases/download/v0.19.1/srebi_0.19.1-1_amd64.deb) | 패키지 관리자로 설치 |
| 개발자 · AI 코딩 도구 | [소스 ZIP](https://github.com/rozeta/srebi/releases/download/v0.19.1/srebi-source.zip) | [설치 가이드](INSTALL.md) |
| 백업만 열기 | [독립 복구 ZIP](https://github.com/rozeta/srebi/releases/download/v0.19.1/srebi-recovery.zip) | 압축을 풀고 `Srebi-Recovery.html` 열기 |

[SHA-256 체크섬](https://github.com/rozeta/srebi/releases/download/v0.19.1/SHA256SUMS)과 비교한 뒤 실행하세요. [설치와 업데이트 안내](desktop/README.md) · [개인정보처리방침](PRIVACY.md) · [보안 제보](SECURITY.md)

개발자 시험판입니다. Mac 앱은 자체 서명했고 Apple 공증은 받지 않았습니다. Windows와 Linux 설치 파일도 공식 배포자 서명이 없습니다. 운영체제 경고를 존중하고 우선 보조 주소로 시험하세요. 기존 브라우저 메일함은 데스크톱과 별도입니다. 업그레이드할 때 원래 폴더와 키, 등록된 브라우저를 유지하세요.

## 첫 백업과 복구

1. **설정 → 메일함과 보안 → 자동 백업과 재해 복구**에서 저장할 곳을 고르세요. 공식 설치 파일에서는 Google 계정으로 연결하거나 내 폴더에 저장할 수 있습니다. 소스에서는 내 폴더나 본인의 Google 프로젝트를 사용합니다. Mac에서 공식 앱을 함께 설치했다면 [소스로 Google 일반 모드](INSTALL.md#mac-source)도 쓸 수 있습니다.
2. 첫 백업이 검증되면 **복구 코드 파일과 독립 복구 ZIP을 별도 매체에 보관**하세요. 앱은 실행 중 하루 한 번 백업합니다. Drive에는 암호화한 파일을 저장하며 Gmail 읽기 권한을 요청하지 않습니다.
3. 기기를 잃어버렸다면 백업 파일과 별도로 보관한 코드를 준비하세요. 복구 도구는 인터넷 없이 메일과 첨부를 열고 EML로 내보낼 수 있습니다. 도메인 권한과 서명 키는 별도입니다. [백업·복구 안내](BACKUP.md) · [개인정보처리방침](PRIVACY.md#한국어)

## 처음 설치할 때 자주 묻는 질문

**구글 계정만 있으면 복구되나요?** 새 컴퓨터에서는 복구 코드도 필요합니다. Google에 연결하지 않아도 폴더 백업과 오프라인 복구를 사용할 수 있습니다.

**처음에 백업 파일이 왜 없나요?** 빈 메일함은 첫 편지를 기다립니다. 앱을 실행할 때와 실행 중 15분마다 백업 시점을 확인합니다. 설정에 마지막 검증 시각과 편지 수가 표시되는지 확인하세요.

**도메인만 있으면 어디서나 발송할 수 있나요?** 수신과 발신에는 각각 설정이 필요합니다. 직접 발신은 회선의 SMTP 허용 여부와 상대 서버의 정책에 영향을 받습니다. [송수신 시험 기록](COMPATIBILITY.md)을 확인하세요.

**메일을 AI에게 전부 공개해야 하나요?** 설치하면 메일 권한은 꺼져 있습니다. [MCP 권한](AI.md)을 직접 선택하고 초안은 사람이 검토해 보냅니다.

## Run from source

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
