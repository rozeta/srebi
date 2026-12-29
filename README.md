# Srebi · 내 도메인으로 쓰는 로컬 메일

개인 도메인의 메일을 내 컴퓨터에서 관리하고, 암호화한 사본을 내 폴더나 Google Drive에 저장합니다. **스레비 가입 없이 GitHub에서 설치하고, 앱이 없어도 백업을 열 수 있습니다.**

Srebi is a local mail app for your own domain. The [desktop builds](https://github.com/rozeta/srebi/releases/tag/v0.19.0) include optional Google Drive backup. [Source setup](INSTALL.md), [privacy](PRIVACY.md#english), [MCP](AI.md) and [offline recovery](BACKUP.md) are available here.

## 0.19.0 설치 파일 · Downloads

| 내 환경 | GitHub에서 받기 | 시작 방법 |
| --- | --- | --- |
| Mac · Apple Silicon | [Mac용 DMG](https://github.com/rozeta/srebi/releases/download/v0.19.0/Srebi-0.19.0-mac-arm64.dmg) | 응용 프로그램 폴더에 복사 |
| Windows · x64 | [Windows 설치 파일](https://github.com/rozeta/srebi/releases/download/v0.19.0/Srebi-0.19.0-windows-x64-setup.exe) | 설치 후 시작 메뉴에서 실행 |
| Debian 계열 Linux · amd64 | [Linux용 DEB](https://github.com/rozeta/srebi/releases/download/v0.19.0/srebi_0.19.0-1_amd64.deb) | 패키지 관리자로 설치 |
| 개발자 · AI 코딩 도구 | [소스 ZIP](https://github.com/rozeta/srebi/releases/download/v0.19.0/srebi-source.zip) | [설치 가이드](INSTALL.md) |
| 백업만 열기 | [독립 복구 ZIP](https://github.com/rozeta/srebi/releases/download/v0.19.0/srebi-recovery.zip) | 압축을 풀고 `Srebi-Recovery.html` 열기 |

[SHA-256 체크섬](https://github.com/rozeta/srebi/releases/download/v0.19.0/SHA256SUMS)과 비교한 뒤 실행하세요. [설치와 업데이트 안내](desktop/README.md) · [개인정보처리방침](PRIVACY.md) · [보안 제보](SECURITY.md)

개발자 시험판입니다. Mac 앱은 자체 서명했고 Apple 공증은 받지 않았습니다. Windows와 Linux 설치 파일도 공식 배포자 서명이 없습니다. 운영체제 경고를 존중하고 우선 보조 주소로 시험하세요. 기존 브라우저 메일함은 데스크톱과 별도입니다. 업그레이드할 때 원래 폴더와 키, 등록된 브라우저를 유지하세요.

## 첫 백업과 복구

1. **설정 → 메일함과 보안 → 자동 백업과 재해 복구**에서 저장할 곳을 고르세요. 공식 설치 파일에서는 Google 계정으로 연결하거나 내 폴더에 저장할 수 있습니다. 소스로 실행하면 내 폴더 또는 본인의 Google 프로젝트를 쓸 수 있습니다.
2. 첫 백업이 검증되면 **복구 코드 파일과 독립 복구 ZIP을 별도 매체에 보관**하세요. 앱은 실행 중 하루 한 번 백업합니다. Drive에는 암호화한 파일을 저장하며 Gmail 읽기 권한을 요청하지 않습니다.
3. 기기를 잃어버렸다면 백업 파일과 별도로 보관한 코드를 준비하세요. 복구 도구는 인터넷 없이 메일과 첨부를 열고 EML로 내보낼 수 있습니다. 도메인 권한과 서명 키는 별도입니다. [백업·복구 안내](BACKUP.md) · [개인정보처리방침](PRIVACY.md#한국어)

## AI에게 설치 맡기기

> https://github.com/rozeta/srebi 의 INSTALL.md를 읽고 GitHub 릴리스에서 스레비를 설치해 줘. 체크섬을 검증하고 기존 데이터와 등록된 브라우저를 유지해 줘. Google 로그인 백업을 쓰려면 내 운영체제용 공식 설치 파일을 선택해 줘. 최초 연결과 계정 권한 승인은 내가 직접 할게.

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
