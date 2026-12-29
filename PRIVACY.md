# Srebi 개인정보처리방침 · Privacy policy

[한국어](#한국어) · [English](#english)

## 한국어

2026년 12월 20일 시행

Srebi는 개인 도메인의 메일을 내 컴퓨터에 저장하는 오픈소스 앱입니다. Srebi 회원가입은 없습니다. Google Drive 백업은 직접 연결했을 때만 작동합니다.

### 어떤 정보가 어디에 저장되나요?

앱은 메일 주소, 본문, 첨부파일, 초안, 메일함 표시, 도메인 설정을 사용자 기기에 저장합니다. 브라우저의 메일함과 컴퓨터의 복구 사본은 각각 암호화합니다. 브라우저 잠금과 운영체제 계정의 보호 범위는 다릅니다. Srebi 운영자는 사용자의 메일함을 호스팅하지 않습니다.

### Google 계정과 Drive 접근

일반 모드는 Srebi가 등록한 데스크톱 앱을, 독립 모드는 본인의 Google 프로젝트 또는 지정 폴더를 사용합니다. Google 연결 시 기기의 앱이 Google에 직접 인증을 요청합니다. `drive.file` 권한으로 앱에서 만들거나 사용자가 이 앱에 직접 허용한 파일만 접근할 수 있습니다. Gmail 메시지를 읽거나 전체 Drive를 탐색하는 권한을 요청하지 않습니다.

앱은 연결한 계정을 확인하기 위해 Google 계정 이메일 주소를 받습니다. 백업 폴더와 파일의 ID, 이름, 생성 시각, 크기, 소유·공유 상태, 무결성 검사값을 사용해 사본을 업로드하고 다시 내려받아 검증합니다. 연결 정보와 갱신 토큰은 기기 보관함으로 암호화합니다. Google 비밀번호는 Google에만 입력하세요.

### 백업 내용과 보관 기간

기기에 복구 사본으로 저장된 편지, 초안, 첨부, 마지막으로 동기화한 읽음·별표·보관·나중에 보기, 차단 도메인과 발송 취소 시간을 포함합니다. 기기에서 암호화한 뒤 선택한 저장소로 보냅니다. Google 로그인 토큰, 복구 코드, 발신 개인키와 DNS 권한은 제외합니다. 저장소 제공자는 파일 이름, 시각과 크기를 볼 수 있습니다.

자동 백업은 대상별로 마지막 성공 후 24시간이 지났을 때 실행합니다. 새 사본을 다시 검증한 뒤 30일이 지난 관리 대상만 정리합니다. Drive에서는 휴지통으로 보내고 지정 폴더에서는 삭제합니다. 백업 중단, 검증 실패, 연결 해제, 수동 복사 등으로 더 오래 남을 수 있습니다. 별도 보관한 복구 코드를 잃으면 운영자가 대신 복호화할 수 없습니다.

### 정보 제공과 이용 제한

Google에 전송되는 정보는 계정 인증과 사용자가 선택한 Drive 백업·검증·복구·보관 관리에 사용합니다. Google 사용자 데이터를 Srebi 운영 서버로 전송하거나 판매하지 않으며 광고, 신용 평가, 범용 AI 모델 학습에 사용하지 않습니다. Google API에서 받은 정보의 이용 및 다른 앱으로의 전송은 제한적 사용 요건을 포함한 [Google API 서비스 사용자 데이터 정책](https://developers.google.com/terms/api-services-user-data-policy)을 따릅니다.

메일을 보내면 수신인과 해당 메일 서버가 메시지를 받습니다. Cloudflare 수신을 선택하면 Cloudflare가 암호화 전 원문을 처리하고 구성에 따라 암호화한 수신 대기분을 최대 7일 또는 30일간 보관합니다. 별도로 허용한 AI 클라이언트는 허용 범위의 로컬 메일을 처리할 수 있습니다. 로그인 토큰이나 복구 코드를 AI에 제공하지 마세요.

소스, 문서와 설치 파일은 GitHub에서 제공합니다. 별도의 소개 사이트는 Cloudflare Pages를 사용합니다. 두 서비스는 접속 시 IP 주소 등의 정보를 처리할 수 있습니다. GitHub에서 직접 설치하고 저장한 사본을 오프라인으로 복구할 수 있습니다. 저장소나 지원 글에 편지, 토큰 또는 복구 코드를 올리지 마세요.

### 연결 해제와 삭제

앱 설정에서 자동 백업을 일시 정지할 수 있습니다. 사용 중인 모드의 연결 해제 버튼을 누르세요. 소스 폴더에서는 일반 모드에 `npm run backup -- disconnect-standard`, 개인 프로젝트에 `npm run drive -- disconnect`를 사용합니다. 해제하면 해당 기기에서 그 연결의 로그인 토큰을 지웁니다. 다른 계정으로 잘못 백업하지 않도록 일반 모드의 계정 주소는 암호화한 백업 기록에 남습니다. 복구를 위한 일회성 로그인으로는 자동 업로드를 켜지 않습니다. [Google 계정의 연결 관리](https://myaccount.google.com/connections)에서도 권한을 취소하세요. 다른 기기의 연결도 영향을 받을 수 있습니다.

연결 해제로 기존 백업이나 기기 메일이 지워지지는 않습니다. 본인 Drive에서 백업 폴더와 휴지통을, 기기에서는 지정 폴더와 내보낸 파일을 직접 관리하세요. 기기의 메일과 계정 설정은 직접 삭제할 때까지 남습니다. 브라우저 데이터나 앱 데이터 폴더를 지우기 전에는 별도 복구 사본을 확인하세요.

### 문의와 변경 안내

Srebi 유지관리자에게 [GitHub에서 비공개 연락 경로를 요청](https://github.com/rozeta/srebi/issues/new)하거나 Google 동의 화면의 지원 이메일을 이용하세요. 공개 이슈에는 메일 주소, 편지, 인증 파일이나 코드를 올리지 마세요. 중요한 변경 사항은 이 페이지의 시행일과 앱 안내를 통해 알리며, 새 목적으로 Google 데이터를 사용하기 전에 동의를 받습니다.

## English

Effective December 20, 2026

Srebi is an open-source mail app that stores mail for your domain on your computer. You do not need a Srebi account. Google Drive backup is optional and starts only after you connect it.

### Storage on your device

The app stores mail addresses, messages, attachments, drafts, mailbox preferences and domain settings on your device. It encrypts the browser mailbox and local recovery copies separately. The browser lock and operating system account protect different stores. Srebi maintainers do not host your mailbox.

### Google account and Drive access

Standard mode uses the desktop app registered by Srebi. Independent mode uses your own Google project or a folder you select. Your device authenticates directly with Google. The `drive.file` scope limits access to files the app creates and files you explicitly authorize for it. Srebi does not request access to Gmail messages or your entire Drive.

Srebi receives your Google email address to check which account is connected. The app uses backup folder and file IDs, names, timestamps, sizes, ownership and sharing status, and checksums to upload and verify backup copies by downloading them. The device vault encrypts connection details and refresh tokens. Only enter your Google password with Google.

### Backup contents and retention

The app backs up letters, drafts and attachments in local recovery copies, plus the latest synced read, star, archive and snooze markers, blocked domains and send delay. It encrypts the archive on your device before transfer. Google tokens, the recovery code, signing keys and DNS credentials stay out of the archive. Storage providers can see filenames, times and sizes.

Automatic backup runs when 24 hours have elapsed since the last success for a destination. After checking a new copy, Srebi moves managed versions older than 30 days to Drive trash or deletes them from the selected folder. Pauses, errors, disconnection and manual copies can extend retention. Keep the recovery code separately. Maintainers cannot decrypt your backup if you lose it.

### Use and sharing

Google data supports account verification and the backup, verification, recovery and retention tasks you choose. Srebi does not send Google user data to its maintainers’ servers, sell it, or use it for advertising, credit assessment or training general-purpose AI models. Srebi’s use and transfer of information received from Google APIs follows the [Google API Services User Data Policy](https://developers.google.com/terms/api-services-user-data-policy), including its Limited Use requirements.

When you send mail, recipients and their servers receive it. If you enable Cloudflare intake, Cloudflare processes plaintext before encryption and can hold encrypted mail for up to 7 or 30 days depending on configuration. A separately authorized AI client may process local mail you allow it to access. Never provide tokens or recovery codes to an AI client.

GitHub hosts the source code, documentation and release downloads. An optional website is hosted on Cloudflare Pages. These services may process connection data such as your IP address. You can install the app directly from GitHub and restore saved archives offline. Never upload mail, tokens or recovery codes to a repository or support thread.

### Disconnect and delete

Pause automatic backup in the app settings. Use the disconnect button for the mode you connected. From the source directory, use `npm run backup -- disconnect-standard` for Standard or `npm run drive -- disconnect` for your own Google project. Disconnecting removes that device’s stored sign-in token. The encrypted backup history retains the linked Standard account address to prevent sending future copies to a different account. Opening a backup with a one-time login does not turn on uploads. Revoke access under [Google Account connections](https://myaccount.google.com/connections). This may also affect other devices.

Disconnecting leaves existing backups and local mail in place. Manage the backup folder and trash in your own Drive, as well as selected folders and exports on your devices. Local mail and settings remain until you remove them. Check a separate recovery copy before removing browser or app data.

### Contact and changes

Contact the maintainers using the support address on the Google consent screen or [request a private channel on GitHub](https://github.com/rozeta/srebi/issues/new). Keep addresses, messages, credentials and recovery codes out of public issues. We will announce material changes here with an updated effective date and in the app. We will request consent before using Google data for a new purpose.
