# Contributing

Test the recovery component in isolation first. The most useful contributions are small reproducible failure cases, new storage adapters and fixes that preserve existing mail.

1. Use the reviewed source ZIP in a fresh private directory. Never publish a personal installation, working tree, credentials, mail or development logs. Read AGENTS.md and SECURITY.md.
2. Use Node.js 22.13+, Python 3.10+ and OpenSSL. No npm install. Run `npm run onboard`, then `npm test`. Network fixtures must stay on loopback. Use synthetic domains under .test and temporary keys and storage. Do not use real SMTP receivers or change DNS for a test.
3. Include the failing case and the fix. For a new recovery adapter, exercise a missed acknowledgement, changed bytes, changed object identity, a lost deletion response, duplicates and restart. Never map an uncertain SMTP outcome to a retry.
4. Update scripts/files.mjs for each reviewed new source, test or web asset. Keep executable shell files and hidden workflow files in the source archive. Update the service worker when the shell changes. Run `npm run verify:release` to test extracted sources and rebuild both ZIPs. This regenerates local pilot artifacts. It does not publish anything.
5. Send a focused change for review via the agreed project channel. Explain impact, evidence and remaining gaps without personal identifiers or screenshots. Contributions follow AGPL-3.0-only. For possible vulnerabilities follow [SECURITY.md](SECURITY.md) privately.

## Maintainer checklist

- Inspect the full source ZIP including .github, vendored licenses and runtime pins. Use a clean repository. Do not push the development checkout.
- Test the [private reporting channel](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/configuring-private-vulnerability-reporting-for-a-repository) before public release. Set a real response owner. No live reporting channel is asserted by the source archive.
- The included workflow uses read-only checkout without persisted credentials, pinned action revisions and no repository secrets or mail accounts. Review it before enabling Actions. It requests macOS and Linux runners and Node 22.13.0 and 24. The workflow needs network access to provision the runner. Check runner budget. A local pass does not establish a hosted CI pass.
- Compare independent hashes over an authenticated channel. SHA256SUMS alone provides no publisher authentication. Any public repository, tag, signature, release, recruitment or online trial requires separate authorization.

## 기여 순서

새 폴더에서 오프라인 시험을 실행하고 작은 재현 사례부터 추가하세요. 저장·검증·삭제 중 어느 단계가 실패했는지 구분하고, 실제 편지와 비밀값은 공유하지 마세요. 배포 파일 목록을 갱신한 뒤 새 압축본에서 시험하세요. 보안 문제는 공개 이슈에 올리지 마세요.
