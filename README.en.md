# Srebi · Open-source email for your own domain

[한국어](README.md) · [Get the latest release](https://github.com/rozeta/srebi/releases/latest) · [Installation](INSTALL.md) · [Backup and recovery](BACKUP.md) · [MCP guide](AI.md)

Keep personal email on your computer, back it up to a folder or Google Drive, and read recovered messages without a Srebi server. Srebi is a developer preview under [AGPL-3.0-only](LICENSE). The app interface is in Korean. Start with a secondary address.

## How can I use a custom domain for email for free?

If you already own a domain and only need incoming mail, [forward it to Gmail](https://rozeta.github.io/custom-domain-email/en/#forward) with Cloudflare Email Routing. Check where your existing MX records point before switching. To [reply from the same address](https://rozeta.github.io/custom-domain-email/en/#send), you also need an authorized sender.

For a local inbox, [try Srebi and its recovery tools](https://rozeta.github.io/custom-domain-email/en/#local). The software is free. Direct SMTP depends on your network and the receiving server. Budget separately for domain renewals, an outgoing service if needed and usage above free quotas. [Choose a setup and download a checklist](https://rozeta.github.io/custom-domain-email/en/#tool).

## Can an AI coding assistant install it?

Give your assistant this prompt.

> Install Srebi from https://github.com/rozeta/srebi using INSTALL.md. Verify the release checksums, preserve existing data and browser pairing, and show me the local setup and backup options. Leave pairing, Google consent and recovery codes to me.

For the reviewed source ZIP, use Node.js 22.13+ and Python 3.10+ available as python3. No dependency install is needed. From the extracted folder run `node scripts/quickstart.mjs --check --json`, then `node scripts/quickstart.mjs --json`. The owner opens the local guide URL within five minutes. AI mail access is a separate opt-in.

| Goal | What to use |
| --- | --- |
| Try the workflow before connecting a domain | Run `npm run proof` from source for a loopback test |
| Start the app | Apple Silicon Mac, Windows x64 or Debian-based Linux amd64 [desktop download](https://github.com/rozeta/srebi/releases/latest) |
| macOS blocks the app | Keep security protections enabled. Use [reviewed source and the Mac configuration option](INSTALL.md#mac-source) |
| Restore mail after losing a computer | Download `srebi-recovery.zip`, verify its checksum and open `Srebi-Recovery.html` offline with your backup and separate code |
| Use a coding assistant | Configure the [local MCP server](AI.md) with specific permissions. Review drafts and send them yourself |

## How do receiving and sending work?

You control the domain. Optional [Cloudflare intake](selfhost/cloud/README.md) temporarily holds encrypted incoming mail for up to 30 days in general mode. Cloudflare processes plaintext first. Open Srebi before expiry. The app verifies a local recovery copy before requesting remote deletion. The alternative [direct receiver](selfhost/receive/README.md) requires a reachable mail server.

Direct delivery uses SMTP. Your provider must permit it, TCP port 25 must work, and recipient servers may reject a message. A working inbox alone does not establish outbound delivery. Check the [compatibility report](COMPATIBILITY.md) before changing your domain. Domain fees and provider charges can apply.

## Can I restore without Google or Srebi?

Yes, if you kept both the encrypted archive and the recovery code. The independent tool exports messages as EML with attachments. It cannot restore domain ownership, third-party accounts or DKIM keys. A Google login alone cannot unlock a backup on a replacement device.

Daily backups run while the app is open. An empty mailbox waits for its first letter. The Google option requests only `drive.file` for files created by or explicitly shared with the app. It does not read Gmail. See the [privacy policy](PRIVACY.md#english) and [security policy](SECURITY.md).
