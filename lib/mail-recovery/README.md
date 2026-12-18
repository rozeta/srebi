# Verify local mail before remote deletion

A zero-dependency Node.js 22.13+ module and POSIX Maildir reader. Run `node --test recovery.test.mjs` here. No Srebi account, app, domain, cloud service or network. The last test creates a real temporary Maildir, flips a byte, tries links, restores the file and checks that cleanup only occurs after verification.

```js
import { finalize } from './index.mjs'
import { maildir } from './maildir.mjs'

const verify = maildir('/trusted/owner/Maildir')
const result = await finalize({
  read: () => journal.read(immutableKey),
  verify,
  verifyOriginal: r => archive.verifyBytes(r.id),
  remove: r => objects.deleteExactOrConfirmAbsent(r.remote),
  commit: r => journal.compareAndMarkCleared(r)
})
```

Implement journal, archive and objects in the calling application. Read returns a fresh snapshot of one trusted durable record.

```js
{ remote: 'unique-version-123', id: 'new/1723.host', proof: sha256OfSourceBytes,
  original: false, acked: true, cleared: false }
```

- Write and sync the mail and parent directory, verify durable local acceptance, then mark acked. Compute proof on import using the source, persist it separately and protect the journal. The POSIX adapter needs lower case SHA-256 hex of exact raw bytes. A custom verifier can use a keyed 32-byte digest over its own stable representation. Never take keys or paths from message fields.
- Require strict true from each callback. original means a second archived copy needs checking. The receipt is read again before removal. Serialize access to the immutable object and lock local writers through the operation. Use a version-conditional or unique, never-reused remote key. An ambiguous response must not commit. Both removal and commit must tolerate repeats after a crash. Resolve an absent object by its original key, even if it no longer appears in listing results.
- waiting, changed or unverified means no delete request. pending and thrown errors require reconciliation since a deletion may have succeeded. cleared means both adapters confirmed. done means already committed. Never automatically resend mail.
- The Maildir reader accepts a conservative subset of new and cur names. It requires owned, private, stable POSIX directories and regular single-link files. A moved message requires a refreshed trusted journal mapping. No scanning, writing or parsing. Run under the mailbox owner in a tree protected from concurrent hostile writers. Independent checks cannot make filesystem and provider writes atomic. Expiry, loss of the disk, keys or remote version are outside the guarantee.

AGPL-3.0-only. See LICENSE in the distribution. Report security issues privately to the person who supplied your copy. Do not include mail, keys or identifiers.
