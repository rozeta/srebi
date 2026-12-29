"""Rebuild both release artifacts from isolated copies. Never run an uploaded ZIP."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
VERSION = json.loads((ROOT / "package.json").read_text())["version"]
if not re.fullmatch(r"\d+\.\d+\.\d+", VERSION):
    raise ValueError("Invalid version")
OUTPUT = Path("outputs", "Srebi-" + VERSION + "-pilot")
NAMES = ("srebi-source.zip", "mail-recovery.zip", "srebi-recovery.zip", "README.md", "PILOT.md", "SHA256SUMS")
FORBIDDEN = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|(?<![\w])pr1\.[A-Za-z0-9+/]{50,}|(?:ghp_|github_pat_|CLOUDFLARE_API_TOKEN=|GOCSPX-|1//)[\w-]{24,}")


def require(ok):
    if not ok:
        raise ValueError("Package check failed")


def unpack(path, dest, library=False):
    with ZipFile(path) as z:
        require(z.testzip() is None and len(z.namelist()) == len(set(z.namelist())))
        if library:
            require(set(z.namelist()) == {"LICENSE", "README.md", "index.mjs", "maildir.mjs", "package.json", "recovery.test.mjs"})
        for item in z.infolist():
            name = item.filename
            file = Path(name)
            require(not file.is_absolute() and "\\" not in name and ".." not in file.parts)
            require(not set(file.parts).intersection({"session", "outputs", "postroom-data", ".git", ".wrangler", ".openai", "node_modules"}))
            require(file.name not in {"srebi-desktop.json","google-desktop.json"} and not file.name.startswith("client_secret"))
            require(not name.endswith((".sqlite", ".key", ".pem", ".eml", ".sealed", ".pr", ".env")))
            require((item.external_attr >> 16) & 0o170000 == 0o100000)
            expected = ROOT / ("lib/mail-recovery" if library and name != "LICENSE" else "") / file
            data = z.read(item)
            require(data == expected.read_bytes() and not FORBIDDEN.search(data))
            target = dest / file
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as out:
                out.write(data)
            target.chmod((item.external_attr >> 16) & 0o777)
        print(path.name, len(z.namelist()), "verified files", flush=True)


def verify_recovery(archive, folder):
    names = {"Srebi-Recovery.html", "restore.mjs", "BACKUP.md", "PRIVACY.md", "LICENSE"}
    with ZipFile(archive) as z:
        require(z.testzip() is None and len(z.infolist()) == len(names) and set(z.namelist()) == names)
        for name in names:
            contents = z.read(name)
            require(contents == (folder / name).read_bytes() and not FORBIDDEN.search(contents))
    print(archive.name, len(names), "offline recovery files verified", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="srebi-check-") as tmp:
        base = Path(tmp).resolve()
        env = {k: os.environ[k] for k in ("PATH", "LANG", "SystemRoot", "SYSTEMROOT", "ComSpec") if k in os.environ}
        home = base / "home"
        home.mkdir(mode=0o700)
        env.update(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(base), TEMP=str(base), TMP=str(base),
                   npm_config_offline="true", npm_config_audit="false", npm_config_update_notifier="false",
                   PYTHONDONTWRITEBYTECODE="1")

        def run(cwd, *args):
            subprocess.run(args, cwd=cwd, env=env, check=True, timeout=360)

        run(ROOT, "node", "scripts/release.mjs")
        source, library = base / "source", base / "library"
        out = ROOT / OUTPUT
        unpack(out / NAMES[0], source)
        unpack(out / NAMES[1], library, True)
        run(library, "node", "--test", "recovery.test.mjs")
        run(source, "node", "scripts/onboard.mjs")
        run(source, "node", "--test", *sorted(str(p.relative_to(source)) for p in (source / "test").glob("*.test.mjs")))
        run(source, "node", "scripts/rescue-kit.mjs")
        verify_recovery(out / "srebi-recovery.zip", source / "outputs/Srebi-Recovery")
        run(source, "node", "scripts/build.mjs")
        run(source, "node", "scripts/release.mjs")
        for name in NAMES:
            require((source / OUTPUT / name).read_bytes() == (out / name).read_bytes())
        for alias in ("srebi-starter.zip", "postroom-starter.zip"):
            require((source / "public/downloads" / alias).read_bytes() == (out / NAMES[0]).read_bytes())
        for line in (out / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            require(name in NAMES and hashlib.sha256((out / name).read_bytes()).hexdigest() == digest)
        print("Three ZIPs, instructions, manifests and installer aliases are byte-identical.")


if __name__ == "__main__":
    main()
