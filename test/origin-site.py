"""An independent test mail operator with one normal mailbox and SMTP submission."""
import base64
import hashlib
import importlib.util
import json
import mailbox
import os
from pathlib import Path
import re
import smtplib
import socket
import socketserver
import subprocess
import sys
import threading
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate

os.umask(0o077)
root = Path.cwd()
spec = importlib.util.spec_from_file_location("operator_fixture", Path(__file__).resolve().parents[1] / "selfhost/origin/provider.py")
provider = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provider)
local, mobile = "reader@partner.test", "owner@mobile.test"
site = provider.Origin(root, local, mobile)
signer = root / "dkim.pem"
if not signer.exists():
    subprocess.run(["openssl", "genrsa", "-out", str(signer), "2048"], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "rsa", "-in", str(signer), "-pubout", "-outform", "DER", "-out", "public.der"],
                   check=True, stderr=subprocess.DEVNULL)


def sign(wire):
    head, body = wire.split(b"\r\n\r\n", 1)
    names = b":".join(h.split(b":", 1)[0].lower() for h in re.split(rb"\r\n(?![ \t])", head))
    bh = base64.b64encode(hashlib.sha256(body.rstrip(b"\r\n") + b"\r\n").digest())
    empty = (b"DKIM-Signature: v=1; a=rsa-sha256; d=partner.test; s=fixture; c=simple/simple;\r\n h=" +
             names + b";\r\n bh=" + bh + b"; b=")
    sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", str(signer)], input=head + b"\r\n" + empty)
    return empty + base64.b64encode(sig) + b"\r\n" + wire


def submit(letter, account):
    # Minimal local MSA fixture for smtplib. It accepts exactly the generated
    # fixture and no other envelope or content. It has no external route.
    expected = letter.as_bytes(policy=policy.SMTP)

    class Submission(socketserver.StreamRequestHandler):
        timeout = 5

        def handle(self):
            self.wfile.write(b"220 partner.test ready\r\n")
            for prefix in (b"ehlo device.test", b"mail from:<" + account.encode() + b">",
                           b"rcpt to:<" + mobile.encode() + b">", b"data"):
                if self.rfile.readline(1024).rstrip().lower() != prefix:
                    self.wfile.write(b"550 invalid fixture\r\n")
                    return
                self.wfile.write(b"354 continue\r\n" if prefix == b"data" else b"250 ok\r\n")
            lines = []
            for _ in range(100):
                line = self.rfile.readline(1024)
                if line == b".\r\n":
                    break
                lines.append(line[1:] if line.startswith(b"..") else line)
            assert b"".join(lines) == expected
            site.queue(sign(expected), account)
            self.wfile.write(b"250 accepted at origin\r\n")
            assert self.rfile.readline(40).lower() == b"quit\r\n"
            self.wfile.write(b"221 done\r\n")

    with socketserver.TCPServer(("127.0.0.1", 0), Submission) as msa:
        worker = threading.Thread(target=msa.handle_request, daemon=True)
        worker.start()
        with smtplib.SMTP(*msa.server_address, local_hostname="device.test", timeout=6) as client:
            assert client.send_message(letter) == {}
        worker.join(6)
        assert not worker.is_alive()


def compose(original=None):
    m = EmailMessage(policy=policy.SMTP)
    m["From"] = local
    m["To"] = str(original["From"]) if original else mobile
    m["Subject"] = "Re: " + str(original["Subject"]) if original else "첫 연락"
    m["Date"] = formatdate(usegmt=True)
    m["Message-ID"] = "<reply@partner.test>" if original else "<first@partner.test>"
    if original:
        m["In-Reply-To"] = m["References"] = str(original["Message-ID"])
    m.set_content("답장을 보냈습니다." if original else "처음 보낸 메일입니다.", cte="base64")
    return m


def reply():
    folder = mailbox.Maildir(site.inbox, create=False)
    items = list(folder.iterkeys())
    assert len(items) == 1
    m = BytesParser(policy=policy.default).parsebytes(folder.get_bytes(items[0]))
    assert m["To"] == local and m["From"] == mobile and m["In-Reply-To"] == "<first@partner.test>"
    assert m.get_body().get_content().strip() == "외부에서 회신합니다."
    file = next(m.iter_attachments())
    assert file.get_filename() == "hello.txt" and file.get_payload(decode=True) == b"Hello"
    assert m["DKIM-Signature"] and not m["Reply-To"]
    submit(compose(m), local)
    return {"maildir": len(items), "file": file.get_filename(), "thread": str(m["Message-ID"])}


def report(value):
    print(json.dumps(value), flush=True)


# Negative control. A bound but non-listening endpoint represents no reachable
# recipient MX. No attempts against a carrier or a real mail server.
with socket.socket() as no_mx:
    no_mx.bind(("127.0.0.1", 0))
    try:
        smtplib.SMTP(*no_mx.getsockname(), local_hostname="partner.test", timeout=1)
        raise AssertionError("unexpected listener")
    except (ConnectionRefusedError, TimeoutError) as problem:
        control = type(problem).__name__

# Mail can originate before any HTTPS request by the owner.
if sys.argv[1:] == ["first"]:
    submit(compose(), local)
    other = compose()
    other.replace_header("From", "new-writer@partner.test")
    other.replace_header("Message-ID", "<unexpected@partner.test>")
    other.replace_header("Subject", "새 발신자")
    submit(other, "new-writer@partner.test")
assert site.peek()
server = provider.service(site, "cert.pem", "device.pem", "owner.crt")
thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
thread.start()
report({"port": server.server_port, "control": control, "pending": bool(site.peek())})
try:
    for command in sys.stdin:
        if command.strip() == "reply":
            report(reply())
        elif command.strip() == "stop":
            break
        elif command.strip() == "pending":
            report({"pending": bool(site.peek())})
        else:
            raise ValueError("fixture command")
finally:
    server.shutdown()
    server.server_close()
    thread.join()
