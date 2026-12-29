"""One isolated loopback SMTP peer for black-box protocol testing."""
import base64
import importlib.util
import json
import socket
import ssl
import sys
import threading
from pathlib import Path
from email import policy
from email.parser import BytesParser

spec = importlib.util.spec_from_file_location("postroom_smtp", Path(__file__).resolve().parents[1]/"selfhost/direct/smtp.py")
smtp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smtp)
task = json.load(sys.stdin)
received = []
commands = []
failures = []
v6 = task.get("family") == 6
local = "::1" if v6 else "127.0.0.1"
peer = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET)
peer.bind((local, 0))
peer.listen(1)
peer.settimeout(5)
server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_ctx.load_cert_chain(task["cert"], task["key"])
scenario = task["scenario"]

def serve():
    try:
        conn, _ = peer.accept()
        conn.settimeout(5)
        def send(line):
            conn.sendall((line+"\r\n").encode("ascii"))
        def expect(stream, verb):
            line = stream.readline().decode("ascii").rstrip("\r\n")
            commands.append(line.split(" ")[0])
            assert line.lower().startswith(verb.lower()), (verb, line)
        send("220 mx.test ESMTP")
        plain = conn.makefile("rb")
        expect(plain, "ehlo ")
        if scenario=="plain":
            send("250 mx.test")
            plain.close()
            conn.close()
            return
        send("250-mx.test")
        send("250 STARTTLS")
        expect(plain, "STARTTLS")
        send("220 Begin TLS")
        plain.close()
        try:
            sec = server_ctx.wrap_socket(conn, server_side=True)
        except ssl.SSLError:
            if scenario=="invalid-cert":return
            raise
        with sec:
            conn=sec
            with sec.makefile("rb") as f:
                expect(f, "ehlo ")
                ip = "192.0.2.33" if scenario=="drift" else task["mail"]["source"]
                greetings = {"bare": "250 mx.test Hello "+ip+", welcome", "no-echo": "250 mx.test", "parentheses": "250 mx.test Hello ("+ip+")",
                             "ambiguous": "250 mx.test ["+ip+"] [192.0.2.33]"}
                greetings.update({"port": "250 mx.test Hello ("+ip+":39271)",
                                  "invalid": "250 mx.test Hello [999.0.0.1]",
                                  "ptr": "250 mx.test Hello user.isp.test, welcome",
                                  "capability": "250-mx.test\r\n250 SIZE 12345678"})
                send(greetings.get(scenario, "250 mx.test at your service, ["+ip+"]"))
                if scenario in ("drift","no-echo","expired","invalid","ambiguous","capability") or task["mail"]["action"]=="probe":
                    # Fail if the client discloses a sender or recipient before stopping.
                    rest=f.readline()
                    assert not rest or rest.strip().lower()==b"quit"
                    return
                expect(f,"mail FROM:")
                send("250 sender OK")
                expect(f,"rcpt TO:")
                if scenario=="reject":
                    send("550 5.7.1 policy")
                    return
                send("250 recipient OK")
                expect(f,"DATA")
                send("354 Ready")
                while True:
                    b=f.readline(1002)
                    if b==b".\r\n":break
                    assert b and b.endswith(b"\r\n") and len(b)<=1000
                    received.append(b[1:] if b.startswith(b"..") else b)
                if scenario=="cut":return
                send("451 4.3.0 unavailable" if scenario=="later" else "250 2.0.0 accepted")
                if scenario=="reply":
                    expect(f, "QUIT")
                    send("221 closing")
    except BaseException as e:
        failures.append(repr(e))

thread=threading.Thread(target=serve,daemon=True)
thread.start()
ctx=ssl.create_default_context(cafile=task["cert"])
data={**task["mail"],"ip":local,"mx":"wrong.test" if scenario=="invalid-cert" else "mx.test"}
if scenario == "reply":
    import smtplib
    import mailbox
    from email.message import EmailMessage
    from email.utils import formatdate, make_msgid
    folder = mailbox.Maildir(task["maildir"], factory=lambda f: BytesParser(policy=policy.default).parse(f), create=False)
    original = next(iter(folder))
    reply = EmailMessage(policy=policy.SMTP)
    reply["From"], reply["To"] = original["To"], original["From"]
    reply["Date"] = formatdate(usegmt=True)
    reply["Message-ID"] = make_msgid(domain="receiver.test")
    reply["In-Reply-To"] = reply["References"] = original["Message-ID"]
    reply["Subject"] = "Re: " + str(original["Subject"])
    reply.set_content("편지를 받았습니다.", cte="base64")
    with smtplib.SMTP(local,peer.getsockname()[1],local_hostname="mx.receiver.test",timeout=6) as client:
        client.starttls(context=ctx)
        assert not client.send_message(reply)
    result={"state":"accepted"}
else:
    result=smtp.transact(data,port=peer.getsockname()[1],context=ctx,local_test=True)
thread.join(6)
peer.close()
assert not failures and not thread.is_alive(), failures
result["commands"]=commands
if received:
    raw=b"".join(received)
    msg=BytesParser(policy=policy.default).parsebytes(raw)
    result["wire"]=base64.b64encode(raw).decode("ascii")
    result["subject"]=str(msg["Subject"])
    result["body"]=msg.get_body().get_content().strip()
    result["files"]=[a.get_filename() for a in msg.iter_attachments()]
print(json.dumps(result))
