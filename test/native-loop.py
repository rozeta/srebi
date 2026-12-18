"""Two ordinary STARTTLS sessions, using only local sockets and temporary stores."""
from email.message import EmailMessage
from email.utils import formatdate
from email import policy
import importlib.util
import base64
import json
from pathlib import Path
import smtplib
import socket
import ssl
import sys
from contextlib import closing
import threading

def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).resolve().parents[1]/filename)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

rx=load("native_in","selfhost/receive/smtp.py")
tx=load("native_out","selfhost/direct/smtp.py")
spec=json.load(sys.stdin)
root=Path(spec["dir"])
job=spec["job"]
assert job["action"]=="deliver" and job["from"]=="hello@sender.test" and job["to"]=="reader@receiver.test"
local="127.0.0.1"
cert=root/"cert.pem";key=root/"key.pem"
ctx=ssl.create_default_context(cafile=str(cert))
def open_box(domain):
    addr=(local,0);listener=None
    if domain=="sender.test":
        # The test parent holds an ephemeral loopback listener and transfers it
        # directly. This does not imply an OS service has been registered.
        listener=socket.socket()
        listener.bind(addr);listener.listen(5);addr=listener.getsockname()
        for wrong in [("0.0.0.0",addr[1]),(local,25),("127.0.0.2",addr[1])]:
            try:rx.validate_listener(listener,wrong)
            except ValueError:continue
            raise AssertionError("Unexpected listening socket accepted")
    return rx.Inbound(addr,db=root/(domain+".sqlite"),domain=domain,host="mail."+domain,cert=str(cert),key=str(key),inherited=listener)
def launch(server):
    worker=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":0.05},daemon=True)
    worker.start()
def client(server):
    return smtplib.SMTP(local,server.server_address[1],local_hostname="mail.receiver.test",timeout=8)
def tls_client(server):
    c=client(server);c.starttls(context=ctx);c.ehlo()
    return c
def single(db):
    with closing(rx.connect(db)) as conn:
        rows=conn.execute("SELECT payload FROM incoming").fetchall()
        assert len(rows)==1
        return json.loads(rows[0][0])

with open_box("sender.test") as alice, open_box("receiver.test") as bob:
    launch(alice);launch(bob)
    try:
        with client(alice) as c:
            c.ehlo();plain=c.mail(job["to"])[0]
            assert plain==530
        with tls_client(alice) as c:
            assert c.mail(job["to"])[0]==250
            foreign=c.rcpt("nobody@external.test")[0]
            unknown=c.rcpt("missing@sender.test")[0]
            assert foreign==550 and unknown==550
            assert c.rcpt(job["from"])[0]==250
            assert c.rcpt(job["from"])[0]==452
            assert c.data(b"Bad headers\r\n\r\nBody\r\n")[0]==554
        result=tx.transact(dict(job,ip=local,source=local),port=bob.server_address[1],context=ctx,local_test=True)
        assert result["state"]=="accepted"
        first=single(bob.db)
        assert first["body"].strip()=="기존 이메일로 보냅니다." and first["attachments"]
        reply=EmailMessage(policy=policy.SMTP)
        reply["From"]=job["to"];reply["To"]=first["from"];reply["In-Reply-To"]=first["messageId"]
        reply["Subject"]="Re: "+first["subject"];reply["Date"]=formatdate(usegmt=True)
        reply["Message-ID"]="<return@receiver.test>"
        reply.set_content("답장을 받았습니다.\n.\n마지막 줄",cte="8bit")
        for file in first["attachments"]:
            reply.add_attachment(base64.b64decode(file["data"], validate=True),
                                 maintype="application", subtype="octet-stream", filename=file["name"])
        # The retry must be an identical wire message. send_message otherwise
        # generates a fresh multipart boundary on a copy at each invocation.
        reply.set_boundary("postroom-static-loopback-retry")
        # Standard library client has no access to Postroom signing or HMTP.
        with tls_client(alice) as c:
            tls=c.sock.version()
            assert not c.send_message(reply)
            assert not c.send_message(reply)
        second=single(alice.db)
        assert second["body"].splitlines()==["답장을 받았습니다.",".","마지막 줄"]
        assert second["transport"]=="smtp-in" and "deliveredTo" not in second
        # An importer may report an alias but cannot bypass mailbox validation.
        alias="reader@reply.receiver.test"
        wire=b"From: owner@sender.test\r\nDelivered-To: misleading@external.test\r\n\r\nvia alias\r\n"
        alias_db=root/"import-test.sqlite"
        alias_db.touch()
        with closing(rx.connect(bob.db)) as src, closing(rx.connect(alias_db)) as dst:
            src.backup(dst)
        def deliver(recipient,addr):
            return rx.record(alias_db,"receiver.test",recipient,wire,delivered_to=addr)
        assert deliver("unknown@receiver.test",alias).startswith("550 ")
        assert deliver(job["to"],alias+"\r\nX-Test: 1").startswith("554 ")
        assert deliver(job["to"],alias).endswith(" Stored")
        assert deliver(job["to"],alias).endswith(" Already stored")
        with closing(rx.connect(alias_db)) as db:
            rows=[json.loads(row[0]) for row in db.execute("SELECT payload FROM incoming WHERE address=?",(job["to"],))]
            imported=[row for row in rows if "deliveredTo" in row]
            assert len(imported)==1 and imported[0]["deliveredTo"]==alias
            assert imported[0]["authentication"]=="unverified" and imported[0]["transport"]=="email-routing"
        # Exercise storage failure only in a temporary database after the reply.
        with closing(rx.connect(alice.db)) as conn:
            conn.execute("CREATE TRIGGER fail_test BEFORE INSERT ON incoming BEGIN SELECT RAISE(ABORT,'test'); END;")
        with tls_client(alice) as c:
            c.mail(job["to"]);c.rcpt(job["from"])
            failed=c.data(b"From: reader@receiver.test\r\nSubject: storage check\r\n\r\nnot committed\r\n")[0]
            assert failed==451
        single(alice.db)
        print(json.dumps(dict(sent=result,reply=second["subject"],tls=tls,unknown=unknown,foreign=foreign,plain=plain,writeFailure=failed,
                              messages=1,receivers=2,inheritedSocket='local-only')))
    finally:
        alice.shutdown();bob.shutdown()
