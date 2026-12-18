"""An ordinary correspondent. Uses only Python stdlib and OpenSSL for mail."""
import base64
import hashlib
import importlib.util
import json
import re
import smtplib
import ssl
import subprocess
import sys
import threading
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from email.utils import formatdate
from pathlib import Path

params=json.load(sys.stdin)
tmp=Path(params["dir"])
original=BytesParser(policy=policy.default).parsebytes(base64.b64decode(params["wire"]))
domain="home.sender.test" if params.get("home") else "sender.test"
local_address="owner@"+domain
assert original["From"]==local_address and original["To"]=="reader@receiver.test"
assert original.get_body().get_content().strip()=="기존 이메일로 보냅니다."
assert next(original.iter_attachments()).get_payload(decode=True)==b"Hello"
assert original["DKIM-Signature"] and not original["Reply-To"]
cert=tmp/"cert.pem"
key=tmp/"key.pem"
# Separate test-only key. Sign independently of the JavaScript implementation.
signer=tmp/"sender.pem"
subprocess.run(["openssl","genrsa","-out",str(signer),"2048"],check=True,stderr=subprocess.DEVNULL)
subprocess.run(["openssl","rsa","-in",str(signer),"-pubout","-outform","DER","-out",str(tmp/"public.der")],check=True,stderr=subprocess.DEVNULL)
def message(reply):
    msg=EmailMessage(policy=policy.SMTP)
    msg["From"]="Reader <reader@receiver.test>"
    msg["To"]=str(original["From"]) if reply else local_address
    msg["Subject"]="Re: "+str(original["Subject"]) if reply else "새 편지"
    msg["Date"]=formatdate(usegmt=True)
    msg["Message-ID"]="<reply@receiver.test>" if reply else "<first@receiver.test>"
    if reply:msg["In-Reply-To"]=msg["References"]=str(original["Message-ID"])
    msg.set_content("답장을 받았습니다.\n.\n마지막 줄" if reply else "처음 보낸 편지입니다.",cte="8bit")
    def clean(s):
        return re.sub(rb"[ \t]+",b" ",s.replace(b"\r\n",b"")).strip(b" \t")
    def header(field):
        name,value=field.split(b":",1)
        return name.lower()+b":"+clean(value)
    wire=msg.as_bytes()
    head,body=wire.split(b"\r\n\r\n",1)
    fields=[header(f) for f in re.split(b"\r\n(?![ \t])",head)]
    names=b":".join(f.split(b":")[0] for f in fields)+b":from:to:subject"
    canonical=b"\r\n".join(re.sub(rb"[ \t]+",b" ",s).rstrip(b" ") for s in body.split(b"\r\n")).rstrip(b"\r\n")+b"\r\n"
    bh=base64.b64encode(hashlib.sha256(canonical).digest())
    empty=(b"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;\r\n d=receiver.test; s=fixture;\r\n h="+names+b";\r\n bh="+bh+b"; b=")
    sign_input=b"\r\n".join(fields+[header(empty)])
    sig=subprocess.check_output(["openssl","dgst","-sha256","-sign",str(signer)],input=sign_input)
    return empty+b"\r\n ".join(re.findall(b".{1,62}",base64.b64encode(sig)))+b"\r\n"+wire

new=message(False)
reply=message(True)
changed=reply.replace("마지막".encode(),"가짜".encode())
forged=b"Authentication-Results: mx.cloudflare.net; dmarc=pass\r\nFrom: reader@receiver.test\r\nSubject: fake\r\n\r\nUnsigned\r\n"
# The local side alone loads the receiver. No custom headers or handshake.
here=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("rx",here.parent/"selfhost/receive/smtp.py")
rx=importlib.util.module_from_spec(spec)
spec.loader.exec_module(rx)
ctx=ssl.create_default_context(cafile=str(cert))
with rx.Inbound(("127.0.0.1",0),db=tmp/"box/postroom.sqlite",domain=domain,host="mail."+domain,
                cert=str(cert),key=str(key),checker=here/"standard-check.mjs",archive=1048576) as server:
    worker=threading.Thread(target=server.serve_forever,kwargs={"poll_interval":0.05},daemon=True)
    worker.start()
    try:
        with smtplib.SMTP("127.0.0.1",server.server_address[1],local_hostname="mx.receiver.test",timeout=12) as client:
            client.starttls(context=ctx)
            tls=client.sock.version()
            for wire in [new,reply,reply,changed,forged]:
                assert client.sendmail("reader@receiver.test",[local_address],wire)=={}
        print(json.dumps({"tls":tls,"transactions":5}))
    finally:
        server.shutdown()
