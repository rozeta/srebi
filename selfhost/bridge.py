#!/usr/bin/env python3
"""Postfix handoff; run with Python 3.10+ on the operator's SMTP host."""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

BASE = os.environ.get("POSTROOM_URL","http://127.0.0.1:4317").rstrip("/")
TOKEN = os.environ.get("POSTROOM_BRIDGE_KEY","")
SENDMAIL = os.environ.get("POSTROOM_SENDMAIL","/usr/sbin/sendmail")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return None

def call(path,data=None):
    dest=urllib.parse.urlsplit(BASE)
    if not TOKEN or (dest.scheme!="https" and not (dest.scheme=="http" and dest.hostname in ("127.0.0.1","localhost"))):
        raise ValueError("Set POSTROOM_BRIDGE_KEY and use HTTPS or loopback.")
    headers={"Authorization":"Bearer "+TOKEN,"Content-Type":"application/json"}
    if os.environ.get("POSTROOM_SITE_ACCESS"):
        headers["OAI-Sites-Authorization"]="Bearer "+os.environ["POSTROOM_SITE_ACCESS"]
    req=urllib.request.Request(BASE+"/api/v1/bridge/"+path,headers=headers,data=json.dumps(data).encode() if data is not None else None)
    with urllib.request.build_opener(NoRedirect).open(req,timeout=20) as r:
        return json.load(r)

def handoff(job):
    msg=EmailMessage(); msg["From"]=job["from"];msg["To"]=job["to"];msg["Subject"]=job["subject"]
    from email.utils import formatdate
    msg["Date"]=formatdate(localtime=False)
    msg["Message-ID"]="<"+job["id"]+"@"+job["from"].split("@")[1]+">"
    if job.get("inReplyTo"):msg["In-Reply-To"]=job["inReplyTo"];msg["References"]=job["inReplyTo"]
    msg.set_content(job["body"])
    for a in job.get("attachments",[]):
        ext=a["name"].rsplit(".",1)[-1].lower()
        mime={"txt":("text","plain"),"jpg":("image","jpeg"),"jpeg":("image","jpeg"),"png":("image","png"),
              "pdf":("application","pdf"),
              "docx":("application","vnd.openxmlformats-officedocument.wordprocessingml.document"),
              "xlsx":("application","vnd.openxmlformats-officedocument.spreadsheetml.sheet")}.get(ext,("application","octet-stream"))
        msg.add_attachment(base64.b64decode(a["data"],validate=True),maintype=mime[0],subtype=mime[1],
                           filename=a["name"],params={"charset":"utf-8"} if ext=="txt" else {})
    try:
        result=subprocess.run([SENDMAIL,"-i","-f",job["from"],"--",job["to"]],input=msg.as_bytes(policy=policy.SMTP),timeout=60,check=False)
        return "submitted" if result.returncode==0 else "failed"
    except subprocess.TimeoutExpired:
        return "uncertain"
    except OSError:
        return "failed"

def poll():
    if not os.path.isfile(SENDMAIL) or not os.access(SENDMAIL,os.X_OK):raise SystemExit("Postfix sendmail is unavailable")
    while True:
        try:
            job=call("claim",{}).get("job")
            if not job:time.sleep(4);continue
            state=handoff(job)
            report={"id":job["id"],"lease":job["lease"],"state":state}
            while True:
                try:call("report",report);break
                except (OSError,ValueError):time.sleep(10)
        except (OSError,ValueError):
            print("Srebi bridge unavailable; retrying.",file=sys.stderr);time.sleep(10)

def parse_received(recipient, blob):
    if len(blob)>36000000:return 65
    msg=BytesParser(policy=policy.default).parsebytes(blob)
    part=msg.get_body(preferencelist=("plain","html"))
    try:body=part.get_content() if part else ""
    except (LookupError,UnicodeError):body="[Unrecognized message encoding]"
    attachments=[]; total=0
    for file in msg.iter_attachments():
        content=file.get_payload(decode=True) or b""
        total+=len(content)
        if len(content)>20000000 or total>25000000 or len(attachments)>=10:return 65
        attachments.append({"name":str(file.get_filename() or "attachment")[:160],"data":base64.b64encode(content).decode()})
    if not isinstance(body,str) or len(body)>100000:return 65
    payload={"id":hashlib.sha256(recipient.encode()+b"\0"+blob).hexdigest(),"to":recipient,"from":str(msg.get("From","Unknown sender")),"replyTo":str(msg.get("Reply-To","")),"subject":str(msg.get("Subject","")),"body":body,"messageId":str(msg.get("Message-ID","")),"attachments":attachments}
    payload["inReplyTo"]=str(msg.get("In-Reply-To",""))[:512]
    return payload

def receive(recipient):
    payload=parse_received(recipient,sys.stdin.buffer.read(36000001))
    if not isinstance(payload,dict):return 65
    try:call("receive",payload);return 0
    except urllib.error.HTTPError as e:return 67 if e.code==404 else (65 if e.code in (400,413) else 75)
    except (OSError,ValueError):return 75

if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("action",choices=["poll","receive","recipients"]);parser.add_argument("recipient",nargs="?");args=parser.parse_args()
    if args.action=="receive":
        if not args.recipient:parser.error("envelope recipient required")
        sys.exit(receive(args.recipient.lower()))
    if args.action=="recipients":
        for address in call("recipients")["addresses"]:print(address+" OK")
    else:poll()
