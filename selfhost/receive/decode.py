"""Isolated, time-bounded MIME conversion. No HTML execution or outbound fetch."""
import importlib.util
import json
import re
import sys
from pathlib import Path
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (12, 12))
    if sys.platform.startswith("linux"):
        resource.setrlimit(resource.RLIMIT_AS, (640*1024*1024, 640*1024*1024))
except (ImportError, ValueError, OSError):
    pass

spec=importlib.util.spec_from_file_location("postroom_receive", Path(__file__).resolve().parents[1]/"bridge.py")
bridge=importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
blob=sys.stdin.buffer.read(36000001)
if len(blob)>36000000:
    sys.exit(65)
header,sep,body=blob.partition(b"\r\n\r\n")
if not sep or not header or len(header)>65536 or b"\0" in blob:
    sys.exit(65)
lines=re.sub(rb"\r\n[ \t]+",b" ",header).split(b"\r\n")
if any(not re.match(rb"^[!-9;-~]+:",line) for line in lines):
    sys.exit(65)
if sum(line.lower().startswith(b"from:") for line in lines)!=1 or sum(line.lower().startswith(b"received:") for line in lines)>60:
    sys.exit(65)
try:
    payload=bridge.parse_received(sys.argv[1],blob)
    if not isinstance(payload,dict) or len(payload["subject"])>1200:
        sys.exit(65)
    for name in ("from","subject","messageId","replyTo","inReplyTo"):
        if len(payload[name])>1200 or re.search(r"[\x00-\x1f\x7f]",payload[name]):
            sys.exit(65)
    for attachment in payload["attachments"]:
        attachment["name"]=re.sub(r"[/\\:\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]","_",attachment["name"]).strip(". ") or "attachment"
    if sys.argv[2:] in (["--routing"], ["--routing", "--reports"]):
        from email.parser import BytesParser
        from email import policy
        msg=BytesParser(policy=policy.default).parsebytes(blob)
        if "--reports" in sys.argv and len(blob)<=1048576 and msg.get_content_type()=="multipart/report":
            ds=importlib.util.spec_from_file_location("srebi_dsn", Path(__file__).with_name("dsn.py"))
            dsn=importlib.util.module_from_spec(ds)
            ds.loader.exec_module(dsn)
            payload["_report"]=dsn.parse_report(msg,sys.argv[1])
        sender=msg["From"]
        addresses=list(sender.addresses)
        payload["fromMailbox"]=addresses[0].addr_spec.lower() if len(addresses)==1 else ""
        payload["ambiguous"]=bool(sender.defects or len(addresses)!=1 or any(len(msg.get_all(f,[]))>1 for f in ("Reply-To","Subject","Message-ID","Sender")))
        reply=msg.get("Reply-To")
        payload["replyMismatch"]=bool(reply and (reply.defects or [a.addr_spec.lower() for a in reply.addresses]!=[payload["fromMailbox"]]))
        payload["hasHtmlOnly"]=msg.get_body(preferencelist=("plain",)) is None and (not payload["attachments"] or msg.get_body(preferencelist=("html",)) is not None)
        parts=list(msg.walk())
        payload["hiddenParts"]=len(parts)>40 or any(p.get_content_type()=="message/rfc822" for p in parts) or sum(bool(p.get_filename() or p.get_content_disposition()=="attachment") for p in parts)>len(payload["attachments"])
    payload["authentication"]="unverified"
    payload["transport"]="smtp-in"
    print(json.dumps(payload,ensure_ascii=True))
except (LookupError, ValueError, TypeError, RecursionError, AttributeError, UnicodeError):
    sys.exit(65)
