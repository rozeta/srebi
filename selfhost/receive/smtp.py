"""Restricted inbound MTA for one user-owned domain. Python 3.10+.
No relay, outbound SMTP, authentication, remote URLs or external commands
other than the isolated MIME decoder and local vault helper. Does not run on web startup.
"""
import argparse
import base64
import hashlib
import errno
import stat
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import sqlite3
import ssl
import subprocess
import sys
import threading
import time
from contextlib import closing

MAX_MESSAGE=36_000_000
MAILBOX=re.compile(r"^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?@[a-z0-9.-]+$")
DOMAIN=re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
OWNER='local-operator'
def connect(path):
    return sqlite3.connect(Path(path).resolve().as_uri()+"?mode=rw",uri=True,timeout=3)
def address_ok(db,domain,recipient):
    if not MAILBOX.fullmatch(recipient) or '..' in recipient or not recipient.endswith('@'+domain):
        return False
    return bool(db.execute("SELECT 1 FROM mailboxes m JOIN domains d ON d.owner=m.owner WHERE m.address=? AND m.owner=? AND d.domain=?",(recipient,OWNER,domain)).fetchone())

STANDARD=Path(__file__).resolve().with_name("standard.mjs")
def record(path,domain,recipient,wire,*,delivered_to=None,checker=None,archive=False):
    if checker is not None and delivered_to is None:
        # Only the local process selects the checker. Never give mail parsing
        # access to the vault key file setting, account credentials or tokens.
        env={k:os.environ[k] for k in ("HOME","PATH","POSTROOM_CLAMSCAN","SystemRoot","ProgramFiles") if k in os.environ}
        env["SREBI_PYTHON"]=sys.executable
        command=[os.environ.get("POSTROOM_NODE","node"),str(checker),recipient]
    else:
        env={"PATH":os.defpath,"PYTHONUTF8":"1"}
        command=[sys.executable,"-I","-B",str(Path(__file__).with_name("decode.py")),recipient]
    reply=subprocess.run(command,input=wire,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                         env=env,timeout=90 if checker else 20,check=False)
    if reply.returncode==65:
        return "554 5.6.0 Unsupported message format or size"
    if reply.returncode!=0:
        return "451 4.3.0 Local decoder unavailable"
    payload=json.loads(reply.stdout)
    mid=hashlib.sha256(recipient.encode()+b"\0"+wire).hexdigest()
    if payload.pop("id")!=mid or payload.pop("to")!=recipient:
        return "451 4.3.0 Local queue error"
    # Only a local importer can supply a delivery alias. A message header
    # must never select a local mailbox or supply delivery metadata.
    if delivered_to is not None:
        if not MAILBOX.fullmatch(delivered_to) or '..' in delivered_to or len(delivered_to)>254:
            return "554 5.1.3 Invalid delivery address"
        payload["deliveredTo"]=delivered_to
        payload["transport"]="email-routing"
    with closing(connect(path)) as db, db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        if not address_ok(db,domain,recipient):
            return "550 5.1.1 Unknown recipient"
        if db.execute("SELECT 1 FROM incoming WHERE id=?",(mid,)).fetchone():
            return "250 2.0.0 Already stored"
        now=time.time_ns()//1_000_000
        count=db.execute("SELECT COUNT(*) FROM incoming WHERE created>?",(now-86400000,)).fetchone()[0]
        total=db.execute("SELECT COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM incoming WHERE payload IS NOT NULL").fetchone()[0]
        # Correlation is a conversation hint only. It never changes acceptance
        # or sender authentication. The remote address header is untrusted.
        ref=re.fullmatch(r"<([0-9a-f-]{36})@"+re.escape(domain)+r">",payload.get("inReplyTo",""))
        if ref and db.execute("SELECT 1 FROM outgoing WHERE id=? AND owner=? AND address=?",
                              (ref.group(1),OWNER,recipient)).fetchone():
            payload["replyToLocalId"]=ref.group(1)
        root=Path(path).resolve().parent
        if os.environ.get('POSTROOM_ENFORCE_VAULT')=='1' and not (root/'vault.info').is_file():
            return '451 4.3.0 Protected storage unavailable'
        if count>=500 or total>=64*1024*1024:
            return "452 4.2.2 Local mailbox capacity"
        def protect(data,*args):
            helper=Path(__file__).resolve().parents[1]/'security'/'ingest.mjs'
            result=subprocess.run([os.environ.get('POSTROOM_NODE','node'),str(helper),str(root),mid,recipient,*args],input=data,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30,check=False,
                env={k:os.environ[k] for k in ('PATH','HOME','SystemRoot','POSTROOM_VAULT_KEY_FILE') if k in os.environ})
            if result.returncode or not result.stdout.startswith(b'pr1.'):
                raise ValueError("Storage protection unavailable")
            return result.stdout
        original=None
        if archive and delivered_to is None and payload.get("authentication")=="dkim-aligned" and not payload.get("flags"):
            used,number=db.execute("SELECT COALESCE(SUM(length(sealed)),0),COUNT(*) FROM smtp_originals").fetchone()
            if number>=10000 or used+len(wire)+28>archive:
                return "452 4.2.2 Original archive capacity"
            original=base64.b64decode(protect(wire,"original")[4:],validate=True)
            payload["originalSaved"]=True
        text=json.dumps(payload,ensure_ascii=False)
        if len(text.encode('utf-8'))>36000000:
            return '552 5.3.4 Decoded message exceeds limit'
        if (root/'vault.info').exists():
            text=protect(text.encode()).decode('ascii')
        if total+len(text.encode('utf-8'))>64*1024*1024:
            return "452 4.2.2 Local mailbox capacity"
        db.execute("INSERT INTO incoming(id,address,payload,created) VALUES(?,?,?,?)",(mid,recipient,text,now))
        if original is not None:
            db.execute("INSERT INTO smtp_originals(id,sealed) VALUES(?,?)",(mid,original))
    # Never acknowledge delivery until the database commit succeeded.
    return "250 2.0.0 Stored"

class Session(socketserver.BaseRequestHandler):
    def handle(self):
        self.conn=self.request
        self.end=time.monotonic()+150
        self.stream=None
        try:
            self.run()
        except (TimeoutError,ConnectionError,ssl.SSLError,OSError):
            pass
        except (sqlite3.Error,subprocess.SubprocessError,ValueError,KeyError):
            try:self.send("451 4.3.0 Local error")
            except OSError:pass
        finally:
            if self.stream:self.stream.close()
            self.conn.close()
    def send(self,text):
        self.conn.sendall((text+"\r\n").encode("ascii"))
    def read(self,maxlen):
        remaining=self.end-time.monotonic()
        if remaining<=0:raise TimeoutError()
        self.conn.settimeout(min(remaining,30))
        line=self.stream.readline(maxlen+1)
        if not line:raise ConnectionAbortedError()
        if len(line)>maxlen or not line.endswith(b"\r\n") or b"\r" in line[:-2] or b"\0" in line:
            self.send("500 5.5.2 Invalid line")
            raise ConnectionAbortedError()
        return line
    def run(self):
        cfg=self.server
        self.conn.settimeout(30)
        self.stream=self.conn.makefile("rb")
        self.send("220 "+cfg.host+" ESMTP")
        tls=hello=sender=False
        rcpt=None
        for _ in range(80):
            raw=self.read(512)[:-2]
            if not re.fullmatch(rb"[ -~]+",raw):
                self.send("500 5.5.2 Invalid command");continue
            line=raw.decode("ascii")
            verb=line.upper()
            if verb=="QUIT":
                self.send("221 2.0.0 Closing");return
            if verb=="NOOP":self.send("250 2.0.0 OK");continue
            if verb=="RSET":
                rcpt=None;sender=False;self.send("250 2.0.0 Reset");continue
            if re.fullmatch(r"(?:EHLO|HELO) [^ ]{1,255}",verb):
                hello=True;sender=False;rcpt=None
                if verb.startswith("HELO "):self.send("250 "+cfg.host);continue
                self.send("250-"+cfg.host)
                self.send("250-SIZE "+str(MAX_MESSAGE))
                if not tls:self.send("250-STARTTLS")
                self.send("250 8BITMIME");continue
            if not hello:
                self.send("503 5.5.1 Say EHLO first");continue
            if verb=="STARTTLS" and not tls and not sender:
                self.send("220 2.0.0 Ready for TLS")
                self.stream.close()
                self.conn=cfg.context.wrap_socket(self.conn,server_side=True)
                self.stream=self.conn.makefile("rb")
                tls=True;hello=sender=False;rcpt=None;continue
            if verb.startswith("MAIL FROM:"):
                if not tls and not cfg.plain:
                    self.send("530 5.7.0 STARTTLS required for this pilot");continue
                if sender:self.send("503 5.5.1 Nested MAIL");continue
                m=re.fullmatch(r"MAIL FROM:\s*<([^<>\s]{0,254})>((?: (?:SIZE=[0-9]{1,10}|BODY=(?:7BIT|8BITMIME)))*)",verb)
                if not m or (m[1] and m[1].count("@")!=1):
                    self.send("501 5.5.4 Unsupported sender or option");continue
                if any(int(n)>MAX_MESSAGE for n in re.findall(r"SIZE=(\d+)",m[2])):
                    self.send("552 5.3.4 Message too large");continue
                sender=True;rcpt=None;self.send("250 2.1.0 OK");continue
            if verb.startswith("RCPT TO:") and sender:
                m=re.fullmatch(r"RCPT TO:\s*<([^<>\s]{3,254})>",verb)
                if not m:self.send("501 5.5.4 Bad recipient");continue
                recipient=m[1].lower()
                with closing(connect(cfg.db)) as db:
                    known=address_ok(db,cfg.domain,recipient)
                if not known:
                    self.send("550 5.1.1 Unknown recipient or relay denied");continue
                if rcpt is not None:
                    self.send("452 4.5.3 One recipient per transaction");continue
                rcpt=recipient;self.send("250 2.1.5 OK");continue
            if verb=="DATA" and rcpt and sender:
                self.send("354 End with <CRLF>.<CRLF>")
                wire=bytearray()
                while True:
                    b=self.read(1001)
                    if b==b".\r\n":break
                    if b.startswith(b"."):b=b[1:]
                    if len(b)>1000 or len(wire)+len(b)>MAX_MESSAGE:
                        self.send("552 5.3.4 Message exceeds limit");return
                    wire.extend(b)
                self.send(record(cfg.db,cfg.domain,rcpt,bytes(wire),checker=cfg.checker,archive=cfg.archive))
                sender=False;rcpt=None;continue
            self.send("503 5.5.1 Unsupported command or sequence")
        self.send("421 4.7.0 Too many commands")

def managed_socket():
    # Accept only one socket from an explicitly configured service manager.
    if sys.platform.startswith("linux"):
        if os.environ.pop("LISTEN_PID","")!=str(os.getpid()) or os.environ.pop("LISTEN_FDS","")!="1":
            raise ValueError("Missing systemd socket")
        fd=3
    elif sys.platform=="darwin":
        import ctypes as ct
        lib=ct.CDLL(None)
        ptr=ct.POINTER(ct.c_int)()
        n=ct.c_size_t()
        act=lib.launch_activate_socket
        act.argtypes=[ct.c_char_p,ct.POINTER(ct.POINTER(ct.c_int)),ct.POINTER(ct.c_size_t)]
        act.restype=ct.c_int
        if act(b"SMTP",ct.byref(ptr),ct.byref(n))!=0:
            raise ValueError("Missing launchd socket")
        try:
            if n.value!=1:
                for i in range(n.value):os.close(ptr[i])
                raise ValueError("Expected one listener")
            fd=ptr[0]
        finally:
            lib.free.argtypes=[ct.c_void_p];lib.free.restype=None;lib.free(ptr)
    else:
        raise ValueError("Unsupported service manager")
    os.set_inheritable(fd,False)
    return socket.socket(fileno=fd)

def validate_listener(sock,addr):
    expected=ipaddress.ip_address(addr[0])
    if (sock.family not in (socket.AF_INET,socket.AF_INET6)
        or sock.getsockopt(socket.SOL_SOCKET,socket.SO_TYPE)!=socket.SOCK_STREAM
        or expected.is_unspecified or ipaddress.ip_address(sock.getsockname()[0])!=expected
        or sock.getsockname()[1]!=addr[1]):
        raise ValueError("Unexpected listener")
    try:
        if not sock.getsockopt(socket.SOL_SOCKET,socket.SO_ACCEPTCONN):
            raise ValueError("Expected an active listener")
    except OSError as exc:
        if exc.errno!=errno.ENOPROTOOPT:raise
        # Some runtimes lack SO_ACCEPTCONN. The exact address, port and stream
        # type were verified first. Never bind another address or port.
        try:sock.getpeername()
        except OSError as e:
            if e.errno!=errno.ENOTCONN:raise
        else:raise ValueError("Connected socket cannot be used as a listener")
        sock.listen(12)
    return sock

class Inbound(socketserver.ThreadingTCPServer):
    daemon_threads=False
    allow_reuse_address=False
    request_queue_size=12
    def __init__(self,addr,*,db,domain,host,cert,key,plain=False,inherited=None,check_only=False,checker=None,archive=0):
        if not DOMAIN.fullmatch(domain) or not DOMAIN.fullmatch(host) or (host!=domain and not host.endswith("."+domain)):
            raise ValueError("MX name must equal or be under your verified domain")
        self.host=host;self.db=db;self.domain=domain;self.plain=plain;self.checker=checker;self.archive=archive
        self.capacity=threading.BoundedSemaphore(6)
        self.context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version=ssl.TLSVersion.TLSv1_2
        self.context.load_cert_chain(cert,key)
        self.address_family=socket.AF_INET6 if ":" in addr[0] else socket.AF_INET
        with closing(connect(db)) as con:
            if not con.execute("SELECT 1 FROM domains WHERE domain=? AND owner=?",(domain,OWNER)).fetchone():
                raise ValueError("Domain ownership required")
            rows=con.execute("SELECT address FROM mailboxes WHERE owner=?",(OWNER,))
            if not any(address_ok(con,domain,row[0]) for row in rows):
                raise ValueError("Mailbox required")
        super().__init__(addr,Session,bind_and_activate=False)
        try:
            if check_only:return
            if inherited is not None:
                self.socket.close()
                self.socket=validate_listener(inherited,addr)
                self.server_address=self.socket.getsockname()
                # Managers may hand over a nonblocking descriptor.
                self.socket.setblocking(True)
            else:
                self.server_bind();self.server_activate()
        except BaseException:
            self.server_close();raise
    def service_actions(self):
        # Local-only liveness, never evidence of Internet reachability.
        if self.server_address[1]!=25 or time.monotonic()<getattr(self,"next_beat",0):
            return
        self.next_beat=time.monotonic()+20
        try:
            with closing(connect(self.db)) as db, db:
                db.execute("INSERT OR REPLACE INTO receiver_status(domain,host,bind,dkim,updated) VALUES(?,?,?,?,?)",
                           (self.domain,self.host,self.server_address[0],int(self.checker==STANDARD),time.time_ns()//1_000_000))
        except sqlite3.Error:
            pass  # An older local database can still receive mail.
    def process_request(self,req,peer):
        if not self.capacity.acquire(False):
            self.shutdown_request(req);return
        try:super().process_request(req,peer)
        except BaseException:
            self.capacity.release();raise
    def process_request_thread(self,req,peer):
        try:super().process_request_thread(req,peer)
        finally:self.capacity.release()
    def handle_error(self,request,client_address):
        pass

if __name__=="__main__":
    parser=argparse.ArgumentParser(description="Srebi controlled inbound pilot, one verified domain")
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--activate",action="store_true")
    mode.add_argument("--check",action="store_true",help="Validate local prerequisites without binding or DNS lookups")
    parser.add_argument("--verify-dkim",action="store_true",help="Check exact-domain DKIM signatures with system DNS and scan attachments locally")
    parser.add_argument("--archive-mib",type=int,default=0,help="Optionally retain verified SMTP originals encrypted, with a size limit in MiB")
    parser.add_argument("--managed",action="store_true",help="Use an administrator-configured launchd or systemd listener")
    parser.add_argument("--accept-plaintext",action="store_true",help="Explicitly allow unencrypted SMTP from senders without STARTTLS")
    args=parser.parse_args()
    if not 0<=args.archive_mib<=1000000 or (args.archive_mib and not args.verify_dkim):
        parser.error("Original storage requires --verify-dkim and a valid size in MiB")
    os.umask(0o077)
    if hasattr(os,'geteuid') and os.geteuid()==0:
        sys.exit("Do not run the receiver as root")
    try:
        ip=ipaddress.ip_address(os.environ["POSTROOM_SMTP_BIND"])
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or getattr(ip,'ipv4_mapped',None):
            raise ValueError("Specific local IP required")
        db=Path(os.environ.get("POSTROOM_DATA","./postroom-data"))/"postroom.sqlite"
        if not (db.resolve().parent/"vault.info").is_file():
            raise ValueError("Run setup init before starting SMTP")
        os.environ["POSTROOM_ENFORCE_VAULT"]="1"
        priv=Path(os.environ["POSTROOM_SMTP_KEY"])
        if os.name=='posix' and stat.S_IMODE(priv.stat().st_mode)&0o077:
            raise PermissionError("Private key must be owner-only")
        listener=managed_socket() if args.activate and args.managed else None
        with Inbound((str(ip),25),db=db,domain=os.environ["POSTROOM_SMTP_DOMAIN"],host=os.environ["POSTROOM_SMTP_HOST"],
                     cert=os.environ["POSTROOM_SMTP_CERT"],key=os.environ["POSTROOM_SMTP_KEY"],plain=args.accept_plaintext,inherited=listener,check_only=args.check,
                     checker=STANDARD if args.verify_dkim else None,archive=args.archive_mib*1048576) as server:
            if args.check:
                print("Verified local domain, mailbox and TLS key pair. No DNS, certificate chain or port checks performed.")
                sys.exit(0)
            print("Srebi SMTP listening on selected address, TCP 25",flush=True)
            server.serve_forever()
    except KeyError:
        sys.exit("Missing configuration. Read selfhost/receive/README.md.")
    except (ValueError,PermissionError,sqlite3.Error,OSError) as err:
        sys.exit("SMTP unavailable. Check prior authorization, bind address, mailbox and certificate. "+type(err).__name__)
