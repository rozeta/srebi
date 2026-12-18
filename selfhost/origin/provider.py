"""Experimental, single-pair origin queue. Python stdlib, no Srebi imports.

Only the correspondent's operator runs this side. No DNS resolution, forwarding,
remote SMTP, management routes, login API or generic mailbox access.
"""
from email.parser import BytesParser
from email import policy
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import os
import re
import sqlite3
import ssl
import time

MAX = 36_000_000
BASE = "/mail-origin/v1/"
MID = re.compile(r"<[a-zA-Z0-9._+-]{1,120}@[a-zA-Z0-9.-]{1,120}>")
HEX = r"[a-f0-9]{64}"


def digest(data):
    return sha256(data).hexdigest()


def validate(wire, sender, recipient):
    if not 0 < len(wire) <= MAX or b"\0" in wire:
        raise ValueError("size")
    head, sep, _ = wire.partition(b"\r\n\r\n")
    if not sep or len(head) > 65536 or re.search(rb"(?<!\r)\n|\r(?!\n)", head):
        raise ValueError("headers")
    m = BytesParser(policy=policy.default).parsebytes(head + sep, headersonly=True)
    if m.defects or any(m.get_all(k) for k in ("Cc", "Bcc", "Resent-To", "Sender", "Reply-To")):
        raise ValueError("unsupported envelope")
    for key, expected in (("From", sender), ("To", recipient)):
        if len(m.get_all(key, [])) != 1 or m[key].defects or [a.addr_spec for a in m[key].addresses] != [expected]:
            raise ValueError("wrong mailbox")
    if len(m.get_all("Message-ID", [])) != 1 or not MID.fullmatch(str(m["Message-ID"])):
        raise ValueError("missing stable message ID")
    return digest(str(m["Message-ID"]).encode("ascii"))


class Origin:
    def __init__(self, root, local, remote):
        self.local, self.remote = local, remote
        self.path = Path(root) / "spool.sqlite"
        self.inbox = Path(root) / "Maildir"
        for sub in ("tmp", "new", "cur"):
            (self.inbox / sub).mkdir(parents=True, mode=0o700, exist_ok=True)
        with self.db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS pending(
                    mid TEXT PRIMARY KEY, etag TEXT UNIQUE, wire BLOB, expires INTEGER, state TEXT
                );
                CREATE TABLE IF NOT EXISTS receipts(
                    mid TEXT PRIMARY KEY, etag TEXT, state TEXT
                );
            """)

    def db(self):
        db = sqlite3.connect(self.path, timeout=2)
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA secure_delete=ON")
        return db

    def expire(self, db):
        # A production MTA must also report expired entries to the sender.
        db.execute("UPDATE pending SET state='expired',wire=NULL WHERE state='waiting' AND expires<=?", (int(time.time()),))

    def queue(self, wire, authenticated_as):
        """Only the local MTA supplies authenticated_as, never the HTTPS client."""
        if not re.fullmatch(r"[a-z0-9._+-]{1,64}@" + re.escape(self.local.split("@")[1]), authenticated_as):
            raise ValueError("author not local")
        mid = validate(wire, authenticated_as, self.remote)
        etag = digest(wire)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            self.expire(db)
            existing = db.execute("SELECT etag,state FROM pending WHERE mid=?", (mid,)).fetchone()
            if existing:
                if existing[1] == "expired":
                    raise ValueError("expired, notify local sender")
                if existing[0] != etag:
                    raise ValueError("changed message")
                return etag
            count, size = db.execute("SELECT count(*),coalesce(sum(length(wire)),0) FROM pending WHERE wire IS NOT NULL").fetchone()
            if count >= 100 or size + len(wire) > 128 * 1024 * 1024:
                raise OSError("queue full")
            db.execute("INSERT INTO pending VALUES(?,?,?,?,'waiting')", (mid, etag, wire, int(time.time()) + 7 * 86400))
        return etag

    def peek(self):
        with self.db() as db:
            self.expire(db)
            return db.execute("SELECT etag,wire FROM pending WHERE state='waiting' ORDER BY rowid LIMIT 1").fetchone()

    def ack(self, etag):
        with self.db() as db:
            self.expire(db)
            # Only the current message can be removed. A lost ACK is repeatable.
            state = db.execute("SELECT state FROM pending WHERE etag=?", (etag,)).fetchone()
            if state == ("stored",):
                return 204
            result = db.execute("""UPDATE pending SET state='stored',wire=NULL
                WHERE etag=? AND rowid=(SELECT rowid FROM pending WHERE state='waiting' ORDER BY rowid LIMIT 1)""", (etag,))
            return 204 if result.rowcount else 412

    def deliver(self, mid, wire):
        """Local final delivery only. An interrupted commit requires operator review."""
        if validate(wire, self.remote, self.local) != mid:
            return 422
        etag = digest(wire)
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT etag,state FROM receipts WHERE mid=?", (mid,)).fetchone()
            if old:
                if old[0] != etag:
                    return 409
                return 200 if old[1] == "stored" else 503
            if db.execute("SELECT count(*) FROM receipts").fetchone()[0] >= 100:
                return 429
            db.execute("INSERT INTO receipts VALUES(?,?,'processing')", (mid, etag))
        # Reserve the ID before the filesystem side effect. No automated second
        # insertion if a crash falls between the link and the receipt commit.
        tmp = self.inbox / "tmp" / mid
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as saved:
            saved.write(wire)
            saved.flush()
            os.fsync(saved.fileno())
        os.link(tmp, self.inbox / "new" / mid)
        tmp.unlink()
        fd = os.open(self.inbox / "new", os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        with self.db() as db:
            db.execute("UPDATE receipts SET state='stored' WHERE mid=?", (mid,))
        return 201


def service(site, certificate, private, client_certificate):
    """Loopback conformance service. TLS terminates here, only a single client."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.load_cert_chain(certificate, private)
    tls.load_verify_locations(cafile=str(client_certificate))
    tls.verify_mode = ssl.CERT_REQUIRED
    pin = ssl.PEM_cert_to_DER_cert(Path(client_certificate).read_text())

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def finish_request(self, code, body=b"", etag=None):
            self.send_response(code)
            self.send_header("Connection", "close")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            if body:
                self.send_header("Content-Type", "message/rfc822")
            if etag:
                self.send_header("ETag", '"' + etag + '"')
            self.end_headers()
            if body:
                self.wfile.write(body)

        def exchange(self):
            if self.connection.getpeercert(binary_form=True) != pin:
                return self.finish_request(403)
            sizes = self.headers.get_all("Content-Length", ["0"])
            if self.headers.get("Transfer-Encoding") or len(sizes) != 1 or not re.fullmatch("[0-9]{1,8}", sizes[0]):
                return self.finish_request(400)
            size = int(sizes[0])
            if self.command == "GET" and self.path == BASE + "next" and not size:
                item = site.peek()
                if item:
                    return self.finish_request(200, item[1], item[0])
                return self.finish_request(204)
            if self.command == "PUT" and self.path == BASE + "stored" and not size:
                matches = self.headers.get_all("If-Match", [])
                if len(matches) != 1 or not re.fullmatch('"' + HEX + '"', matches[0]):
                    return self.finish_request(400)
                return self.finish_request(site.ack(matches[0][1:-1]))
            target = re.fullmatch(BASE + "delivery/(" + HEX + ")", self.path)
            if self.command != "PUT" or not target:
                return self.finish_request(404)
            if self.headers.get_all("Content-Type") != ["message/rfc822"]:
                return self.finish_request(415)
            if not 0 < size <= MAX:
                return self.finish_request(413)
            body = self.rfile.read(size)
            if len(body) != size:
                return self.finish_request(400)
            return self.finish_request(site.deliver(target[1], body), etag=digest(body))

        def do_GET(self):
            try:
                self.exchange()
            except (ValueError, AttributeError, UnicodeError):
                self.finish_request(422)
            except (sqlite3.Error, OSError):
                self.finish_request(503)

        do_PUT = do_GET

    class Server(HTTPServer):
        def server_bind(self):
            # The experiment never performs a hostname lookup.
            self.socket.bind(self.server_address)
            self.server_address = self.socket.getsockname()
            self.server_name, self.server_port = self.server_address

        def get_request(self):
            conn, addr = self.socket.accept()
            conn.settimeout(10)
            try:
                return tls.wrap_socket(conn, server_side=True), addr
            except Exception:
                conn.close()
                raise

    return Server(("127.0.0.1", 0), Handler)
