"""Single SMTP transaction or STARTTLS handshake. Internal stdin/stdout only."""
import base64
import ipaddress
import json
import re
import smtplib
import time
import socket
import ssl
import sys
from email.message import EmailMessage
from email import policy
from email.utils import formatdate


def render(job):
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"], msg["To"] = job["from"], job["to"]
    msg["Date"] = formatdate(job["created"] / 1000, usegmt=True)
    msg["Message-ID"] = "<" + job["id"] + "@" + job["from"].split("@")[1] + ">"
    if job.get("inReplyTo"):
        msg["In-Reply-To"] = job["inReplyTo"]
        msg["References"] = job["inReplyTo"]
    msg["Subject"] = job["subject"]
    msg.set_content(job["body"].replace("\x00", ""), charset="utf-8", cte="base64")
    for a in job["attachments"]:
        ext=a["name"].rsplit(".",1)[-1].lower()
        mime={"txt":("text","plain"),"jpg":("image","jpeg"),"jpeg":("image","jpeg"),"png":("image","png"),
              "pdf":("application","pdf"),
              "docx":("application","vnd.openxmlformats-officedocument.wordprocessingml.document"),
              "xlsx":("application","vnd.openxmlformats-officedocument.spreadsheetml.sheet")}.get(ext,("application","octet-stream"))
        msg.add_attachment(base64.b64decode(a["data"],validate=True),maintype=mime[0],subtype=mime[1],
                           filename=a["name"],params={"charset":"utf-8"} if ext=="txt" else {})
    # Keep the longest Office media type intact even on Python versions
    # that split a structured header at the default 78-column limit.
    # Parts already have MIME base64 payloads wrapped at 76 columns.
    wire = msg.as_bytes(policy=policy.SMTP.clone(max_line_length=120))
    return base64.b64encode(wire).decode("ascii")


class PinnedSMTP(smtplib.SMTP):
    # Resolve once in the parent. Use the MX *name* for SNI and verification,
    # and only the already validated numeric IP for the actual socket.
    def __init__(self, ip, local_name, bind_ip=None):
        self.target = ip
        self.bind_ip = bind_ip
        super().__init__(local_hostname=local_name, timeout=40)

    def _get_socket(self, host, port, timeout):
        sock = socket.socket(socket.AF_INET6 if ":" in self.target else socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            if self.bind_ip:
                sock.bind((self.bind_ip, 0))
            sock.connect((self.target, port))
            return sock
        except BaseException:
            sock.close()
            raise


def outcome(state, stage, code=0, reply=b""):
    # Avoid keeping server banners or echoing addresses/errors into the UI.
    enhanced = re.match(rb"([245]\.\d{1,3}\.\d{1,3})(?:\s|$)", reply)
    return {"state": state, "stage": stage, "code": code,
            "enhanced": enhanced.group(1).decode("ascii") if enhanced else ""}


def source_evidence(reply, bound, data):
    # Only the first line of the authenticated EHLO reply can describe
    # the client. Do not use the MX's name or any subsequent capability.
    line = reply.split(b"\n", 1)[0].split(None, 1)
    greeting = line[1].strip() if len(line) == 2 else b""
    candidates = list(re.finditer(
        rb"\[(?:IPv6:)?([0-9a-f:.]+)\]|\((\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?\)"
        rb"|(?<![\w.\[:])(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?=[,; \t]|$)",
        greeting, re.I))
    if len(candidates) > 1:
        return None, "ambiguous"
    if candidates:
        token = next(x for x in candidates[0].groups() if x)
        try:
            ip = ipaddress.ip_address(token.decode("ascii"))
        except ValueError:
            return None, "invalid"
        if ip.version != bound.version or ip.is_unspecified or ip.is_multicast:
            return None, "invalid"
        return str(ip), "echo"
    if re.search(rb"\d+\.\d+\.\d+\.\d+|[\[\]]", greeting):
        return None, "invalid"
    # The caller has already verified this exact PTR and its unique forward
    # answer. Never resolve a host provided by the remote greeting.
    ptr, source = data.get("verifiedPtr"), data.get("source")
    if ptr and source and ptr != data["host"] and re.fullmatch(r"[a-z0-9.-]{1,253}", ptr):
        expected = re.escape(ptr.encode("ascii"))
        if re.fullmatch(rb"(?:hello|hi)\s+" + expected + rb"\.?(?:, (?:welcome|pleased to meet you))?\s*", greeting, re.I):
            return source, "ptr"
    if bound.version == 4 and bound.is_global and not bound.is_multicast:
        return str(bound), "interface"
    return None, "silent"


def transact(data, *, port=25, context=None, local_test=False):
    ip = ipaddress.ip_address(data["ip"])
    if ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or "%" in data["ip"]):
        return outcome("blocked", "address")
    if (not ip.is_global or ip.is_multicast) and not (local_test and ip.is_loopback):
        return outcome("blocked", "address")
    stage = "connect"
    source = data.get("source")
    if ip.version == 6 and (not source or ipaddress.ip_address(source).version != 6):
        return outcome("blocked", "source")
    bind_ip = source if ip.version == 6 else data.get("bind4")
    if bind_ip and ipaddress.ip_address(bind_ip).version != ip.version:
        return outcome("blocked", "address")
    server = PinnedSMTP(str(ip), data["host"], bind_ip)
    def expect(response, allowed):
        code, reply = response
        if code not in allowed:
            raise smtplib.SMTPResponseException(code, reply)
        return reply
    try:
        server._host = data["mx"]
        expect(server.connect(data["mx"], port), [220])
        stage = "ehlo"
        expect(server.ehlo(), [250])
        stage = "tls"
        ctx = context or ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        server.starttls(context=ctx)
        stage = "ehlo"
        reply = expect(server.ehlo(), [250])
        bound = ipaddress.ip_address(server.sock.getsockname()[0])
        if bind_ip and bound != ipaddress.ip_address(bind_ip):
            return outcome("blocked", "source")
        observed, evidence = source_evidence(reply, bound, data)
        if evidence in ("invalid", "ambiguous") and "homeUntil" in data:
            return dict(outcome("blocked", "home-unknown"), evidence=evidence)
        if "homeUntil" in data:
            # A changing public IP behind NAT must be corroborated before
            # MAIL FROM. No guess, address rotation or unverified downgrade.
            if time.time_ns()//1_000_000 >= data["homeUntil"]:
                return outcome("deferred","home-expired")
            if not observed and server.sock.getsockname()[0] != source:
                return dict(outcome("blocked","home-unknown"), evidence=evidence)
            if observed and observed != source:
                return outcome("deferred","home-change")
        if observed and data.get("source") and observed != data["source"]:
            return dict(outcome("blocked", "source"), observed=observed)
        if data["action"] == "probe":
            return dict(outcome("connected", "tls", 250), observed=observed, bound=str(bound), evidence=evidence)
        wire = base64.b64decode(data["wire"], validate=True)
        cap = server.esmtp_features.get("size", "").strip()
        if len(wire) > 36000000 or (cap.isdigit() and 0 < int(cap) < len(wire)):
            return outcome("rejected", "sender", 552, b"5.3.4")
        if "homeUntil" in data and time.time_ns()//1_000_000 >= data["homeUntil"]:
            return outcome("deferred","home-expired")
        stage = "sender"
        expect(server.mail(data["from"]), [250])
        stage = "recipient"
        expect(server.rcpt(data["to"]), [250, 251, 252])
        stage = "data"
        expect(server.docmd("DATA"), [354])
        stage = "final"
        # This boundary matters: if the socket dies now, automatic replay
        # could send a duplicate. Only an explicit 4xx is safely retryable.
        if not wire.endswith(b"\r\n"):
            wire += b"\r\n"
        server.send(re.sub(br"(?m)^\.", b"..", wire) + b".\r\n")
        code, reply = server.getreply()
        expect((code, reply), [250])
        accepted = dict(outcome("accepted", stage, code, reply), evidence=evidence)
        try:
            server.sock.settimeout(2)
            server.quit()
        except (OSError, smtplib.SMTPException):
            pass  # The final positive completion has already arrived.
        return accepted
    except smtplib.SMTPResponseException as e:
        state = ("deferred" if 400 <= e.smtp_code < 500 else
                 "rejected" if 500 <= e.smtp_code < 600 else
                 "uncertain" if stage == "final" else "blocked")
        result = outcome(state, stage, e.smtp_code, e.smtp_error)
        if data["mx"].endswith((".google.com", ".googlemail.com")):
            result["google"] = True
            # 5.7.1 has several meanings. Do not infer the policy from the code alone.
            if result["enhanced"] == "5.7.1" and b"not authorized to send email directly" in e.smtp_error.lower():
                result["reason"] = "direct-policy"
        return result
    except (ssl.SSLError, smtplib.SMTPNotSupportedError):
        return outcome("uncertain" if stage == "final" else "blocked", "tls")
    except (OSError, smtplib.SMTPException):
        return outcome("uncertain" if stage == "final" else "deferred", stage)
    finally:
        try:
            server.close()
        except OSError:
            pass


if __name__ == "__main__":
    task = json.load(sys.stdin)
    if task["action"] == "render":
        print(json.dumps({"wire": render(task["job"])}))
    elif task["action"] in ("probe", "deliver"):
        print(json.dumps(transact(task)))
    else:
        sys.exit(2)
