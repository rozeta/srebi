"""Strict, optional subset of RFC 3464. A match is never sender authentication."""
import re
from email.parser import BytesHeaderParser
from email import policy


def only(part, field):
    values = part.get_all(field, [])
    if len(values) != 1 or getattr(values[0], "defects", ()):
        raise ValueError()
    return str(values[0]).strip()


def parse_report(msg, local):
    try:
        if msg.get_content_type() != "multipart/report" or msg.get_param("report-type") != "delivery-status":
            return None
        if msg.defects or len(msg.get_all("To", [])) != 1 or msg["To"].defects:
            return None
        addresses = msg["To"].addresses
        if len(addresses) != 1:
            return None
        envelope = addresses[0].addr_spec.lower()
        if envelope == local or re.sub(r"\+srb[a-f0-9]{32}@", "@", envelope) != local:
            return None
        parts = list(msg.iter_parts())
        if len(parts) != 3 or any(len(x.get_all("Content-Type", [])) != 1 or x.defects for x in [msg, *parts]):
            return None
        if parts[1].get_content_type() != "message/delivery-status":
            return None
        blocks = parts[1].get_payload()
        if not isinstance(blocks, list) or len(blocks) != 2 or any(x.defects for x in blocks):
            return None
        if not only(blocks[0], "Reporting-MTA"):
            return None
        entry = blocks[1]
        action, code = only(entry, "Action").lower(), only(entry, "Status")
        if action not in ("delayed", "failed") or not re.fullmatch(r"[45]\.\d{1,3}\.\d{1,3}", code):
            return None
        recipient = re.fullmatch(r"rfc822;\s*([a-z0-9._+-]+@[a-z0-9.-]+)", only(entry, "Final-Recipient").lower())
        if not recipient or (code[0] == "4") != (action == "delayed"):
            return None
        original = parts[2]
        if original.get_content_type() == "text/rfc822-headers":
            raw = original.get_payload(decode=True)
            if not raw or len(raw) > 65536:
                return None
            source = BytesHeaderParser(policy=policy.default).parsebytes(raw)
        elif original.get_content_type() == "message/rfc822" and len(original.get_payload()) == 1:
            source = original.get_payload(0)
        else:
            return None
        mid = only(source, "Message-ID")
        if source.defects or not re.fullmatch(r"<[a-f0-9-]{36}@[a-z0-9.-]+>", mid):
            return None
        return dict(envelope=envelope, action=action, code=code, to=recipient[1], id=mid)
    except Exception:
        # A malformed optional report cannot prevent ordinary mail import.
        return None
