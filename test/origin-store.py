"""Offline checks of the independent operator's durable ordering and final delivery."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("provider", Path(__file__).resolve().parents[1] / "selfhost/origin/provider.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
local, mobile = "user@partner.test", "person@mobile.test"


def letter(sender, recipient, name="msg", text="body"):
    return f"From: {sender}\r\nTo: {recipient}\r\nMessage-ID: <{name}@example.test>\r\nSubject: hello\r\n\r\n{text}\r\n".encode()


class TestOrigin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.site = module.Origin(self.tmp.name, local, mobile)

    def test_fifo_ack_only_after_current_item(self):
        one = self.site.queue(letter(local, mobile), local)
        two = self.site.queue(letter(local, mobile, "two"), local)
        self.assertEqual(412, self.site.ack(two))
        self.assertEqual(one, self.site.peek()[0])
        self.assertEqual(204, self.site.ack(one))
        self.assertEqual(204, self.site.ack(one))
        self.assertEqual(two, self.site.peek()[0])
        self.assertEqual(204, self.site.ack(two))
        self.assertIsNone(self.site.peek())
        self.site.queue(letter(local, mobile), local)
        self.assertIsNone(self.site.peek())

    def test_expiry_is_not_ack(self):
        wire = letter(local, mobile)
        with patch.object(module.time, "time", return_value=12345):
            token = self.site.queue(wire, local)
        self.assertIsNone(self.site.peek())
        self.assertEqual(412, self.site.ack(token))
        with self.assertRaisesRegex(ValueError, "expired"):
            self.site.queue(wire, local)
        with self.site.db() as db:
            self.assertEqual(("expired", None), db.execute("SELECT state,wire FROM pending").fetchone())

    def test_scope(self):
        other = "outside@third.test"
        for source, dest, account in [(other, mobile, other), (local, mobile, "other@partner.test"),
                                     (local, other, local), (mobile, local, mobile)]:
            with self.assertRaises(ValueError):
                self.site.queue(letter(source, dest), account)
        self.assertIsNone(self.site.peek())
        wire = letter(mobile, local)
        mid = module.validate(wire, mobile, local)
        for bad in (b"Bcc: outside@third.test\r\n" + wire, b"From: bad@third.test\r\n" + wire,
                    letter(mobile, other), letter(other, local)):
            with self.assertRaises(ValueError):
                self.site.deliver(mid, bad)
        self.assertEqual(422, self.site.deliver("0" * 64, wire))
        self.assertFalse(list((self.site.inbox / "new").iterdir()))

    def test_uncertain_delivery_is_not_automatically_retried(self):
        wire = letter(mobile, local)
        mid = module.validate(wire, mobile, local)
        with patch.object(os, "link", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                self.site.deliver(mid, wire)
        restart = module.Origin(self.tmp.name, local, mobile)
        self.assertEqual(503, restart.deliver(mid, wire))
        self.assertEqual(409, restart.deliver(mid, letter(mobile, local, text="edited")))
        self.assertFalse(list((self.site.inbox / "new").iterdir()))

    def test_message_moved_to_cur_not_redelivered(self):
        wire = letter(mobile, local)
        mid = module.validate(wire, mobile, local)
        self.assertEqual(201, self.site.deliver(mid, wire))
        (self.site.inbox / "new" / mid).rename(self.site.inbox / "cur" / mid)
        self.assertEqual(200, self.site.deliver(mid, wire))
        self.assertFalse(list((self.site.inbox / "new").iterdir()))


if __name__ == "__main__":
    unittest.main()
