import base64
import concurrent.futures
import json
import secrets
import time
import unittest
from unittest.mock import patch

from scripts import hc_authority as hc
from device_fabric.native_owner_issuer import verify_owner_decision


class ApprovalTest(unittest.TestCase):
    def setUp(self):
        self.device = "hc2-lin-" + "a" * 32
        self.key = secrets.token_bytes(32)
        self.service = hc.Authority(23, {self.device: ("hc2", "owner", self.key, b"probe")}, ":memory:")
        self.addCleanup(self.service.db.close)
        self.msg = [self.device, "hermes", "process_run", "", "cHJvYmU="]
        self.active = self.enterContext(patch.object(hc, "approved", return_value=True))
        self.enterContext(patch.object(hc, "WINDOW", 3))

    def pending(self, pool):
        task = pool.submit(self.service.request, self.msg)
        for _ in range(100):
            rows = self.service.control(["overview", 23])["pending"]
            if rows:
                return task, {k: rows[0][k] for k in ("id", "digest")}
            time.sleep(.005)
        self.fail("no request")

    def test_exact_once(self):
        with concurrent.futures.ThreadPoolExecutor() as pool:
            task, pin = self.pending(pool)
            decision = dict(pin, decision="approve")
            for bad in (["decide", 22, decision], ["decide", 23, dict(decision, digest="f"*64)],
                        ["decide", 23, dict(decision, command="wrong")]):
                with self.assertRaises(ValueError):
                    self.service.control(bad)
            with self.assertRaises(ValueError):
                self.service.request(self.msg)
            self.service.control(["decide", 23, decision])
            with self.assertRaises(ValueError):
                self.service.control(["decide", 23, decision])
            ticket = task.result()
            self.assertNotIn(ticket.decode(), json.dumps(self.service.control(["overview", 23])))
            result = verify_owner_decision(ticket, authority_key=self.key, expected_owner="owner",
                                           now=int(time.time()))
            self.assertEqual(result.effect.device_id, self.device)

    def test_denial_and_revocation(self):
        for result in ("deny", "approve"):
            with concurrent.futures.ThreadPoolExecutor() as pool:
                task, pin = self.pending(pool)
                self.active.return_value = result == "deny"
                self.service.control(["decide", 23, dict(pin, decision=result)])
                self.assertEqual(task.result(), hc.REFUSED)

    def test_timeout(self):
        with patch.object(hc, "WINDOW", 0):
            self.assertEqual(self.service.request(self.msg), hc.REFUSED)
        view = self.service.control(["overview", 23])
        self.assertEqual(view["pending"], [])
        self.assertEqual(view["history"][0]["result"], "expired")

    def test_scope(self):
        for index, value in enumerate(["other", "other", "file_delete", "other",
                                       base64.b64encode(b"other").decode()]):
            msg = self.msg.copy()
            msg[index] = value
            with self.assertRaises(ValueError):
                self.service.request(msg)

    def test_windows(self):
        def describe(tool, args):
            payload = json.dumps([hc.PROFILE, 1, 2, "f"*32, 0, tool, args],
                                 sort_keys=True, separators=(",", ":")).encode()
            return hc.describe("hc4", "process_run", "", payload, None)
        for shell, command in hc.COMMANDS:
            self.assertIn(command, describe(hc.START, dict(shell=shell, command=command)))
        self.assertIn("Привет", describe(hc.INPUT, {"input": "Привет из Hermes"}))
        with self.assertRaises(ValueError):
            describe(hc.INPUT, {"input": "other"})
        with self.assertRaises(ValueError):
            describe(hc.START, dict(shell="cmd", command="other"))
