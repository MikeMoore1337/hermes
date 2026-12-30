"""Synthetic client scopes, pinned browser inputs and the independent owner details boundary."""

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from control_center.auth import OAuthService, SESSION_COOKIE
from control_center.operator_inbox import read_owner_inbox
from scripts import ha5_lab
from scripts.ha4 import diagnostics as diag, fixtures, inbox
from scripts.ha5 import summary
from tests import test_control_center_inbox_http as http_cases
from tests import test_control_center_oauth as oauth_cases


class ClientContracts(unittest.TestCase):
    def test_tampered_browser_archive_never_enters_the_container(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "tampered.tgz"
            archive.write_bytes(b"not the locked playwright package")
            with self.assertRaisesRegex(ValueError, "archive mismatch"):
                ha5_lab.payload(archive=archive)

    def test_payload_does_not_mount_an_existing_profile_or_embed_a_real_login(self):
        payload = ha5_lab.payload()
        compile(payload, "ha5", "exec")
        self.assertIn(b"scripts/ha5/probe.py", payload)
        self.assertNotIn(b"scripts/ha5/browser.cjs", payload)
        self.assertNotIn(b"control_center/auth.py", payload)
        self.assertNotIn(b"control_center/server.py", payload)

    def test_six_snapshots_owner_details_and_revocation_without_a_gateway(self):
        # Same real HTTP handler and session implementation, with a synthetic identity provider.
        server = http_cases.InboxHttpTests()
        server.setUp()
        self.addCleanup(server.doCleanups)
        self.addCleanup(server.tearDown)
        config = oauth_cases.CONFIG
        auth = OAuthService(config, provider=oauth_cases.FakeProvider())
        root = server.snapshot.parent
        paths = dict(infrastructure_dir=root, brc_snapshot_path=root / "brc.json")
        port = server.serve(auth=config, oauth=auth, **paths)
        endpoint = "/api/operator/inbox"

        def login():
            _, state = auth.begin()
            return auth.finish(code="fixture-only-code", state=state, cookie_state=state)

        session = login()
        cookie = SESSION_COOKIE + "=" + session
        with patch.object(diag, "ROOT", root), patch("control_center.server.read_owner_inbox",
                side_effect=lambda **kw: read_owner_inbox(now=fixtures.NOW, **kw)) as read:
            for name, expected in diag.CASES.items():
                with self.subTest(case=name):
                    diag.stage(name)
                    code, headers, raw = server.request(port, endpoint, cookie=cookie)
                    self.assertEqual((code, headers["Cache-Control"]), (200, "no-store"))
                    source = json.loads(raw)["diagnostics"]
                    self.assertEqual(diag.facts(source), expected)
                    source["extra"] = "PRIVATE_PAYLOAD"
                    source["sources"]["h01"]["raw"] = "PRIVATE_PAYLOAD"
                    actual = summary.compact(source)
                    self.assertNotIn("PRIVATE_PAYLOAD", json.dumps(actual))
                    answer = inbox.read(source, fixtures.NOW)
                    diag.compare_text(source, answer)
                    for key, row in actual["sources"].items():
                        self.assertEqual(row["freshness"], source["sources"][key]["freshness"])
                        self.assertEqual(row["status"], source["sources"][key]["status"])
                    self.assertEqual(actual["checked_at"], source["checked_at"])
                    self.assertEqual(bool(actual["recovered_at"]), name == "recovery")
                    self.assertNotIn("opening", json.dumps(actual))
                    self.assertNotIn("event_id", json.dumps(actual))
                    self.assertEqual(actual["status"], expected[0])
                    for item in actual["issues"]:
                        self.assertIn(item["reason"], answer)
                        self.assertIn(item["action"], answer)
            for change in ({"schema": "unknown"}, {"actions_enabled": True}):
                with self.assertRaises(ValueError):
                    summary.compact({**source, **change})
            count = read.call_count
            auth.config = replace(config, owner_id=config.owner_id + 1)
            self.assertEqual(server.request(port, endpoint, cookie=cookie)[0], 401)
            auth.config = config
            auth.revoke(session)
            self.assertEqual(server.request(port, endpoint, cookie=cookie)[0], 401)
            self.assertEqual(read.call_count, count)
            fresh = SESSION_COOKIE + "=" + login()
            self.assertEqual(server.request(port, endpoint, cookie=fresh)[0], 200)

    def test_revocation_during_owner_read_hides_the_response(self):
        server = http_cases.InboxHttpTests()
        server.setUp()
        self.addCleanup(server.doCleanups)
        self.addCleanup(server.tearDown)
        auth = OAuthService(oauth_cases.CONFIG, provider=oauth_cases.FakeProvider())
        _, state = auth.begin()
        session = auth.finish(code="fixture-only-code", state=state, cookie_state=state)
        port = server.serve(auth=oauth_cases.CONFIG, oauth=auth)

        def withdraw(**kwargs):
            auth.revoke(session)
            return {"diagnostics": "PRIVATE_PAYLOAD"}

        with patch("control_center.server.read_owner_inbox", side_effect=withdraw) as read:
            status, _, raw = server.request(port, "/api/operator/inbox", cookie=SESSION_COOKIE + "=" + session)
            read.assert_called_once()
            self.assertEqual(status, 401)
            self.assertNotIn(b"PRIVATE_PAYLOAD", raw)
