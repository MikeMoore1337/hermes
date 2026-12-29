"""Owner-only Operator Inbox HTTP contract on existing Control Center server."""
from __future__ import annotations

import datetime as dt
import json
import subprocess
import tempfile
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from control_center.auth import AuthConfig
from control_center.server import make_handler
from control_center.snapshot import UNITS, collect
from qa_advisor.github_observe_feed import from_runs, OBSERVE_WORKFLOW_ID, OBSERVE_WORKFLOW


class _FakeOAuth:
    def authenticated(self, cookie):
        return cookie == "owner-session"


class InboxHttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.snapshot = Path(self.tmp.name) / "overview.json"
        self.snapshot.write_text(json.dumps({
            "schema": 1, "mode": "read_only",
            "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "services": [
                {"id": i, "name": label, "unit": unit, "kind": kind,
                 "state": ("failed" if i == "ops" else "blocked" if i == "agent" else "active")}
                for i, label, unit, kind in UNITS],
        }), encoding="utf-8")
        # A non-existing scheduler file returns 'not_configured', no fabricated queue.
        self.scheduler = Path(self.tmp.name) / "missing-scheduler.db"
        self.codex = Path(self.tmp.name) / "missing-quota.json"

    def tearDown(self):
        self.tmp.cleanup()

    def request(self, port, path, *, method="GET", cookie=None, host="hermes.mikemoore.top"):
        headers = {"Host": host}
        if cookie is not None:
            headers["Cookie"] = cookie
        req = Request(f"http://127.0.0.1:{port}{path}", headers=headers, method=method)
        try:
            with urlopen(req, timeout=3) as res:
                return res.status, res.headers, res.read()
        except HTTPError as exc:
            return exc.code, exc.headers, exc.read()

    def serve(self, *, auth=None, oauth=None, **options):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(
            snapshot_path=self.snapshot, scheduler_path=self.scheduler,
            codex_path=self.codex,
            auth_config=auth or AuthConfig(mode="proxy"), oauth_service=oauth, **options))
        worker = Thread(target=srv.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), worker.join(timeout=3)))
        return srv.server_port

    def test_diagnostics_require_verified_owner_and_match_both_mcp_encodings(self):
        from functools import partial
        from control_center import diagnostic_mcp as mcp
        from control_center.operator_inbox import read_owner_inbox
        from tests.diagnostics_cases import CASES, NOW, write_case
        root = self.snapshot.parent
        owner = AuthConfig(mode="github", owner_id=71)
        paths = dict(infrastructure_dir=root, brc_snapshot_path=root / "brc.json")
        port = self.serve(auth=owner, oauth=_FakeOAuth(), **paths)
        endpoint = "/api/operator/inbox"
        cookie = "hermes_cc_session=owner-session"
        read = partial(read_owner_inbox, snapshot_path=self.snapshot, **paths)
        with patch("control_center.server.read_owner_inbox", side_effect=lambda **kw: read_owner_inbox(now=NOW, **kw)):
            for case, expected in CASES.items():
                with self.subTest(case=case):
                    write_case(root, case)
                    status, headers, raw = self.request(port, endpoint, cookie=cookie)
                    self.assertEqual((status, headers["Cache-Control"]), (200, "no-store"))
                    inbox = json.loads(raw)
                    report = inbox["diagnostics"]
                    self.assertEqual([x["key"] for x in report["issues"]], expected)
                    self.assertEqual(report["status"], "attention" if expected else "ok")
                    if case == "pr_failed":
                        self.assertTrue(report["sources"]["github"]["comments"])
                        self.assertEqual(report["sources"]["github"]["pr"], "failed")
                    if case == "low_space":
                        self.assertEqual(inbox["events"][0]["event_id"], "disk:reserve")
                    for client in ("chatgpt", "codex"):
                        session = mcp.VerifiedSession(71, client, mcp.SCOPE, NOW + dt.timedelta(seconds=60))
                        tool = mcp.OwnerDiagnostics(current_owner=lambda: 71, verify_session=lambda: session,
                                                    client=client, clock=lambda: NOW, read=read)
                        request = json.dumps(dict(id=1, jsonrpc="2.0", method="tools/call",
                                                  params=dict(name=mcp.NAME, arguments={}))).encode()
                        reply = tool.handle(request)
                        self.assertEqual(reply, tool.handle(request))
                        self.assertEqual(report, reply["result"]["structuredContent"])
                        self.assertEqual(report, json.loads(reply["result"]["content"][0]["text"]))
                        self.assertNotIn("/workspace", json.dumps(reply))
        with patch("control_center.server.read_owner_inbox") as denied:
            for path in (endpoint, "/control-center" + endpoint):
                self.assertEqual(self.request(port, path)[0], 401)
                self.assertEqual(self.request(port, path + "?owner=71", cookie=cookie)[0], 404)
            denied.assert_not_called()
        write_case(root, "healthy")
        # No mock for the reader, and no credentials at a proxy-only listener.
        self.assertNotIn("diagnostics", json.loads(self.request(self.serve(**paths), endpoint)[2]))
        real = json.loads(self.request(port, endpoint, cookie=cookie)[2])
        self.assertIn("diagnostics", real)
        with patch.dict("os.environ", HERMES_CC_DIAGNOSTICS="0"):
            legacy = json.loads(self.request(port, endpoint, cookie=cookie)[2])
            self.assertNotIn("diagnostics", legacy)
            self.assertIn("events", legacy)

    def test_existing_proxy_boundary_returns_sanitized_inbox(self):
        port = self.serve()
        code, headers, raw = self.request(port, "/api/operator/inbox")
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        data = json.loads(raw)
        self.assertFalse(data["actions_enabled"])
        self.assertEqual(data["summary"]["critical"], 1)
        self.assertEqual(data["sources"]["brc"]["status"], "NOT_AVAILABLE")
        self.assertEqual(data["events"][0]["event_id"], "systemd:ops")
        self.assertNotIn("hermes-ops-watch.timer", raw.decode())
        self.assertEqual(self.request(port, "/api/operator/inbox", method="HEAD")[2], b"")
        self.assertEqual(self.request(port, "/api/operator/inbox?refresh=true")[0], 404)
        self.assertEqual(self.request(port, "/api/operator/inbox", method="POST")[0], 501)
        self.assertEqual(self.request(port, "/api/operator/inbox", host="evil.example")[0], 400)

    def test_from_systemd_probe_to_owner_api_and_verified_recovery(self):
        port = self.serve(auth=AuthConfig(mode="github"), oauth=_FakeOAuth())
        cookie = "hermes_cc_session=owner-session"
        for path in ("/api/overview", "/api/operator/inbox"):
            self.assertEqual(self.request(port, path)[0], 401)

        def capture(observed, age=0):
            def runner(argv, **kwargs):
                self.assertEqual(argv[:2], ["systemctl", "show"])
                if argv[-1] != "hermes-agent-sandbox.service":
                    return subprocess.CompletedProcess(argv, 0, "LoadState=loaded\nActiveState=active")
                if observed == "timeout":
                    raise subprocess.TimeoutExpired(argv, 3, stderr="DO_NOT_COPY")
                if observed == "error":
                    raise OSError("DO_NOT_COPY")
                if observed == "nonzero":
                    return subprocess.CompletedProcess(argv, 1, "DO_NOT_COPY")
                if observed == "missing":
                    return subprocess.CompletedProcess(argv, 0, "ActiveState=inactive")
                if observed == "not-found":
                    return subprocess.CompletedProcess(argv, 0, "LoadState=not-found\nActiveState=inactive")
                return subprocess.CompletedProcess(argv, 0, f"LoadState=loaded\nActiveState={observed}")

            now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=age)
            with patch("control_center.snapshot.read_github_observe_feed", return_value=None), \
                    patch("control_center.snapshot.read_public_projects_feed", return_value=None), \
                    patch("control_center.snapshot.read_engineering_feed", return_value=None), \
                    patch("control_center.snapshot.read_owner_view", return_value=None):
                snapshot = collect(runner, now)
            self.snapshot.write_text(json.dumps(snapshot), encoding="utf-8")

        def read(path):
            code, headers, raw = self.request(port, path, cookie=cookie)
            self.assertEqual(code, 200)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertNotIn(b"DO_NOT_COPY", raw)
            return json.loads(raw)

        for observed, state, reason, severity in (
            ("inactive", "inactive", None, None),
            ("active", "unexpected_active", None, "critical"),
            ("failed", "failed", None, "critical"),
            ("timeout", "unknown", "timeout", "warning"),
            ("error", "unknown", "read_error", "warning"),
            ("nonzero", "unknown", "read_error", "warning"),
            ("missing", "unknown", "load_unconfirmed", "warning"),
            ("not-found", "unknown", "load_unconfirmed", "warning"),
            ("DO_NOT_COPY", "unknown", "unknown_state", "warning"),
        ):
            with self.subTest(observed=observed):
                capture(observed)
                overview = read("/api/overview")
                self.assertIs(overview["agent_runtime"]["full_agent_allowed"], False)
                self.assertEqual(overview["agent_runtime"]["scheduler_state"], "active")
                unit = overview["services"][-1]
                self.assertEqual((unit["state"], unit.get("reason")), (state, reason))
                inbox = read("/api/operator/inbox")
                self.assertFalse(inbox["actions_enabled"])
                expected = [("systemd:agent", severity)] if severity else []
                self.assertEqual([(e["event_id"], e["severity"]) for e in inbox["events"]], expected)
                if severity:
                    self.assertIn(state, inbox["events"][0]["detail"])
                    if reason:
                        self.assertIn(reason, inbox["events"][0]["detail"])

        for _ in range(2):
            capture("failed")
            self.assertEqual([e["event_id"] for e in read("/api/operator/inbox")["events"]],
                             ["systemd:agent"])
        capture("inactive", age=181)
        self.assertEqual(self.request(port, "/api/overview", cookie=cookie)[0], 503)
        stale = read("/api/operator/inbox")
        self.assertEqual(stale["sources"]["systemd"]["status"], "STALE")
        self.assertEqual([e["event_id"] for e in stale["events"]], ["systemd:unverified"])
        capture("inactive")
        self.assertEqual(read("/api/operator/inbox")["events"], [])

    def test_oauth_denied_before_sensitive_lookups(self):
        # In OAuth mode a cookie must be verified; no ambient proxy bypass.
        port = self.serve(auth=AuthConfig(mode="github"), oauth=_FakeOAuth())
        code, _, raw = self.request(port, "/api/operator/inbox")
        self.assertEqual(code, 401)
        self.assertEqual(json.loads(raw)["error"], "authentication_required")
        code, _, raw = self.request(port, "/control-center/api/operator/inbox")
        self.assertEqual(code, 401)
        code, _, raw = self.request(
            port, "/api/operator/inbox", cookie="hermes_cc_session=owner-session")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["mode"], "read_only")

    def test_existing_owner_api_includes_sanitized_github_events(self):
        clock = dt.datetime.now(dt.timezone.utc)
        item = {
            "id": 9001, "workflow_id": OBSERVE_WORKFLOW_ID,
            "name": "observe:issues:opened:712:none:9001",
            "repository": {"full_name": "MikeMoore1337/hermes"},
            "event": "issues", "status": "completed", "conclusion": "success",
            "display_title": "observe:issues:opened:712:none:9001",
            "created_at": clock.isoformat(),
            "body": "NEVER_COPY_SECRET_HERE",
        }
        data = json.loads(self.snapshot.read_text(encoding="utf-8"))
        data["github_observe_feed"] = from_runs({"workflow_runs": [item]}, now=clock)
        self.snapshot.write_text(json.dumps(data), encoding="utf-8")
        port = self.serve()
        status, headers, body = self.request(port, "/api/operator/inbox")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        reply = json.loads(body)
        self.assertEqual(reply["sources"]["github_observe"]["status"], "PARTIAL")
        self.assertTrue(any(e["event_id"] == "github_observe:issues:712"
                            for e in reply["events"]))
        self.assertFalse(reply["actions_enabled"])
        self.assertNotIn("NEVER_COPY_SECRET_HERE", body.decode())

    def test_missing_or_stale_snapshot_not_reported_healthy(self):
        port = self.serve()
        self.snapshot.unlink()
        code, _, raw = self.request(port, "/api/operator/inbox")
        self.assertEqual(code, 200)
        data = json.loads(raw)
        self.assertEqual(data["sources"]["systemd"]["status"], "NOT_AVAILABLE")
        self.assertEqual(data["summary"]["available_sources"], 0)
        self.assertEqual(data["summary"]["total"], 0)
        self.assertEqual(data["completeness"], "PARTIAL")
        self.snapshot.write_text(json.dumps({
            "schema": 1, "mode": "read_only",
            "generated_at": "2020-01-01T00:00:00+00:00", "services": []}))
        code, _, raw = self.request(port, "/api/operator/inbox")
        self.assertEqual(code, 200)
        data = json.loads(raw)
        self.assertEqual(data["sources"]["systemd"]["status"], "STALE")
        self.assertEqual(data["summary"]["review"], 1)


if __name__ == "__main__":
    unittest.main()
