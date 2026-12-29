"""#455: auth-bound source verification must not call tools or grant access."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import tempfile
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.error import HTTPError
from urllib.request import Request, ProxyHandler, build_opener
import unittest

from control_center.auth import AuthConfig
from control_center.brc_snapshot import DEVICES, PROJECTS, normalize
from control_center.server import make_handler


class Owner:
    def authenticated(self, cookie):
        return cookie == "test_owner"


class BrcSourceChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="h455-source-check-")
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "sanitized.json"
        self.publish()
        self.server = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_handler(
                auth_config=AuthConfig(mode="github"), oauth_service=Owner(),
                brc_snapshot_path=self.path
            ),
        )
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def publish(self):
        now = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000)
        device_id = "h15-win-test0001"
        data = normalize(
            {"devices": [
                {"name": name, "deviceId": device_id if i == 0 else f"h15-test-{i:04d}",
                 "online": True, "paused": False, "lastSeen": now - 4000}
                for i, name in enumerate(DEVICES)
            ]},
            {"schema": 1, "status": "catalog", "workspaces": [
                {"name": name, "scope": "sandbox", "root": "/workspace/projects/" + name,
                 "branch": branch,
                 "origin": f"https://github.com/MikeMoore1337/{name}.git",
                 "deviceId": device_id, "device_status": "online",
                 "git_verified": False}
                for name, branch in PROJECTS.items()
            ]},
            now_ms=now,
        )
        self.path.write_text(json.dumps(data), encoding="utf-8")

    def get(self, suffix, *, owner=False, host="localhost:9133", method="GET", report=False):
        headers = {"Host": host}
        if report:
            headers["X-Hermes-BRC-Report"] = "1"
        if owner:
            headers["Cookie"] = "hermes_cc_session=test_owner"
        request = Request(
            f"http://127.0.0.1:{self.server.server_port}" + suffix,
            headers=headers, method=method
        )
        try:
            res = build_opener(ProxyHandler({})).open(request, timeout=5)
        except HTTPError as error:
            res = error
        with res:
            return res.status, res.headers, res.read()

    def test_owner_check_is_read_only_and_truthful(self):
        before = self.path.read_bytes()
        code, headers, payload = self.get(
            "/api/providers/hermes-brc/source-check", owner=True
        )
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        info = json.loads(payload)
        self.assertEqual(info["check"], "snapshot_validity_only")
        self.assertEqual(info["verification"]["snapshot"], "valid")
        self.assertEqual(info["verification"]["tools"], "not_probed")
        self.assertEqual(info["verification"]["relay"], "not_probed")
        self.assertEqual(info["verification"]["git"], "not_probed")
        self.assertEqual(info["verification"]["onboarding"], "disabled")
        self.assertEqual(info["verification"]["native_host"], "disabled")
        self.assertEqual(len(info["devices"]), 3)
        self.assertEqual([d["command_execution"] for d in info["devices"]],
                         ["not_verified"] * 3)
        self.assertNotIn(b"deviceId", payload)
        self.assertNotIn(b"host-private", payload)
        self.assertEqual(self.path.read_bytes(), before)

    def test_fork_snapshot_is_owner_only_and_keeps_host_unverified(self):
        from tests.test_brc_fork_snapshot import snapshot

        value = snapshot()
        value["observed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        self.path.write_text(json.dumps(value), encoding="utf-8")
        self.assertEqual(self.get("/api/providers/hermes-brc")[0], 401)
        code, headers, payload = self.get("/api/providers/hermes-brc", owner=True)
        self.assertEqual(code, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(json.loads(payload), value)
        self.assertNotIn("X-Hermes-BRC-Plan", headers)
        self.assertNotIn(b"deviceId", payload)
        code, _, payload = self.get("/api/providers/hermes-brc/source-check", owner=True)
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(payload)["verification"]["native_host"], "not_probed")

    def test_all_eleven_profiles_reach_only_the_owner_and_fail_closed_on_drift(self):
        route = "/api/providers/hermes-brc"
        data = json.loads(self.path.read_text())
        data["personal_devices"] = [
            dict(name=f"H454 {host} personal Commander", status="online", last_seen_age_seconds=1,
                 agent_version=None, worker_settings_observed_at_ms=None, settings=[], operations=None)
            for host in ("Windows", "Hermes VPS", "YFC VPS")
        ]
        data["native_devices"] = [
            dict(name=name, status=status, last_seen_age_seconds=age, configured_access="read_only")
            for name, status, age in (
                ("H15 Windows native read-only", "paused", 86400),
                ("H454 Windows native read-only", "online", 1),
                ("H454 Hermes VPS native read-only", "online", 1),
                ("H454 YFC VPS native read-only", "online", 1),
                ("H454 Windows SCM read-only", "offline", 3600),
            )
        ]
        self.path.write_text(json.dumps(data))
        for path in (route, "/control-center" + route):
            self.assertEqual(self.get(path)[0], 401)
            code, headers, body = self.get(path, owner=True)
            self.assertEqual(code, 200)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(json.loads(body), data)
            code, _, check = self.get(path + "/source-check", owner=True)
            self.assertEqual(code, 200)
            self.assertNotIn(b"SCM", check)
            self.assertNotIn("presence", json.loads(check))
            self.assertNotIn("snapshot_tag", json.loads(check))
            tag = headers["X-Hermes-BRC-Snapshot"]
            self.assertRegex(tag, r"^[0-9a-f]{64}$")
            self.assertEqual(headers["X-Hermes-BRC-Plan"], "h297-2026-12-28")
            for endpoint in (path, path + "/source-check"):
                code, guest_headers, _ = self.get(endpoint, report=True)
                self.assertEqual(code, 401)
                self.assertNotIn("X-Hermes-BRC-Plan", guest_headers)
                self.assertNotIn("X-Hermes-BRC-Snapshot", guest_headers)
            code, headers, raw = self.get(path + "/source-check", owner=True, report=True)
            self.assertEqual(code, 200)
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(json.loads(raw)["presence"]["state"], "ok")
            self.assertEqual(json.loads(raw)["snapshot_tag"], tag)
            for private in (b"deviceId", b"grant", b"settings", b"token", b"operations"):
                self.assertNotIn(private, raw)
        # Same clock, counts and labels. Only one personal heartbeat changed.
        data["personal_devices"][-1]["last_seen_age_seconds"] += 1
        self.path.write_text(json.dumps(data))
        code, _, raw = self.get(route + "/source-check", owner=True, report=True)
        self.assertEqual(code, 200)
        self.assertNotEqual(json.loads(raw)["snapshot_tag"], tag)
        self.assertEqual(json.loads(raw)["presence"]["state"], "ok")
        data["native_devices"][-1]["configured_access"] = "read_write"
        self.path.write_text(json.dumps(data))
        self.assertEqual(self.get(route, owner=True)[0], 503)

    def test_guest_query_wrong_host_and_head(self):
        route = "/api/providers/hermes-brc/source-check"
        self.assertEqual(self.get(route)[0], 401)
        self.assertEqual(self.get("/control-center" + route)[0], 401)
        self.assertEqual(self.get(route + "?deviceId=guess", owner=True)[0], 404)
        self.assertEqual(self.get(route, host="evil.example", owner=True)[0], 400)
        code, headers, body = self.get(route, owner=True, method="HEAD")
        self.assertEqual(code, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["Cache-Control"], "no-store")

    def test_fail_closed_on_stale_forged_or_symlinked(self):
        route = "/api/providers/hermes-brc/source-check"
        data = json.loads(self.path.read_text())
        data["observed_at"] = "2020-01-01T00:00:00Z"
        self.path.write_text(json.dumps(data))
        self.assertEqual(self.get(route, owner=True)[0], 503)
        self.publish()
        data = json.loads(self.path.read_text())
        data["native_host_access"] = True
        self.path.write_text(json.dumps(data))
        self.assertEqual(self.get(route, owner=True)[0], 503)
        self.publish()
        valid = self.path.with_name("valid.json")
        valid.write_bytes(self.path.read_bytes())
        self.path.unlink()
        self.path.symlink_to(valid)
        self.assertEqual(self.get(route, owner=True)[0], 503)


if __name__ == "__main__":
    unittest.main()
