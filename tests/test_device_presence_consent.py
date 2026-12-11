"""Owner-controlled device-presence consent; fixtures never touch production."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from ops_watch import device_fabric_alerts as alerts

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)


@unittest.skipUnless(os.name == "posix", "requires POSIX ownership and no-follow opens")
class DevicePresenceConsentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.gate = self.root / "presence.json"
        self.db = self.root / "devices.sqlite3"
        self.gate.write_text(json.dumps({
            "schema": 1,
            "devices": list(alerts.DEVICES),
            "enabled_at": (NOW - timedelta(hours=1)).isoformat(),
        }), encoding="utf-8")
        self.gate.chmod(0o600)
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE devices "
                         "(device_id TEXT, revoked INTEGER, connected INTEGER, last_seen TEXT)")
            conn.executemany("INSERT INTO devices VALUES (?, 0, 1, ?)",
                             [(name, NOW.isoformat()) for name in alerts.DEVICES])
        # Ordinary CI user owns the synthetic files; production requires UID 0.
        owner = patch.object(alerts, "TRUSTED_CONSENT_UID", os.geteuid())
        owner.start()
        self.addCleanup(owner.stop)

    def statuses(self):
        return {item["status"] for item in alerts.observe(self.db, self.gate, now=NOW).values()}

    def test_valid_consent_and_heartbeats_report_online(self):
        self.assertEqual(self.statuses(), {"online"})

    def test_missing_consent_is_not_an_outage(self):
        self.gate.unlink()
        self.assertEqual(self.statuses(), {"not_configured"})

    def test_service_writable_parent_does_not_authorize_collection(self):
        self.root.chmod(0o770)
        with patch.object(alerts.sqlite3, "connect") as connect:
            self.assertEqual(self.statuses(), {"unknown"})
            connect.assert_not_called()

    def test_parent_owner_must_match_trusted_uid(self):
        with patch.object(alerts, "TRUSTED_CONSENT_UID", -1):
            self.assertEqual(self.statuses(), {"unknown"})

    def test_marker_owner_must_match_trusted_uid(self):
        actual_fstat = os.fstat

        def foreign_file_owner(fd):
            info = actual_fstat(fd)
            if stat.S_ISREG(info.st_mode):
                return SimpleNamespace(st_mode=info.st_mode, st_uid=-1)
            return info

        with patch.object(alerts.os, "fstat", side_effect=foreign_file_owner), \
             patch.object(alerts.sqlite3, "connect") as connect:
            self.assertEqual(self.statuses(), {"unknown"})
            connect.assert_not_called()

    def test_shared_or_linked_marker_is_not_owner_consent(self):
        self.gate.chmod(0o644)
        self.assertEqual(self.statuses(), {"unknown"})
        self.gate.chmod(0o600)
        alias = self.root / "another-link"
        os.link(self.gate, alias)
        self.assertEqual(self.statuses(), {"unknown"})
        alias.unlink()
        target = self.root / "target"
        self.gate.rename(target)
        self.gate.symlink_to(target)
        self.assertEqual(self.statuses(), {"unknown"})

    def test_marker_change_during_read_is_rejected(self):
        actual_fstat = os.fstat
        seen = 0

        def changing_fstat(fd):
            nonlocal seen
            info = actual_fstat(fd)
            if stat.S_ISREG(info.st_mode):
                seen += 1
                if seen == 2:
                    names = ("st_dev", "st_ino", "st_uid", "st_mode", "st_nlink",
                             "st_size", "st_mtime_ns", "st_ctime_ns")
                    values = {name: getattr(info, name) for name in names}
                    values["st_mtime_ns"] += 1
                    return SimpleNamespace(**values)
            return info

        with patch.object(alerts.os, "fstat", side_effect=changing_fstat), \
             patch.object(alerts.sqlite3, "connect") as connect:
            self.assertEqual(self.statuses(), {"unknown"})
            connect.assert_not_called()

    def test_malformed_future_or_oversized_consent_is_unknown(self):
        invalid = (
            {"schema": True, "devices": list(alerts.DEVICES),
             "enabled_at": NOW.isoformat()},
            {"schema": 1, "devices": list(alerts.DEVICES)},
            {"schema": 1, "devices": list(alerts.DEVICES),
             "enabled_at": (NOW + timedelta(days=1)).isoformat()},
            {"untrusted": "x" * 600},
        )
        for value in invalid:
            with self.subTest(value=value):
                self.gate.write_text(json.dumps(value), encoding="utf-8")
                self.assertEqual(self.statuses(), {"unknown"})

    def test_invalid_presence_consent_cannot_enable_legacy_tls_fallback(self):
        self.gate.chmod(0o644)
        cert = self.root / "cert.pem"
        cert.write_text("synthetic", encoding="ascii")
        with patch.object(alerts, "_tls_only_consent", return_value=None), \
             patch.object(alerts.subprocess, "run") as run:
            self.assertEqual(alerts.certificate_status(cert, self.gate, now=NOW), "unknown")
            run.assert_not_called()

    def test_independent_tls_consent_still_works_with_unsafe_presence_marker(self):
        self.gate.chmod(0o644)
        cert = self.root / "cert.pem"
        cert.write_text("synthetic", encoding="ascii")
        result = subprocess.CompletedProcess([], 0, "notAfter=Jan 01 00:00:00 2027 GMT\n", "")
        with patch.object(alerts, "_tls_only_consent", return_value=True), \
             patch.object(alerts.subprocess, "run", return_value=result):
            self.assertEqual(alerts.certificate_status(cert, self.gate, now=NOW), "healthy")
            self.assertEqual(self.statuses(), {"unknown"})


if __name__ == "__main__":
    unittest.main()
