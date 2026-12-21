import io
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from device_fabric import windows_native_read_pipe as pipe
from scripts import h371_windows_scm_client as client


class TestWindowsSCM(unittest.TestCase):
    def test_expired_reply(self):
        pending = client.scm.Pending(client.TARGET, "x"*32, "ABCD-EFGH", 1, 120, 10)
        now = iter([129, 130])
        response = (
            b'{"device_id":"h454-win-scm-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
            b'"device_token":"brc_dev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",'
            b'"token_type":"bearer","ws_url":"wss://mcp.mikemoore.top/ws"}')
        with self.assertRaises(client.scm.EnrollmentDenied):
            client.scm.poll(pending, post=lambda *_: (200, response),
                            monotonic=lambda: next(now), expected_ws_url=client.EXPECTED_WS)

    def test_private_post(self):
        relay = client.tls.PrivateRelay("windows", "a"*40, client.tls.WINDOWS_LOOPBACK, b"fixture")
        sock = MagicMock()
        sock.__enter__.return_value = sock
        with patch.object(client.tls, "_connection", return_value=sock) as connect:
            with self.assertRaises(client.scm.EnrollmentDenied):
                client._post(relay, "/other", b"{}")
            connect.assert_not_called()
            for code in (200, 302):
                sock.makefile.return_value = io.BytesIO(
                    f"HTTP/1.1 {code} Test\r\nContent-Type: application/json\r\n"
                    "Content-Length: 2\r\n\r\n{}".encode())
                if code == 200:
                    self.assertEqual(client._post(relay, "/device/start", b"{}"), (200, b"{}"))
                else:
                    with self.assertRaises(client.scm.EnrollmentDenied):
                        client._post(relay, "/device/poll", b"{}")
            self.assertEqual(connect.call_count, 2)

    def test_nested_access(self):
        def probe(api, path, right):
            if path.endswith("README.md") and right == 1:
                return True, 0
            return False, 5

        with (patch.object(pipe, "verified_read_token", return_value=True),
              patch.object(pipe.native, "READ_ROOTS", pipe.WINDOWS_SERVICE_PILOT_ROOTS),
              patch.object(pipe.native, "_winapi", return_value=object()),
              patch.object(pipe.os, "lstat", return_value=SimpleNamespace(st_file_attributes=0)),
              patch.object(pipe, "_open_access", side_effect=probe) as access):
            self.assertTrue(pipe.verified_scm_descendants())
            for suffix, bit in (("config", 1), ("README.md", 2), ("README.md", 0x10000)):
                access.side_effect = lambda a, p, r: (
                    (True, 0) if p.endswith(suffix) and r == bit else probe(a, p, r))
                self.assertFalse(pipe.verified_scm_descendants())

    def test_scm_status_and_envelope(self):
        from device_fabric import h371_scm_status
        from scripts import h454_native_win32_worker as worker

        identity = "h454-win-scm-" + "a"*32
        digest = "b"*64
        self.assertEqual(len(worker._service_entropy(manifest_sha256=digest, device_id=identity)), 32)
        with self.assertRaises(worker.Win32WorkerDenied):
            worker._service_entropy(manifest_sha256=digest, device_id="h454-win-native-"+"a"*32)
        relay = client.tls.PrivateRelay("windows", "a"*40, client.tls.WINDOWS_LOOPBACK, b"fixture")
        sock = MagicMock()
        sock.__enter__.return_value = sock
        with patch.object(client.tls, "_connection", return_value=sock):
            for device, ok in [(identity, True), ("h454-win-scm-"+"b"*32, False)]:
                raw = ('{"schema":"h454-native-device-status-v1","device_id":"' + device
                       + '","active":true,"owner_bound":true}').encode()
                sock.makefile.return_value = io.BytesIO(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + raw)
                self.assertEqual(h371_scm_status.active(relay, identity, "brc_dev_"+"x"*48), ok)

    def test_cancel_before_verified_pipe_never_polls(self):
        import hashlib
        from scripts import h454_native_win32_worker as worker
        ca = b"fixture"
        pin = hashlib.sha256(ca).hexdigest().encode()
        with (patch.object(worker, "_private_file", side_effect=[ca, pin]),
              patch.object(client.scm, "start", return_value=SimpleNamespace(user_code="ABCD-EFGH")),
              patch.object(client.scm, "poll") as poll):
            finish = client.begin("a"*40, lambda code: None)
            poll.assert_not_called()
            finish()
            with self.assertRaises(client.scm.EnrollmentDenied):
                finish()
            poll.assert_called_once()

    def test_old_identity_rejected_in_scm_manifest(self):
        import hashlib
        from device_fabric import windows_native_reenrollment as native
        from tests import test_h454_windows_native_reenrollment as fixture
        for pilot, device in ((True, fixture.DEVICE), (False, fixture.SCM_DEVICE)):
            manifest = fixture.manifest(pilot=pilot)
            data = fixture.config(pilot=pilot, device=device)
            with self.assertRaises(native.WindowsNativeIdentityDenied):
                native.parse_local_session(manifest, data, expected_release=fixture.RELEASE,
                    expected_manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                    windows_service_pilot=pilot)

    @unittest.skipUnless(__import__("os").name == "posix", "VPS only")
    def test_exact_recovery(self):
        import sqlite3
        from scripts import h371_scm_owner_pair as owner
        db = sqlite3.connect(":memory:", isolation_level=None)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE users(id,username);
            INSERT INTO users VALUES('owner','admin');
            CREATE TABLE devices(device_id,name,user_id,platform,paused,token_hash);
            INSERT INTO devices VALUES('reader','H454 Windows native read-only','owner','win32',0,'old');
        """)
        ident = "h454-win-scm-"+"c"*32
        db.execute("INSERT INTO devices VALUES(?,?,'owner','win32',0,'fixture')",
                   (ident, owner.NAME["windows-scm"]))
        with self.assertRaises(owner.PairDenied):
            owner.retire_failed_pair(db, "wrong")
        owner.retire_failed_pair(db, owner.recovery_reference(ident))
        self.assertEqual(tuple(db.execute("SELECT paused,token_hash FROM devices WHERE device_id='reader'").fetchone()), (0, "old"))
        row = db.execute("SELECT paused,token_hash FROM devices WHERE device_id=?", (ident,)).fetchone()
        self.assertEqual(row[0], 1)
        self.assertNotEqual(row[1], "fixture")
        with self.assertRaises(owner.PairDenied):
            owner.retire_failed_pair(db, owner.recovery_reference(ident))
        db.close()
