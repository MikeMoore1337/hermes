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
        self.assertNotEqual(
            worker._service_entropy(manifest_sha256=digest, device_id=identity),
            worker._service_entropy(manifest_sha256=digest, device_id="h454-win-native-"+"a"*32))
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
