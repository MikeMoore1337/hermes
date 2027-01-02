import os
from unittest.mock import Mock, patch

from scripts import hc4_pair_channel as pair
from tests import test_host_decision_bridge as bridge


class PairTests(bridge.LinkFixture):
    release = "f"*40
    client_id = "fixture-client"

    def setUp(self):
        super().setUp()
        self.data = self.device, "brc_dev_"+"t"*48, os.urandom(48)
        self.take = Mock(return_value=self.data)

    def send(self):
        pair.deliver(self.down, self.client.certificate_sha256, self.client_id,
                     self.release, take_once=self.take)

    def receive(self):
        return pair.receive(self.up, self.server.certificate_sha256, self.client_id, self.release)

    def test_exact(self):
        self.connect(application=pair.ALPN)
        done = self.pool.submit(self.send)
        self.assertEqual(self.receive(), self.data)
        done.result(5)
        self.take.assert_called_once_with()

    def test_decision_channel_is_not_enrollment(self):
        self.connect()
        for call in (self.receive, self.send):
            with self.assertRaisesRegex(ValueError, "hc4_pair_denied"):
                call()
        self.take.assert_not_called()

    def test_scope_and_nonce_before_consumption(self):
        self.connect(application=pair.ALPN)
        for args in (["other", self.release], [self.client_id, "0"*40]):
            pair._send(self.up, [*pair._scope(*args), "1"*64])
            with self.assertRaises(ValueError):
                self.send()
        self.take.assert_not_called()

    def test_wrong_leaf_and_replayed_reply(self):
        self.connect(application=pair.ALPN)
        with self.assertRaises(ValueError):
            pair.receive(self.up, bytes(32), self.client_id, self.release)
        pair._send(self.down,[*pair._scope(self.client_id,self.release),"0"*64,*self.data[:2],
                              pair.base64.b64encode(self.data[2]).decode()])
        with self.assertRaisesRegex(ValueError,"^hc4_pair_denied$"):
            self.receive()

    def test_reject_other_profiles_and_malformed_credentials(self):
        pair._validate(self.device, "brc_dev_"+"a"*248, self.data[2])
        with self.assertRaises(ValueError):
            pair._validate(self.device, "brc_dev_"+"a"*249, self.data[2])
        for index, value in enumerate(("hc2-lin-"+"a"*32, "invalid", bytes(16))):
            fields = list(self.data)
            fields[index] = value
            with self.assertRaises(ValueError):
                pair._validate(*fields)


if os.name == "posix":
    import tempfile
    import time
    import unittest
    from pathlib import Path
    from scripts.hc4_owner_delivery import reserve

    class ReservationTests(unittest.TestCase):
        def test_state_directory_link(self):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder) / "unit"
                private = root.parent / "private" / root.name
                private.mkdir(mode=0o700, parents=True)
                root.symlink_to(private)
                device = "hc4-win-" + "7"*32
                with self.assertRaises(ValueError):
                    reserve(root, device, int(time.time())+60)
                from scripts import hc4_owner_delivery as delivery
                original = Path.lstat
                def owned(path):
                    if path == root:
                        return Mock(st_uid=0, st_mode=original(path).st_mode)
                    return original(path)
                with patch.object(delivery, "STATE", root), patch.object(Path, "lstat", owned):
                    reserve(root, device, int(time.time())+60)
                self.assertEqual(len(list(private.iterdir())),1)

        def test_one_attempt_even_after_restart(self):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                device = "hc4-win-" + "7"*32
                now = int(time.time())
                for invalid in (now, now+600, True):
                    with self.assertRaises(ValueError):
                        reserve(root, device, invalid)
                with self.assertRaises(ValueError):
                    reserve(root, "hc2-lin-" + "7"*32, now+60)
                self.assertEqual(list(root.iterdir()), [])
                reserve(root, device, now+60)
                with self.assertRaises(FileExistsError):
                    reserve(root, device, now+60)
