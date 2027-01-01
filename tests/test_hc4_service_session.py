"""No installed services or live credentials."""
from unittest.mock import patch

from scripts import hc4_service_session as service, h454_native_win32_worker as reader
from tests.host_wire import TOKEN, link, wire
from tests.test_hc4_windows_host_session import HostFixture


class ServiceTests(HostFixture):
    def setUp(self):
        super().setUp()
        self.manifest = "a" * 64
        self.device = self.config.device_id
        for name in ("hc4_sid_verified", "restricted_service_token"):
            mock = patch.object(service, name, return_value=True)
            setattr(self, name, mock.start())
            self.addCleanup(mock.stop)

    def test_accounts_not_interchangeable(self):
        with patch.object(reader, "_restricted_account", return_value=False) as check:
            self.assertFalse(reader.hc4_sid_verified())
            check.assert_called_once_with(r"NT SERVICE\HermesCommanderHC4")
            self.assertFalse(reader.service_sid_verified())
            check.assert_called_with(r"NT SERVICE\HermesCommanderNative")

    def test_entropy_is_scoped(self):
        entropy = service._entropy(self.device, self.manifest)
        self.assertNotEqual(entropy, service._entropy(self.device, "b" * 64))
        self.assertNotEqual(entropy, service._entropy("hc4-win-" + "0" * 32, self.manifest))
        for bad in ("h454-win-scm-", "hc2-lin-", "h454-win-personal-"):
            with self.assertRaises(ValueError):
                service.seal(TOKEN, device=bad + "0" * 32, manifest=self.manifest)

    def test_denial_before_key_access(self):
        with patch.object(service.dpapi, "_crypt") as crypt:
            for gate in (self.hc4_sid_verified, self.restricted_service_token):
                gate.return_value = False
                with self.assertRaises(ValueError):
                    service.seal(TOKEN, device=self.device, manifest=self.manifest)
                gate.return_value = True
            crypt.assert_not_called()

    def test_session_and_acl(self):
        worker = service.host_worker
        worker.PersonalReplay(self.config.state_directory, create=True)
        info = self.root.stat()
        pin = service.WindowsHostPin(self.root, info.st_dev, info.st_ino, 1,
                                     self.scratch, self.desktop, frozenset({("cmd", "echo test")}))
        cfg = link(self.config)
        with wire([]) as (ws, connect), patch.object(worker, "windows_acl_digest", return_value=b"x"*32), \
                patch.object(service.dpapi, "_crypt", return_value=b"a"*64) as crypt, \
                patch("device_fabric.windows_host_session.restricted_service_token", return_value=True):
            sealed = service.seal(TOKEN, device=self.device, manifest=self.manifest)
            entropy = crypt.call_args.args[1]
            crypt.reset_mock()
            args = dict(sealed=sealed, manifest=self.manifest, relay=cfg.relay, client=cfg.client,
                        admission=self.config, owner=cfg.owner, pin=pin, connect=connect,
                        acl_pins=(b"x"*32,)*3, service_verified=lambda: True)
            for change in (dict(acl_pins=(b"y"*32,)*3), dict(service_verified=lambda: False)):
                with self.assertRaises(ValueError):
                    service.serve(**(args | change))
            crypt.assert_not_called()
            crypt.return_value = TOKEN.encode()
            self.assertEqual(service.serve(**args), "idle_timeout")
            crypt.assert_called_once_with(sealed, entropy, decrypt=True)
            self.assertTrue(ws.sent)
