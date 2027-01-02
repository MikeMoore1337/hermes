"""One-shot SCM staging, using a local dummy transport and synthetic data."""
import ctypes
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch

from scripts import hc4_provision as provision, hc4_scm as scm
from device_fabric.personal_replay import PersonalReplay


class ModeTests(unittest.TestCase):
    def test_scm_arguments(self):
        for args, result in (((scm.NAME,), "run"), ((scm.NAME, "provision"), "provision")):
            argv = (ctypes.c_wchar_p * len(args))(*args)
            self.assertEqual(scm._mode(len(args), argv), result)
        for args in ([], ["other"], [scm.NAME, ""], [scm.NAME, "--provision"],
                     [scm.NAME, "provision", "extra"]):
            with self.assertRaises(ValueError):
                scm._mode(len(args), args)

    def test_enrollment_pin_is_distinct(self):
        reg = Mock()
        reg.OpenKey.return_value.__enter__ = Mock()
        reg.OpenKey.return_value.__exit__ = Mock(return_value=False)
        reg.KEY_READ, reg.KEY_WOW64_64KEY, reg.REG_SZ = 1, 2, 3
        with patch.dict(sys.modules, {"winreg": reg}):
            reg.QueryValueEx.side_effect = [(None, 0)]
            with self.assertRaises(provision.ServiceDenied):
                provision._pin()
            reg.QueryValueEx.side_effect = [FileNotFoundError(), ("0" * 64, 3)]
            self.assertEqual(provision._pin(), "0" * 64)
            self.assertEqual([call.args[1] for call in reg.QueryValueEx.call_args_list],
                             ["ActiveManifest", "ActiveManifest", "EnrollmentManifest"])
            reg.QueryValueEx.side_effect = [FileNotFoundError(), ("a" * 64, 1)]
            with self.assertRaises(provision.ServiceDenied):
                provision._pin()


class StagingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        self.base, self.root = home / "BASE", home / "HC4 Acceptance"
        self.state = self.base / "state"
        self.pending = self.state / "pending"
        paths = (self.root, self.state, self.base / "temp")
        for path in paths:
            path.mkdir(parents=True)
        self.stop = threading.Event()
        self.digest = b"a" * 32
        self.acl = self.replace(provision.host_worker, "windows_acl_digest", self.digest)
        self.replace(provision.runtime, "ROOT", new=self.root)
        self.replace(provision.runtime, "BASE", new=self.base)
        self.identity = self.replace(provision.session, "_identity", True)
        self.crypt = self.replace(provision.session.dpapi, "_crypt", b"sealed" * 20)
        self.pin = self.replace(provision, "_pin")
        self.device = "hc4-win-" + "0" * 32
        self.secret = "brc_dev_" + "Z" * 44
        self.fetch = self.replace(provision, "_fetch", (self.device, self.secret, b"K" * 48))
        self.replace(provision.runtime, "_file", new=Path.read_bytes)
        info = self.root.stat()
        files = ("relay.crt", "issuer.crt", "client.crt", "client.key")
        for name in files:
            (self.base / name).write_bytes(name.encode())
        self.cfg = dict(dev=info.st_dev, ino=info.st_ino, release="b" * 40, client="client",
                        issuer_leaf="c" * 64, files={f: hashlib.sha256(f.encode()).hexdigest() for f in files},
                        acl={str(p): self.digest.hex() for d in paths for p in (d, *d.parents)})
        self.enroll()

    def replace(self, module, name, result=None, **kw):
        if not kw:
            kw = dict(return_value=result)
        update = patch.object(module, name, **kw)
        self.addCleanup(update.stop)
        return update.start()

    def enroll(self):
        blob = json.dumps(self.cfg).encode()
        (self.base / "enrollment.json").write_bytes(blob)
        self.pin.return_value = hashlib.sha256(blob).hexdigest()

    def deny(self):
        with self.assertRaisesRegex(provision.ServiceDenied, "^host_service_denied$"):
            provision.provision(self.stop)

    def test_stage_once_no_autoactivation(self):
        provision.provision(self.stop)
        data = (self.pending / "manifest.json").read_bytes()
        manifest = json.loads(data)
        self.assertEqual(manifest["device"], self.device)
        self.assertEqual(manifest["files"]["verifier"], hashlib.sha256(b"K" * 48).hexdigest())
        self.assertEqual((self.pending / "sealed").read_bytes(), self.crypt.return_value)
        self.crypt.assert_called_once_with(self.secret.encode(), provision.session._entropy(
            self.device, hashlib.sha256(data).hexdigest()), decrypt=False)
        PersonalReplay(self.state)
        for name in ("sealed", "verifier", "manifest.json"):
            self.assertFalse((self.base / name).exists())
            self.assertNotIn(self.secret.encode(), (self.pending / name).read_bytes())
        self.deny()
        self.fetch.assert_called_once()

    def test_refuse_before_fetch(self):
        self.identity.return_value = False
        self.deny()
        self.pin.assert_not_called()
        self.identity.return_value = True
        self.pin.return_value = "0" * 64
        self.deny()
        self.enroll()
        self.acl.return_value = b"b" * 32
        self.deny()
        self.acl.return_value = self.digest
        (self.base / "client.key").write_bytes(b"modified")
        self.deny()
        self.assertFalse(self.pending.exists())
        self.fetch.assert_not_called()

    def test_invalid_scope(self):
        for field, wrong in (("dev", self.cfg["dev"] + 1), ("ino", -1), ("acl", {}),
                             ("client", "wrong client"), ("release", "abc"), ("files", {})):
            previous = self.cfg[field]
            self.cfg[field] = wrong
            self.enroll()
            self.deny()
            self.cfg[field] = previous
        self.cfg["device"] = self.device
        self.enroll()
        self.deny()
        self.fetch.assert_not_called()

    def test_existing_state(self):
        for path in (self.base / "manifest.json", self.base / "sealed", self.base / "verifier",
                     self.state / "read-replay.sqlite3", self.pending):
            path.write_bytes(b"original")
            self.deny()
            self.assertEqual(path.read_bytes(), b"original")
            path.unlink()
        self.fetch.assert_not_called()

    def test_revoke_during_fetch(self):
        def revoke(*args):
            self.stop.set()
            return self.fetch.return_value
        self.fetch.side_effect = revoke
        self.deny()
        self.crypt.assert_not_called()
        self.assertEqual(list(self.pending.iterdir()), [])

    def test_partial_failure_is_not_replayed(self):
        self.crypt.side_effect = ValueError(self.secret)
        self.deny()
        self.deny()
        self.fetch.assert_called_once()
        self.assertEqual(list(self.pending.iterdir()), [])
