import unittest
from hashlib import sha256
from unittest.mock import patch

from scripts import h1134_diagnostic_candidate as gate


class DiagnosticCandidate(unittest.TestCase):
    def setUp(self):
        self.pins = ["a"*64, "b"*64, "c"*64, 1700000000, sha256(("7:" + "a"*64).encode()).hexdigest()]

    @patch.object(gate, "socket_identity", return_value=(1, 2, 3))
    def test_isolated_arguments_and_owner(self, _):
        args, _ = gate.candidate("sha256:" + "f"*64, "e"*64, gate.Binding(*self.pins), 7)
        self.assertEqual(args[0], "create")
        self.assertIn("--pull=never", args)
        self.assertIn(f"type=bind,src={gate.SOURCE},dst={gate.DESTINATION},readonly", args)
        self.assertEqual(sum(a.startswith("HERMES_DIAGNOSTICS_") for a in args), 4)
        self.assertFalse(any(self.pins[-1] in arg for arg in args))
        for index, value in [(0, "x"), (2, self.pins[1]), (3, 9999999999), (4, "0"*64)]:
            copy = self.pins.copy()
            copy[index] = value
            with self.assertRaises(ValueError):
                gate.Binding(*copy).environment(7)

    @patch.object(gate, "socket_identity", return_value=(1, 2, 3))
    def test_replaced_socket_or_writable_mount_denied(self, mock):
        mount = dict(Type="bind", Source=str(gate.SOURCE), Destination=gate.DESTINATION, RW=False)
        relay = dict(Config=dict(User="979:975"), HostConfig=dict(ReadonlyRootfs=True), Mounts=[mount])
        gate.verify_mount(relay, mock.return_value)
        with self.assertRaises(ValueError):
            gate.verify_mount(relay, (1, 3, 4))
        for change in (dict(RW=True), dict(Source=str(gate.SOURCE.parent)), dict(Type="volume")):
            with self.assertRaises(ValueError):
                gate.verify_mount(dict(relay, Mounts=[dict(mount, **change)]), mock.return_value)

    def test_socket_metadata(self):
        from types import SimpleNamespace
        import stat
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700)
        sock = SimpleNamespace(st_uid=979, st_mode=stat.S_IFSOCK | 0o600, st_nlink=1,
                               st_dev=1, st_ino=2, st_ctime_ns=3)
        with (patch.object(gate, "relay_uid", return_value=979),
              patch.object(gate.Path, "resolve", return_value=gate.SOURCE.parent),
              patch.object(gate.Path, "lstat", side_effect=[directory, sock] * 2)):
            self.assertEqual(gate.socket_identity(), (1, 2, 3))
            directory.st_mode |= 0o001
            with self.assertRaises(ValueError):
                gate.socket_identity()
