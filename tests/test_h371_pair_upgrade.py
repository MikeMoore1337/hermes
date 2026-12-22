"""Simulate interruption at each reversible boundary, without Docker."""
import os
import unittest
from unittest.mock import MagicMock, call, patch

from scripts import h371_pair_upgrade as upgrade


class PairUpgrade(unittest.TestCase):
    def setUp(self):
        self.old = ("relay", "proxy")
        self.new = ("relay2", "proxy2")
        self.sessions = frozenset({"reader"})
        self.host = MagicMock()
        self.host.live.return_value = [{"Id": name} for name in self.old]
        self.host.admit.return_value = self.old, self.new, self.sessions
        self.host.verify.return_value = True
        self.enterContext(patch.object(upgrade, "baseline"))
        self.history = self.enterContext(patch.object(upgrade, "history"))
        self.bundle = self.enterContext(patch.object(upgrade, "verify_bundle"))

    def test_history_drift_before_checkpoint(self):
        self.history.side_effect = ValueError("history")
        with self.assertRaisesRegex(ValueError, "history"):
            upgrade.transition(self.host)
        self.bundle.assert_not_called()
        self.host.park.assert_not_called()

    def test_bad_bundle_before_checkpoint(self):
        self.bundle.side_effect = ValueError("OCI")
        with self.assertRaisesRegex(ValueError, "OCI"):
            upgrade.transition(self.host)
        self.host.checkpoint.assert_not_called()
        self.host.park.assert_not_called()

    def test_order_and_capacity(self):
        upgrade.transition(self.host)
        self.host.assert_has_calls([
            call.checkpoint(self.old, self.new, self.sessions),
            call.journal.checkpoint(self.old, self.new, self.sessions),
            call.park("proxy"), call.park("relay"),
            call.activate("relay2"), call.activate("proxy2"),
            call.verify(self.new, self.sessions, 32), call.commit(self.new)])
        self.host.restore.assert_not_called()

    def test_recovery(self):
        for method in ("park", "activate", "verify", "commit"):
            for index in range(2 if method in ("park", "activate") else 1):
                with self.subTest(method=method, index=index):
                    self.host.reset_mock(side_effect=True)
                    getattr(self.host, method).side_effect = [None] * index + [TimeoutError(), True]
                    with self.assertRaises(TimeoutError):
                        upgrade.transition(self.host)
                    self.host.assert_has_calls([
                        call.unstage("proxy2"), call.unstage("relay2"),
                        call.restore("relay"), call.restore("proxy")])
                    self.host.verify.assert_called_with(self.old, self.sessions, 32)
                    self.host.record_rollback.assert_called_once_with(self.old)

    def test_unverified_recovery_keeps_checkpoint(self):
        self.host.verify.return_value = False
        with self.assertRaisesRegex(ValueError, "RECOVERY_REQUIRED"):
            upgrade.transition(self.host)
        self.host.record_rollback.assert_not_called()
        self.host.commit.assert_not_called()

    def test_no_session_or_overlap(self):
        for new, sessions in [(self.old, self.sessions), (self.new, frozenset())]:
            self.host.admit.return_value = self.old, new, sessions
            with self.assertRaises(ValueError):
                upgrade.transition(self.host)
        self.host.park.assert_not_called()


class Baseline(unittest.TestCase):
    def test_identity_change(self):
        with self.assertRaisesRegex(ValueError, "PAIR_DRIFT"):
            upgrade.baseline([{"Id": "other"}, {"Id": "changed"}])

    def test_capacity_change(self):
        with patch.object(upgrade, "build", return_value=b"server.maxConnections = 8;"):
            with self.assertRaisesRegex(ValueError, "PROXY_DRIFT"):
                upgrade.artifacts()


class DockerActions(unittest.TestCase):
    def test_roundtrip(self):
        old = ("a"*64, "b"*64)
        new = ("c"*64, "d"*64)
        objects = {}
        for ids, suffix, status in [(old, "", "running"), (new, "-h371-staged", "created")]:
            for identity, name in zip(ids, upgrade.NAMES):
                objects[identity] = dict(Id=identity, Name="/" + name + suffix,
                                         State={"Status": status})

        def docker(verb, *args):
            if verb == "rename":
                self.assertNotIn("/" + args[1], [c["Name"] for c in objects.values()])
                objects[args[0]]["Name"] = "/" + args[1]
            else:
                objects[args[-1]]["State"]["Status"] = {"start": "running", "stop": "exited"}[verb]

        ops = upgrade.PairContainers(docker, objects.get, old, new)
        for action, ids in [(ops.park, old[::-1]), (ops.activate, new),
                            (ops.unstage, new[::-1]), (ops.restore, old)]:
            for identity in ids:
                action(identity)
                action(identity)
        for identity, name in zip(old, upgrade.NAMES):
            self.assertEqual(objects[identity]["Name"], "/" + name)
            self.assertEqual(objects[identity]["State"]["Status"], "running")
        objects[old[0]]["Name"] = "/foreign"
        with self.assertRaisesRegex(ValueError, "AMBIGUOUS_CONTAINER"):
            ops.park(old[0])


@unittest.skipUnless(os.name == "posix", "POSIX journal")
class JournalTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.path = self.enterContext(tempfile.TemporaryDirectory())
        self.journal = upgrade.PairJournal(self.path, "a" * 64)
        self.args = (("1", "2"), ("3", "4"), {"private-session"})
        self.journal.checkpoint(*self.args)

    def test_interruption(self):
        self.journal.pending(*self.args)
        self.assertNotIn(b"private-session", (self.journal.path / "prepared").read_bytes())
        with self.assertRaises(ValueError):
            self.journal.pending(*self.args[:2], {"different"})
        with self.assertRaises(ValueError):
            self.journal.checkpoint(*self.args)
        self.journal.finish("restored")
        with self.assertRaises(ValueError):
            self.journal.pending(*self.args)
        with self.assertRaises(FileExistsError):
            self.journal.finish("committed")

    def test_insecure_record(self):
        (self.journal.path / "prepared").chmod(0o644)
        with self.assertRaises(ValueError):
            self.journal.pending(*self.args)


class History(unittest.TestCase):
    def test_inventory(self):
        relay, proxy = upgrade.NAMES
        live = {relay: ["a", "i", "running"], proxy: ["b", "j", "running"]}
        rows = {**live, relay + "-h454-prev": ["c", "i", "exited"],
                proxy + "-h454-prev": ["d", "j", "exited", "container:c"]}
        record = dict(live=live, inventory=rows, rollback="prev")
        upgrade.verify_inventory(record, rows)
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_DRIFT"):
            upgrade.verify_inventory(record, live)
        rows[proxy + "-h454-prev"][3] = "container:a"
        with self.assertRaisesRegex(ValueError, "ROLLBACK_DRIFT"):
            upgrade.verify_inventory(record, rows)

    def test_untrusted_record_not_parsed(self):
        import stat
        with patch.object(upgrade, "ROOT") as root, patch.object(
                upgrade, "private_record", return_value=b"not-json"):
            root.lstat.return_value.st_uid = 0
            root.lstat.return_value.st_mode = stat.S_IFDIR | 0o700
            with self.assertRaisesRegex(ValueError, "HISTORY_DIGEST"):
                upgrade.history()


class RegistryScope(unittest.TestCase):
    def test_scoped_registry(self):
        from scripts import h15_brc_upgrade_preflight as up
        state = dict(Type="bind", Destination="/state", Source="/var/lib/hermes-brc-relay", RW=True)
        registry = dict(Type="bind", Destination=up.REGISTRY_TARGET, Source=str(up.H371_REGISTRY), RW=False)
        container = dict(Mounts=[state, registry], Config=dict(Env=list(up.REGISTRY_ENV)))
        with self.assertRaises(up.UpgradeDenied):
            up.registry_mount_source(container)
        with patch.object(up, "_verify_pinned_registry_file") as check:
            self.assertEqual(up.registry_mount_source(container, h371=True), str(upgrade.REGISTRY))
            check.assert_called_once_with(h371=True)
        for mounts in ([state], [state, dict(registry, RW=True)],
                       [state, dict(registry, Source=str(up.PINNED_REGISTRY_SOURCE))]):
            with self.assertRaises(up.UpgradeDenied):
                up.registry_mount_source(dict(container, Mounts=mounts), h371=True)
