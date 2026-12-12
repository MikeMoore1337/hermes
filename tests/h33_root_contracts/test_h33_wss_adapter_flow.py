"""Real local files and locks with a synthetic Docker daemon; never production."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import h33_wss_files as files
from scripts import h33_wss_host as host
from scripts import h33_wss_journal as journal
from scripts import h33_wss_transaction as transaction
from scripts import h454_paired_rollback_gc as gc


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class AdapterFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-adapter-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pin_root, self.tls, self.etc = (self.root / name for name in ("pins", "tls", "etc"))
        for directory in (self.pin_root, self.tls, self.etc):
            directory.mkdir(mode=0o700)
        self.relay_id, self.old_id, self.new_id = "a" * 64, "b" * 64, "c" * 64
        self.relay_image, self.wss_image = "sha256:" + "d" * 64, "sha256:" + "e" * 64
        self.old_source, self.new_source = b"synthetic anchor", b"synthetic active"
        self.current_source = self.pin_root / host.CURRENT_SOURCE
        self.current_source.write_bytes(self.new_source); self.current_source.chmod(0o444)
        self.anchor = self.pin_root / "proxy.mjs"
        self.anchor.write_bytes(self.old_source); self.anchor.chmod(0o444)
        for name, value in (("ca.crt", b"synthetic ca"), ("relay.crt", b"synthetic cert"),
                            ("relay.key", b"synthetic key")):
            file = self.tls / name
            file.write_bytes(value)
            if name == "relay.key": os.chown(file, 0, 65534)
            file.chmod(0o440 if name == "relay.key" else 0o444)
        self.pins = {"version": 1, "relay_id": "1" * 64, "relay_name": gc.RELAY,
                     "relay_image": "sha256:" + "2" * 64, "network_id": "3" * 64,
                     "network_name": "fixture", "relay_ipv4": "172.29.0.2",
                     "gateway_ipv4": "172.29.0.1", "sidecar_id": "4" * 64,
                     "sidecar_name": gc.PROXY, "sidecar_image": "sha256:" + "5" * 64,
                     "profile_sha256": "6" * 64, "proxy_sha256": journal.sha256(self.old_source),
                     "ca_sha256": journal.sha256(b"synthetic ca"),
                     "certificate_sha256": journal.sha256(b"synthetic cert"),
                     "key_sha256": journal.sha256(b"synthetic key"), "tls_directory": str(self.tls)}
        self.raw_pins = json.dumps(self.pins, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
        self.pin_path = self.pin_root / "pins.json"
        self.pin_path.write_bytes(self.raw_pins); self.pin_path.chmod(0o600)
        marker = self.pin_root / host.CAPACITY_MARKER
        marker.write_bytes(journal.CAPACITY); marker.chmod(0o600)
        mounts = [(self.current_source, "/run/h454-wss/proxy.mjs"),
                  (self.tls / "relay.key", "/run/h454-wss/relay.key"),
                  (self.tls / "relay.crt", "/run/h454-wss/relay.crt")]
        self.relay = {"Id": self.relay_id, "Image": self.relay_image, "Name": "/" + gc.RELAY,
                      "State": {"Running": True, "Restarting": False}}
        self.old = {"Id": self.old_id, "Image": self.wss_image, "Name": "/" + gc.PROXY,
                    "State": {"Running": True, "Restarting": False, "Status": "running", "Pid": 12345},
                    "Config": {"Hostname": "1" * 12, "User": "65534:65534", "Entrypoint": ["node"],
                               "Cmd": ["/run/h454-wss/proxy.mjs"],
                               "Env": ["H454_SSH_SOURCE_IPV4=172.29.0.1"],
                               "Labels": {"com.hermes.h454.role": "wss-proxy",
                                          "com.hermes.h454.request": "f" * 64}},
                    "HostConfig": {"NetworkMode": "container:" + self.relay_id, "ReadonlyRootfs": True,
                                   "Privileged": False, "CapDrop": ["ALL"], "OomKillDisable": False,
                                   "PidsLimit": 32, "Memory": 134_217_728,
                                   "SecurityOpt": ["no-new-privileges"],
                                   "RestartPolicy": {"Name": "unless-stopped"}, "PortBindings": {},
                                   "PublishAllPorts": False,
                                   "Mounts": [{"Type": "bind", "Source": str(src), "Target": dest,
                                               "ReadOnly": True} for src, dest in mounts]},
                    "Mounts": [{"Type": "bind", "Source": str(src), "Destination": dest, "RW": False}
                               for src, dest in mounts]}
        self.containers = {self.relay_id: self.relay, self.old_id: self.old}
        self.operations = []
        self.old_profile = host.profile_digest(self.old)
        self.baseline = transaction.Baseline(self.relay_id, self.old_id, journal.sha256(self.raw_pins),
                                             self.old_profile, journal.sha256(self.old_source),
                                             journal.sha256(self.new_source), 9)
        self.real_stat = os.stat

        def stat_fixture(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith("/proc/12345/root/run/h454-wss/"):
                name = path.rsplit("/", 1)[-1]
                actual = self.pin_root / "h33-active" / name if name == "proxy.mjs" else self.tls / name
                return self.real_stat(actual)
            return self.real_stat(path, *args, **kwargs)

        def inspect(kind, identity):
            if kind != "container": raise AssertionError("unexpected inspect kind")
            matches = [item for item in self.containers.values()
                       if item["Id"] == identity or item["Name"] == "/" + identity]
            if len(matches) != 1: raise OSError("synthetic container not found")
            return copy.deepcopy(matches[0])

        def list_docker(*args, **kwargs):
            if args[:2] == ("ps", "--all"):
                return "\n".join(item["Name"][1:] for item in self.containers.values())
            raise AssertionError("unexpected Docker inventory call")

        def docker(*args):
            self.operations.append(args)
            action = args[0]
            if action == "stop":
                item = self.containers[args[-1]]
                item["State"].update(Running=False, Restarting=False, Status="exited", Pid=0)
                return item["Id"]
            if action == "rename":
                self.containers[args[1]]["Name"] = "/" + args[2]
                return ""
            if action == "create":
                candidate = copy.deepcopy(self.old)
                candidate.update(Id=self.new_id, Name="/" + gc.PROXY)
                candidate["State"].update(Running=False, Restarting=False, Status="created", Pid=0)
                candidate["Config"]["Hostname"] = self.relay_id[:12]
                candidate["Config"]["Labels"]["com.hermes.h33.recovery"] = journal.sha256(self.raw_pins)
                candidate["HostConfig"]["Mounts"][0]["Source"] = str(self.pin_root / "h33-active" / "proxy.mjs")
                candidate["Mounts"][0]["Source"] = str(self.pin_root / "h33-active" / "proxy.mjs")
                self.containers[self.new_id] = candidate
                return self.new_id
            if action == "start":
                item = self.containers[args[1]]
                item["State"].update(Running=True, Restarting=False, Status="running", Pid=12345)
                return item["Id"]
            raise AssertionError("unexpected Docker mutation")

        def snapshot(pins, directory, tlsdir):
            candidate = inspect("container", pins["sidecar_id"])
            if directory != self.pin_root / "h33-active" or candidate["Id"] != self.new_id:
                raise AssertionError("wrong active directory or candidate")
            return copy.deepcopy(self.relay), candidate

        @contextmanager
        def outer_locks(_self): yield

        patchers = [mock.patch.object(gc, "PIN_ROOT", self.pin_root),
                    mock.patch.object(gc, "ACTIVE_POLICY", self.etc / "active.json"),
                    mock.patch.object(gc, "POLICY", self.etc / "paired.json"),
                    mock.patch.object(host.h01_gc, "ARCHIVE_RECEIPT", self.etc / "archive.json"),
                    mock.patch.object(host, "RELAY", self.relay_id), mock.patch.object(host, "SIDECAR", self.old_id),
                    mock.patch.object(host, "RELAY_IMAGE", self.relay_image), mock.patch.object(host, "SIDECAR_IMAGE", self.wss_image),
                    mock.patch.object(host, "PINS_SHA256", journal.sha256(self.raw_pins)),
                    mock.patch.object(host, "PROFILE_SHA256", self.old_profile),
                    mock.patch.object(host, "OLD_SOURCE_SHA256", journal.sha256(self.old_source)),
                    mock.patch.object(host, "CURRENT_SOURCE_SHA256", journal.sha256(self.new_source)),
                    mock.patch.object(host, "FIXED", transaction.Baseline(self.relay_id, self.old_id,
                        journal.sha256(self.raw_pins), self.old_profile, journal.sha256(self.old_source),
                        journal.sha256(self.new_source), 0)),
                    mock.patch.object(host.stage1, "PIN_ROOT", self.pin_root), mock.patch.object(host.stage1, "PINS", self.pin_path),
                    mock.patch.object(host.HostBackend, "outer_locks", outer_locks),
                    mock.patch.object(host, "read_current_baseline", return_value=self.baseline),
                    mock.patch.object(host, "storage_observation", return_value={}),
                    mock.patch.object(host.wss, "_inspect", side_effect=inspect),
                    mock.patch.object(gc, "docker", side_effect=list_docker), mock.patch.object(host.stage1, "docker", side_effect=docker),
                    mock.patch.object(host.wss, "_snapshot", side_effect=snapshot), mock.patch.object(host.wss, "_namespace"),
                    mock.patch.object(host.wss, "_tls"), mock.patch.object(host.prior, "private_status_denied"),
                    mock.patch.object(host.stage1.legacy, "healthy", return_value=True),
                    mock.patch.object(host.stage1, "load_existing_wss", return_value=object()),
                    mock.patch.object(host, "_read_only_reconcile", return_value="READY"),
                    mock.patch.object(host.os, "stat", side_effect=stat_fixture)]
        for patcher in patchers:
            patcher.start(); self.addCleanup(patcher.stop)

    def test_complete_cutover_and_rollback_preserve_original_anchor(self):
        adapter = host.HostBackend("f" * 40, reviewed_storage={"required_free_bytes": 1024, "devices": {}})
        result = transaction.cutover(adapter, self.baseline)
        self.assertEqual(result.phase, "COMPLETE")
        self.assertEqual((self.pin_root / "pins.json").read_bytes(), self.raw_pins)
        self.assertEqual(self.anchor.read_bytes(), self.old_source)
        self.assertEqual((self.pin_root / "h33-active" / "proxy.mjs").read_bytes(), self.new_source)
        self.assertTrue(gc.ACTIVE_POLICY.is_file())
        self.assertEqual(self.containers[self.old_id]["Name"], "/" + host.OLD_CHECKPOINT)
        self.assertTrue(self.containers[self.relay_id]["State"]["Running"])
        restored = transaction.recover(adapter, result)
        self.assertEqual(restored.phase, "RECOVERED")
        self.assertFalse(gc.ACTIVE_POLICY.exists())
        self.assertEqual(self.containers[self.old_id]["Name"], "/" + gc.PROXY)
        self.assertTrue(self.containers[self.old_id]["State"]["Running"])
        self.assertEqual((self.pin_root / "pins.json").read_bytes(), self.raw_pins)
        self.assertEqual(self.anchor.read_bytes(), self.old_source)
        self.assertEqual((self.pin_root / host.CAPACITY_MARKER).read_bytes(), journal.CAPACITY)
        self.assertTrue(all(not (op[0] in ("stop", "rename", "rm") and self.relay_id in op)
                            for op in self.operations))


if __name__ == "__main__":
    unittest.main()
