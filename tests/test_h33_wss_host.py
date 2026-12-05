"""Synthetic negative tests of the immutable H-33 WSS host preflight."""
from __future__ import annotations

import copy
import unittest
from unittest import mock

from scripts import h33_wss_host as host
from scripts.h33_wss_transaction import Hold


class HostIdentityTests(unittest.TestCase):
    def setUp(self):
        self.pins = {"relay_id": "e" * 64, "network_name": "fixture", "network_id": "c" * 64,
                     "relay_ipv4": "172.29.0.2", "gateway_ipv4": "172.29.0.1"}
        self.relay = {
            "Id": "a" * 64, "Image": "sha256:" + "b" * 64, "Name": "/" + host.gc.RELAY,
            "State": {"Running": True, "Paused": False, "Restarting": False},
            "NetworkSettings": {"Networks": {"fixture": {
                "NetworkID": "c" * 64, "IPAddress": "172.29.0.2",
                "IPAMConfig": {"IPv4Address": "172.29.0.2"}, "GlobalIPv6Address": ""}}},
        }
        self.sidecar = {
            "Id": "d" * 64, "Image": "sha256:" + "f" * 64, "Name": "/" + host.gc.PROXY,
            "State": {"Running": True, "Paused": False, "Restarting": False},
            "Config": {"Hostname": "e" * 12, "User": "65534:65534", "Entrypoint": ["node"],
                       "Cmd": ["/run/h454-wss/proxy.mjs"], "Env": ["H454_SSH_SOURCE_IPV4=172.29.0.1"]},
            "HostConfig": {"NetworkMode": "container:" + "a" * 64, "ReadonlyRootfs": True,
                           "Privileged": False, "CapDrop": ["ALL"], "OomKillDisable": False,
                           "PidsLimit": 32, "Memory": 134_217_728, "SecurityOpt": ["no-new-privileges"],
                           "RestartPolicy": {"Name": "unless-stopped"}, "PortBindings": {},
                           "PublishAllPorts": False},
            "Mounts": [],
        }
        self.network = {"Id": "c" * 64, "Name": "fixture", "Driver": "bridge", "Internal": True,
                        "EnableIPv6": False, "IPAM": {"Config": [{"Gateway": "172.29.0.1", "Subnet": "172.29.0.0/24"}]},
                        "Containers": {"a" * 64: {}}}
        self.constants = mock.patch.multiple(
            host, RELAY="a" * 64, SIDECAR="d" * 64, RELAY_IMAGE="sha256:" + "b" * 64,
            SIDECAR_IMAGE="sha256:" + "f" * 64, PROFILE_SHA256=host.profile_digest(self.sidecar),
        )
        self.constants.start()
        self.addCleanup(self.constants.stop)

    def check(self):
        host.validate_identity(self.relay, self.sidecar, self.network, self.pins)

    def test_exact_baseline_is_accepted(self):
        self.check()

    def test_unknown_profile_or_foreign_relay_is_refused(self):
        self.sidecar["Config"]["Hostname"] = "foreign-host"
        with self.assertRaisesRegex(Hold, "PROFILE_DRIFT"):
            self.check()
        self.sidecar["Config"]["Hostname"] = "e" * 12
        self.relay["Id"] = "9" * 64
        with self.assertRaisesRegex(Hold, "RELAY_DRIFT"):
            self.check()

    def test_exact_fingerprint_does_not_replace_independent_security_checks(self):
        scenarios = (
            ("SIDECAR_RUNTIME", lambda x: x["HostConfig"].update(Privileged=True)),
            ("SIDECAR_RUNTIME", lambda x: x["HostConfig"].update(Memory=2**30)),
            ("SIDECAR_ENV", lambda x: x["Config"]["Env"].append("NODE_OPTIONS=synthetic")),
            ("SIDECAR_CONFIG", lambda x: x["Config"].update(Hostname="unrelated")),
        )
        original = copy.deepcopy(self.sidecar)
        for reason, mutate in scenarios:
            with self.subTest(reason=reason):
                self.sidecar = copy.deepcopy(original)
                mutate(self.sidecar)
                with mock.patch.object(host, "PROFILE_SHA256", host.profile_digest(self.sidecar)):
                    with self.assertRaisesRegex(Hold, reason):
                        self.check()

    def test_non_internal_or_wrong_network_is_refused(self):
        self.network["Internal"] = False
        with self.assertRaisesRegex(Hold, "NETWORK"):
            self.check()


if __name__ == "__main__":
    unittest.main()
