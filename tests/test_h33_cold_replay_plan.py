"""Pure cold replay planning with synthetic configuration; no Docker or VPS."""
from __future__ import annotations

import copy
import unittest

from scripts.h33_cold_replay_plan import ColdPlanHold, plan_pair


OLD_RELAY = "a" * 64
OLD_PROXY = "b" * 64
NEW_RELAY = "c" * 64
RELAY_IMAGE = "sha256:" + "d" * 64
PROXY_IMAGE = "sha256:" + "e" * 64
HOSTNAME = "0123456789ab"


def saved_pair():
    def row(image, mounts, mode, networks):
        return {
            "Image": image, "Status": "exited",
            "Config": {"Hostname": HOSTNAME, "Domainname": "", "Image": "old-tag",
                       "Env": ["SYNTHETIC_SECRET=value"], "User": "65534:65534", "Volumes": None},
            "HostConfig": {"NetworkMode": mode, "ReadonlyRootfs": True, "Privileged": False,
                           "AutoRemove": False, "Devices": [], "DeviceRequests": [],
                           "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
                           "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"],
                           "Memory": 268435456, "Mounts": mounts},
            "Mounts": [{"Type": m["Type"], "Source": m["Source"], "Destination": m["Target"],
                        "RW": not m.get("ReadOnly", False)} for m in mounts],
            "Networks": networks,
        }
    relay = row(RELAY_IMAGE, [
        {"Type": "bind", "Source": "/state", "Target": "/state"},
        {"Type": "bind", "Source": "/registry.json", "Target": "/registry.json", "ReadOnly": True},
    ], "hermes-net", {"hermes-net": {"IPAMConfig": {"IPv4Address": "172.29.231.4"},
                                      "Aliases": ["relay"], "IPAddress": "172.29.231.4"}})
    relay["Config"]["ExposedPorts"] = {"3000/tcp": {}}
    proxy = row(PROXY_IMAGE, [
        {"Type": "bind", "Source": "/old/cert", "Target": "/cert", "ReadOnly": True},
    ], "container:" + OLD_RELAY, {})
    proxy["Config"]["ExposedPorts"] = None
    return relay, proxy


def build(relay, proxy, **overrides):
    kwargs = {"old_relay_id": OLD_RELAY, "old_proxy_id": OLD_PROXY, "new_relay_id": NEW_RELAY,
              "relay_image": RELAY_IMAGE, "proxy_image": PROXY_IMAGE,
              "retired_ids": (OLD_RELAY, OLD_PROXY), "preexisting_ids": ("1" * 64,),
              "restored_root": "/private", "source_replacements": {"/old/cert": "/private/cert"}}
    kwargs.update(overrides)
    return plan_pair(relay, proxy, **kwargs)


class ColdReplayPlanTests(unittest.TestCase):
    def test_staged_pair_preserves_mount_access_and_remaps_only_proxy_network(self):
        relay, proxy = saved_pair()
        original = copy.deepcopy((relay, proxy))
        result = build(relay, proxy)
        self.assertEqual((relay, proxy), original)
        self.assertEqual(result.relay_request["Image"], RELAY_IMAGE)
        self.assertEqual(result.proxy_request["Image"], PROXY_IMAGE)
        self.assertEqual(result.relay_request["Hostname"], HOSTNAME)
        self.assertNotIn("Hostname", result.proxy_request)
        self.assertEqual(result.expected_hostname_after_start, HOSTNAME)
        self.assertEqual(result.proxy_request["HostConfig"]["NetworkMode"], "container:" + NEW_RELAY)
        self.assertEqual(result.proxy_request["HostConfig"]["Mounts"][0]["Source"], "/private/cert")
        self.assertNotIn("ReadOnly", result.relay_request["HostConfig"]["Mounts"][0])
        self.assertTrue(result.relay_request["HostConfig"]["Mounts"][1]["ReadOnly"])
        self.assertTrue(result.proxy_request["HostConfig"]["Mounts"][0]["ReadOnly"])
        self.assertEqual(result.relay_request["HostConfig"]["RestartPolicy"]["Name"], "no")
        self.assertEqual(result.proxy_request["HostConfig"]["RestartPolicy"]["Name"], "no")
        self.assertEqual(result.relay_restart_after_admission["Name"], "unless-stopped")
        self.assertEqual(result.proxy_restart_after_admission["Name"], "unless-stopped")
        endpoint = result.relay_request["NetworkingConfig"]["EndpointsConfig"]["hermes-net"]
        self.assertEqual(endpoint["IPAMConfig"]["IPv4Address"], "172.29.231.4")
        self.assertNotIn("IPAddress", endpoint)
        self.assertNotIn("SYNTHETIC_SECRET", repr(result))

    def test_drifted_identity_network_mount_or_runtime_is_refused(self):
        cases = (
            ("image", lambda r, p: r.update(Image="sha256:" + "f" * 64), "SAVED_IDENTITY_DRIFT"),
            ("running", lambda r, p: p.update(Status="running"), "SAVED_IDENTITY_DRIFT"),
            ("network", lambda r, p: p["HostConfig"].update(NetworkMode="container:" + OLD_PROXY), "PAIR_NETWORK_DRIFT"),
            ("hostname", lambda r, p: p["Config"].update(Hostname="otherhost123"), "PAIR_NETWORK_DRIFT"),
            ("read_write", lambda r, p: r["Mounts"][0].update(RW=False), "MOUNT_DECLARATION_DRIFT"),
            ("duplicate_target", lambda r, p: r["HostConfig"]["Mounts"][1].update(Target="/state"), "MOUNT_SCOPE_INVALID"),
            ("privileged", lambda r, p: r["HostConfig"].update(Privileged=True), "SAVED_RUNTIME_UNSAFE"),
            ("privileged_type", lambda r, p: r["HostConfig"].update(Privileged=0), "SAVED_RUNTIME_UNSAFE"),
            ("device", lambda r, p: p["HostConfig"].update(Devices=[{"PathOnHost": "/dev/x"}]), "SAVED_RUNTIME_UNSAFE"),
            ("mountpoint_creation", lambda r, p: r["HostConfig"]["Mounts"][0].update(BindOptions={"CreateMountpoint": True}), "MOUNT_SCOPE_INVALID"),
            ("restart", lambda r, p: r["HostConfig"].update(RestartPolicy={"Name": "always"}), "SAVED_RESTART_POLICY_DRIFT"),
            ("bad_ip", lambda r, p: r["Networks"]["hermes-net"]["IPAMConfig"].update(IPv4Address="bad"), "RELAY_NETWORK_DRIFT"),
            ("not_finite", lambda r, p: r["HostConfig"].update(CpuPercent=float("nan")), "CONFIG_TYPE_INVALID"),
            ("old_id_in_env", lambda r, p: r["Config"]["Env"].append("SOURCE=" + OLD_PROXY), "RETIRED_ID_REFERENCE"),
        )
        for label, change, reason in cases:
            with self.subTest(case=label):
                relay, proxy = saved_pair()
                change(relay, proxy)
                with self.assertRaisesRegex(ColdPlanHold, reason):
                    build(relay, proxy)

    def test_replacements_and_new_ids_are_bounded(self):
        relay, proxy = saved_pair()
        for options, reason in (
            ({"source_replacements": {"/not-in-pair": "/private/x"}}, "SOURCE_REPLACEMENT_INVALID"),
            ({"source_replacements": {"/old/cert": "/state"}}, "SOURCE_REPLACEMENT_INVALID"),
            ({"source_replacements": {"/old/cert": "/elsewhere/cert"}}, "SOURCE_REPLACEMENT_INVALID"),
            ({"restored_root": "/", "source_replacements": {"/old/cert": "/registry.json"}}, "SOURCE_REPLACEMENT_INVALID"),
            ({"restored_root": "/private/../other"}, "SOURCE_REPLACEMENT_INVALID"),
            ({"source_replacements": {"/old/cert": "/private/../other"}}, "SOURCE_REPLACEMENT_INVALID"),
            ({"source_replacements": {"/state": "/private/state"}}, "WRITABLE_SOURCE_REPLACEMENT_REFUSED"),
            ({"new_relay_id": OLD_PROXY}, "PAIR_IDENTITY_INVALID"),
            ({"new_relay_id": OLD_RELAY[:12] + "f" * 52}, "PAIR_IDENTITY_INVALID"),
            ({"preexisting_ids": (NEW_RELAY,)}, "PAIR_IDENTITY_INVALID"),
            ({"retired_ids": (OLD_RELAY, OLD_RELAY)}, "PAIR_IDENTITY_INVALID"),
        ):
            with self.subTest(options=options), self.assertRaisesRegex(ColdPlanHold, reason):
                build(relay, proxy, **options)

    def test_existing_sources_cannot_be_swapped_as_restored_copies(self):
        relay, proxy = saved_pair()
        relay["HostConfig"]["Mounts"][1]["Source"] = "/private/registry"
        relay["Mounts"][1]["Source"] = "/private/registry"
        proxy["HostConfig"]["Mounts"][0]["Source"] = "/private/cert"
        proxy["Mounts"][0]["Source"] = "/private/cert"
        with self.assertRaisesRegex(ColdPlanHold, "SOURCE_REPLACEMENT_INVALID"):
            build(relay, proxy, source_replacements={"/private/cert": "/private/registry",
                                                     "/private/registry": "/private/cert"})


if __name__ == "__main__":
    unittest.main()
