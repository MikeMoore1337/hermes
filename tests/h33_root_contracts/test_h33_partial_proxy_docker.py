"""Bound the real adapter's partial-pair identity and configuration checks."""
import copy
import unittest

from scripts import h33_cold_replay_docker as docker
from scripts import h33_cold_replay_transaction as transaction
from scripts import h33_partial_proxy_recovery as partial
from scripts.h33_wss_transaction import Hold
from tests.test_h33_cold_replay_plan import OLD_PROXY, OLD_RELAY, PROXY_IMAGE, RELAY_IMAGE, saved_pair


class FakeDocker(docker.DockerSocket):
    def __init__(self, relay, relay_name, proxy_name):
        self.relay_name, self.proxy_name = relay_name, proxy_name
        self.relay = {"Id": OLD_RELAY, "Name": "/" + relay_name, "Image": relay["Image"],
            "Config": copy.deepcopy(relay["Config"]), "HostConfig": copy.deepcopy(relay["HostConfig"]),
            "Mounts": copy.deepcopy(relay["Mounts"]), "NetworkSettings": {"Networks": copy.deepcopy(relay["Networks"])},
            "State": {"Status": "exited", "Running": False}}
        self.proxy = None
        self.occupied = False
        self.creates = 0

    def verify_engine(self):
        pass

    def image(self, value):
        if value not in (RELAY_IMAGE, PROXY_IMAGE):
            raise Hold("SYNTHETIC_IMAGE_DRIFT")

    def inventory(self):
        return (OLD_RELAY,) if self.proxy is None else (OLD_RELAY, self.proxy["Id"])

    def inspect_existing_name(self, name, *, absent_ok=False):
        if name == self.relay_name:
            return self.relay
        if name == self.proxy_name and self.occupied:
            return {"Id": "9" * 64}
        return None

    def inspect(self, value, *, absent_ok=False):
        if value == OLD_RELAY:
            return self.relay
        if self.proxy is not None and value in (self.proxy["Id"], self.proxy["Name"].lstrip("/")):
            return self.proxy
        if absent_ok:
            return None
        raise Hold("SYNTHETIC_NOT_FOUND")

    def create(self, name, request):
        self.creates += 1
        config = {key: copy.deepcopy(value) for key, value in request.items()
                  if key not in ("HostConfig", "NetworkingConfig")}
        host = copy.deepcopy(request["HostConfig"])
        mounts = [{"Type": item["Type"], "Source": item["Source"], "Destination": item["Target"],
                   "RW": not item.get("ReadOnly", False)} for item in host["Mounts"]]
        self.proxy = {"Id": "8" * 64, "Name": "/" + name, "Image": PROXY_IMAGE,
            "Config": config, "HostConfig": host, "Mounts": mounts, "State": {"Status": "created", "Running": False}}
        return self.proxy["Id"]


class PartialProxyDockerTests(unittest.TestCase):
    def setUp(self):
        self.relay, self.proxy = saved_pair()
        base = transaction.Scope(transaction_id="1" * 64, release_sha="2" * 40,
            old_relay_id=OLD_RELAY, old_proxy_id=OLD_PROXY, relay_image=RELAY_IMAGE, proxy_image=PROXY_IMAGE,
            escrow_sha256="e" * 64, bind_manifest_sha256="f" * 64,
            inventory_sha256=docker.inventory_sha256((OLD_RELAY,)), markers_sha256="4" * 64,
            capacity_identity_sha256="5" * 64, pins_sha256="6" * 64,
            storage_topology_sha256="9" * 64, minimum_free_bytes=4096)
        self.scope = partial.PartialScope(base, "nested-b8d3-rollback", "7" * 64, 1, 2, 1, 3)
        relay_name, proxy_name = partial.expected_names(self.scope)
        self.docker = FakeDocker(self.relay, relay_name, proxy_name)
        self.operations = docker.PartialProxyDocker(self.docker, self.scope, self.relay, self.proxy,
            retired_ids=(OLD_RELAY, OLD_PROXY), preexisting_ids=(OLD_RELAY,), restored_root="/private",
            source_replacements={"/old/cert": "/private/cert"})

    def test_create_preserves_original_relay_id_and_allows_only_inert_proxy(self):
        proxy_id = self.operations.create_partial_proxy(self.scope.base)
        self.operations.verify_partial_proxy(self.scope.base, proxy_id)
        self.assertEqual(self.docker.proxy["HostConfig"]["NetworkMode"], "container:" + OLD_RELAY)
        self.assertEqual(self.docker.proxy["HostConfig"]["RestartPolicy"]["Name"], "no")
        self.assertEqual(self.docker.proxy["HostConfig"]["Mounts"][0]["Source"], "/private/cert")
        self.assertEqual(self.docker.creates, 1)
        with self.assertRaisesRegex(Hold, "PARTIAL_RELAY_CREATION_REFUSED"):
            self.operations.create_relay(self.scope.base)

    def test_original_relay_or_old_name_drift_prevents_any_create(self):
        self.docker.relay["HostConfig"]["CapDrop"] = []
        with self.assertRaisesRegex(Hold, "PARTIAL_RELAY_CONFIG_DRIFT"):
            self.operations.create_partial_proxy(self.scope.base)
        self.assertEqual(self.docker.creates, 0)
        self.docker.relay["HostConfig"]["CapDrop"] = ["ALL"]
        self.docker.occupied = True
        with self.assertRaisesRegex(Hold, "PARTIAL_OLD_PROXY_NAME_OCCUPIED"):
            self.operations.create_partial_proxy(self.scope.base)
        self.assertEqual(self.docker.creates, 0)

    def test_recovered_proxy_must_reference_exact_existing_relay(self):
        proxy_id = self.operations.create_partial_proxy(self.scope.base)
        self.docker.proxy["HostConfig"]["NetworkMode"] = "container:" + OLD_PROXY
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_HOST_CONFIG_DRIFT"):
            self.operations.verify_partial_proxy(self.scope.base, proxy_id)

    def test_adapter_refuses_a_different_gc_intent_scope(self):
        value = self.scope
        other = partial.PartialScope(value.base, "list-7351-rollback", value.gc_pending_sha256,
            value.gc_state_device, value.gc_state_inode, value.gc_parent_device, value.gc_parent_inode)
        with self.assertRaisesRegex(Hold, "PARTIAL_SCOPE_DRIFT"):
            self.operations.verify_partial_scope(other)
        self.assertEqual(self.docker.creates, 0)


if __name__ == "__main__":
    unittest.main()
