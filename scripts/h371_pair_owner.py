"""Owner-side Docker creation. Caller supplies a fresh authenticated MCP reader."""
import re
from scripts import h371_pair_upgrade as pair
from scripts import h371_docker_host as host


def fingerprints(devices):
    pair.require(isinstance(devices, list) and 1 <= len(devices) <= 25, "BAD_LIST")
    seen, online = set(), []
    for row in devices:
        key = row["deviceId"]
        pair.require(isinstance(key, str) and 0 < len(key) <= 256 and key not in seen
                     and type(row["online"]) is bool and type(row["paused"]) is bool, "BAD_DEVICE")
        seen.add(key)
        if row["online"]:
            online.append(pair.digest((key + "\0" + str(row["paused"])).encode()))
    return tuple(sorted(online))


def proxy_args(relay_id, labels):
    request = labels["com.hermes.h454.request"]
    pair.require(re.fullmatch("[a-f0-9]{64}", relay_id)
                 and re.fullmatch("[a-f0-9]{64}", request)
                 and labels["com.hermes.h454.role"] == "wss-proxy", "PROXY_LABEL")
    args = ["create", "--pull=never", "--name", pair.NAMES[1] + "-h371-staged",
            "--network", "container:" + relay_id, "--restart", "unless-stopped",
            "--label", "com.hermes.h454.role=wss-proxy",
            "--label", "com.hermes.h454.request=" + request,
            "--read-only", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--pids-limit", "32",
            "--memory", "128m", "-e", "H454_SSH_SOURCE_IPV4=172.29.251.1"]
    for name in ("proxy.mjs", "h371_scm_route.mjs", "relay.key", "relay.crt"):
        directory = host.STAGE if name.endswith(".mjs") else pair.ROOT.parent / "hermes-h454-wss-tls"
        args.extend(["--mount", f"type=bind,src={directory}/{name},dst=/run/h454-wss/{name},readonly"])
    return args + ["--entrypoint", "node", pair.IMAGES[1], "/run/h454-wss/proxy.mjs"]


def relay_args(legacy):
    args = legacy.run_args(host.IMAGE, "979:975")
    pair.require(args[:4] == ["run", "-d", "--name", pair.NAMES[0]]
                 and args[-1] == host.IMAGE, "LEGACY_ARGS")
    args[:4] = ["create", "--pull=never", "--name", pair.NAMES[0] + "-h371-staged"]
    index = args.index("--restart") + 1
    pair.require(args[index] == "no", "RESTART_DRIFT")
    args[index] = "unless-stopped"
    target = "/run/h454/workspace-registry.json"
    args[-1:-1] = ["--mount", f"type=bind,src={pair.REGISTRY},dst={target},readonly",
                   "-e", "BRC_WORKSPACE_REGISTRY=" + target,
                   "-e", "BRC_DB=/state/relay.sqlite", "-e", "HOME=/tmp"]
    return args


def create(args):
    identity = host.docker(*args).decode("ascii").strip()
    pair.require(re.fullmatch("[0-9a-f]{64}", identity), "AMBIGUOUS_CREATE")
    return identity


class Owner:
    def __init__(self, list_devices, probe_wss):
        self.list_devices = list_devices
        self.probe_wss = probe_wss

    def online_fingerprints(self):
        from scripts import h15_brc_transactional_upgrade as legacy
        result = fingerprints(self.list_devices()["devices"])
        pair.require(len(result) == legacy.devices(), "INCOMPLETE_LIST")
        return result

    def stage_authorized(self, old, image, stage, artifacts):
        from scripts import h15_brc_transactional_upgrade as legacy
        pair.require(image == host.IMAGE and stage == host.STAGE
                     and artifacts == pair.artifacts(), "UNAPPROVED_ARTIFACT")
        live = tuple(map(host.inspect, old))
        pair.baseline(live)
        legacy.check_files()
        legacy.snapshot()
        host.reserve()
        labels = live[1]["Config"]["Labels"]
        proxy_args(old[0], labels)
        self.stage_log._append("relay-intent", image.encode())
        from scripts.h371_reconcile import staged_args
        tx = pair.private_record(self.stage_log.path / "transaction-id").decode()
        relay = create(staged_args(relay_args(legacy), tx))
        self.stage_log._append("relay", relay.encode())
        self.stage_log._append("proxy-intent", relay.encode())
        proxy = create(staged_args(proxy_args(relay, labels), tx))
        self.stage_log._append("proxy", proxy.encode())
        return relay, proxy

    def validate_policy(self, old, new):
        for before, after in zip(old, new, strict=True):
            left, right = host.inspect(before), host.inspect(after)
            for key in ("ReadonlyRootfs", "Privileged", "CapAdd", "CapDrop", "SecurityOpt",
                        "PidsLimit", "Memory", "NanoCpus", "Devices", "Tmpfs", "PortBindings"):
                pair.require(left["HostConfig"].get(key) == right["HostConfig"].get(key),
                             "SANDBOX_DRIFT")
            pair.require(left["Config"]["User"] == right["Config"]["User"], "USER_DRIFT")
            def mounts(obj):
                return {(m["Destination"], m["Source"], m["Type"], m["RW"]) for m in obj["Mounts"]}
            expected = mounts(left)
            if before == old[1]:
                expected.remove(("/run/h454-wss/proxy.mjs", str(pair.LIVE), "bind", False))
                for name in ("proxy.mjs", "h371_scm_route.mjs"):
                    expected.add(("/run/h454-wss/" + name, str(host.STAGE / name), "bind", False))
            pair.require(expected == mounts(right), "MOUNT_DRIFT")
        return True

    def healthy(self, ids, capacity):
        return capacity == 32 and self.probe_wss(ids) is True
