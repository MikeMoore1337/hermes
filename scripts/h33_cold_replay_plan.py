"""Build a fail-closed cold relay/WSS replay plan without performing I/O.

This is an offline primitive, not a host adapter or permission to create or
start containers. A caller must independently verify the escrow, image digests,
bind contents and permissions, external references, network exclusivity, host
admission, durable recovery and owner approval before any production action.
"""
from __future__ import annotations

import copy
from collections import Counter
from dataclasses import dataclass
import ipaddress
import math
import posixpath
import re


_ID = re.compile(r"[a-f0-9]{64}\Z")
_IMAGE = re.compile(r"sha256:[a-f0-9]{64}\Z")
_ID_TOKEN = re.compile(r"(?<![a-f0-9])[a-f0-9]{12,64}(?![a-f0-9])")


class ColdPlanHold(ValueError):
    """The saved pair cannot be staged safely from the supplied inputs."""


@dataclass(frozen=True, repr=False)
class ColdPairPlan:
    """Create requests are sensitive: they may contain environment values."""

    relay_request: dict
    proxy_request: dict
    relay_restart_after_admission: dict
    proxy_restart_after_admission: dict
    expected_hostname_after_start: str

    def __repr__(self) -> str:
        return "<ColdPairPlan: HOST_ADMISSION_REQUIRED>"


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise ColdPlanHold(reason)


def _absolute(path: object) -> bool:
    return bool(isinstance(path, str) and path.startswith("/") and not path.startswith("//")
                and path != "/" and "\0" not in path and "\n" not in path and "\r" not in path
                and posixpath.normpath(path) == path)


def _mounts(saved: dict, host: dict) -> set[str]:
    declared, actual = host.get("Mounts"), saved.get("Mounts")
    _require(type(declared) is list and type(actual) is list and 1 <= len(declared) <= 8
             and len(declared) == len(actual) and not host.get("Binds"), "MOUNT_SCOPE_INVALID")
    left, right, sources, targets = [], [], set(), set()
    for mount in declared:
        _require(type(mount) is dict and mount.get("Type") == "bind", "MOUNT_SCOPE_INVALID")
        source, target = mount.get("Source"), mount.get("Target")
        readonly = mount.get("ReadOnly", False)
        options = mount.get("BindOptions")
        _require(_absolute(source) and _absolute(target) and type(readonly) is bool and target not in targets,
                 "MOUNT_SCOPE_INVALID")
        _require(options is None or (type(options) is dict and options.get("CreateMountpoint", False) is False),
                 "MOUNT_SCOPE_INVALID")
        targets.add(target)
        sources.add(source)
        left.append((source, target, readonly))
    for mount in actual:
        _require(type(mount) is dict and mount.get("Type") == "bind" and _absolute(mount.get("Source"))
                 and _absolute(mount.get("Destination")) and type(mount.get("RW")) is bool,
                 "MOUNT_SCOPE_INVALID")
        right.append((mount["Source"], mount["Destination"], not mount["RW"]))
    _require(Counter(left) == Counter(right), "MOUNT_DECLARATION_DRIFT")
    return sources


def _saved(saved: object, expected_image: str) -> tuple[dict, dict, dict, set[str], dict]:
    _require(type(saved) is dict and saved.get("Image") == expected_image and saved.get("Status") == "exited",
             "SAVED_IDENTITY_DRIFT")
    config, host, networks = saved.get("Config"), saved.get("HostConfig"), saved.get("Networks")
    _require(type(config) is dict and type(host) is dict and type(networks) is dict, "SAVED_CONFIG_INVALID")
    _require(host.get("ReadonlyRootfs") is True and (host.get("Privileged") is False or host.get("Privileged") is None)
             and (host.get("AutoRemove") is False or host.get("AutoRemove") is None) and not host.get("Devices")
             and not host.get("DeviceRequests") and not host.get("Links") and not host.get("VolumesFrom")
             and not host.get("ContainerIDFile") and not config.get("Volumes") and not config.get("MacAddress")
             and not str(host.get("PidMode") or "").startswith("container:")
             and not str(host.get("IpcMode") or "").startswith("container:"), "SAVED_RUNTIME_UNSAFE")
    restart = host.get("RestartPolicy")
    _require(type(restart) is dict and set(restart) <= {"Name", "MaximumRetryCount"}
             and restart.get("Name") == "unless-stopped" and type(restart.get("MaximumRetryCount", 0)) is int
             and restart.get("MaximumRetryCount", 0) == 0, "SAVED_RESTART_POLICY_DRIFT")
    sources = _mounts(saved, host)
    return copy.deepcopy(config), copy.deepcopy(host), copy.deepcopy(networks), sources, copy.deepcopy(restart)


def _no_retired_ids(value: object, retired: tuple[str, ...], depth: int = 0) -> None:
    _require(depth <= 24, "CONFIG_DEPTH_EXCEEDED")
    if isinstance(value, str):
        for token in _ID_TOKEN.findall(value.lower()):
            _require(not any(old.startswith(token) for old in retired), "RETIRED_ID_REFERENCE")
    elif type(value) is list:
        for item in value:
            _no_retired_ids(item, retired, depth + 1)
    elif type(value) is dict:
        for key, item in value.items():
            _require(type(key) is str, "CONFIG_TYPE_INVALID")
            _no_retired_ids(key, retired, depth + 1)
            _no_retired_ids(item, retired, depth + 1)
    elif type(value) is float:
        _require(math.isfinite(value), "CONFIG_TYPE_INVALID")
    else:
        _require(value is None or type(value) in (bool, int), "CONFIG_TYPE_INVALID")


def plan_pair(relay: dict, proxy: dict, *, old_relay_id: str, old_proxy_id: str,
              new_relay_id: str, relay_image: str, proxy_image: str,
              retired_ids: tuple[str, ...], preexisting_ids: tuple[str, ...],
              restored_root: str, source_replacements: dict[str, str]) -> ColdPairPlan:
    """Prepare two inert create requests, with all restart policies disabled.

    The proxy hostname is intentionally omitted for Docker's container-network
    mode; an isolated fixture observed the saved hostname after startup. The
    host adapter must verify the hostname after start and restore restart policies only after
    the separate admission, health and recovery conditions are satisfied. The
    caller must attest the complete pre-creation inventory and independently
    verify that the supplied new ID is the container just created.
    """
    _require(all(type(value) is str and _ID.fullmatch(value) for value in (old_relay_id, old_proxy_id, new_relay_id))
             and old_relay_id != old_proxy_id and new_relay_id not in (old_relay_id, old_proxy_id)
             and type(retired_ids) is tuple and 2 <= len(retired_ids) <= 64
             and all(type(value) is str and _ID.fullmatch(value) for value in retired_ids)
             and len(set(retired_ids)) == len(retired_ids) and {old_relay_id, old_proxy_id} <= set(retired_ids)
             and type(preexisting_ids) is tuple and len(preexisting_ids) <= 300
             and all(type(value) is str and _ID.fullmatch(value) for value in preexisting_ids)
             and len(set(preexisting_ids)) == len(preexisting_ids)
             and all(new_relay_id[:12] != old[:12] for old in retired_ids + preexisting_ids)
             and type(relay_image) is str and _IMAGE.fullmatch(relay_image)
             and type(proxy_image) is str and _IMAGE.fullmatch(proxy_image), "PAIR_IDENTITY_INVALID")
    relay_config, relay_host, networks, relay_sources, relay_restart = _saved(relay, relay_image)
    proxy_config, proxy_host, proxy_networks, proxy_sources, proxy_restart = _saved(proxy, proxy_image)
    hostname = relay_config.get("Hostname")
    _require(type(hostname) is str and re.fullmatch(r"[a-f0-9]{12}", hostname)
             and proxy_config.get("Hostname") == hostname and not proxy_config.get("Domainname")
             and not proxy_config.get("ExposedPorts") and not proxy_host.get("PortBindings") and not proxy_networks
             and proxy_host.get("NetworkMode") == "container:" + old_relay_id, "PAIR_NETWORK_DRIFT")
    relay_network_mode = relay_host.get("NetworkMode")
    _require(len(networks) == 1 and type(relay_network_mode) is str and relay_network_mode in networks,
             "RELAY_NETWORK_DRIFT")
    network_name, network = next(iter(networks.items()))
    _require(type(network_name) is str and type(network) is dict, "RELAY_NETWORK_DRIFT")
    ipam = network.get("IPAMConfig")
    _require(type(ipam) is dict and type(ipam.get("IPv4Address")) is str, "RELAY_NETWORK_DRIFT")
    try:
        ipaddress.IPv4Address(ipam["IPv4Address"])
    except ipaddress.AddressValueError:
        raise ColdPlanHold("RELAY_NETWORK_DRIFT") from None

    sources = relay_sources | proxy_sources
    _require(_absolute(restored_root) and type(source_replacements) is dict and set(source_replacements) <= sources
             and all(_absolute(key) and _absolute(value) and key != value for key, value in source_replacements.items())
             and all(value.startswith(restored_root + "/") for value in source_replacements.values())
             and len(set(source_replacements.values())) == len(source_replacements)
             and not (set(source_replacements.values()) & sources),
             "SOURCE_REPLACEMENT_INVALID")
    for host in (relay_host, proxy_host):
        for mount in host["Mounts"]:
            _require(mount["Source"] not in source_replacements or mount.get("ReadOnly", False) is True,
                     "WRITABLE_SOURCE_REPLACEMENT_REFUSED")
            mount["Source"] = source_replacements.get(mount["Source"], mount["Source"])
        # A staged pair must not be automatically restarted before admission.
        host["RestartPolicy"] = {"Name": "no", "MaximumRetryCount": 0}
        host["AutoRemove"] = False
    relay_config["Image"], proxy_config["Image"] = relay_image, proxy_image
    for key in ("Hostname", "Domainname", "ExposedPorts"):
        proxy_config.pop(key, None)
    proxy_host["NetworkMode"] = "container:" + new_relay_id
    endpoints = {key: copy.deepcopy(network[key]) for key in ("IPAMConfig", "Links", "Aliases", "DriverOpts")
                 if network.get(key)}
    relay_config["HostConfig"] = relay_host
    relay_config["NetworkingConfig"] = {"EndpointsConfig": {network_name: endpoints}}
    proxy_config["HostConfig"] = proxy_host
    _no_retired_ids(relay_config, retired_ids)
    _no_retired_ids(proxy_config, retired_ids)
    return ColdPairPlan(relay_config, proxy_config, relay_restart, proxy_restart, hostname)
