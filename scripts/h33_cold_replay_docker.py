"""Narrow Docker API adapter for inert cold-pair staging.

This module supplies only the Docker operations of the recovery backend.  It
has no CLI, does not acquire host admission, and cannot prove that other
clients or already accepted Docker requests have stopped.  In particular,
socket and peer authentication are not a concurrency fence.  The caller must
authenticate its saved inputs, staged binds and exact inventory, hold the host
exclusion described by ``h33_cold_replay_transaction.Backend``, and obtain
the required production approval before using this adapter on a real host.
It never starts, removes, updates or retries a container.
"""
from __future__ import annotations

import copy
from dataclasses import dataclass
import hashlib
import http.client
import json
import os
import re
import socket
import stat
import struct
from urllib.parse import quote

from scripts.h33_cold_replay_plan import ColdPlanHold, plan_pair
from scripts.h33_cold_replay_transaction import Scope, _scope as _scope_contract
from scripts.h33_wss_transaction import Hold


_ID = re.compile(r"[a-f0-9]{64}\Z")
_IMAGE = re.compile(r"sha256:[a-f0-9]{64}\Z")
_NAME = re.compile(r"h33-cold-[a-f0-9]{24}-(?:relay|proxy)\Z")
_EXISTING_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_API = re.compile(r"1\.[0-9]{1,3}\Z")
_LABEL_TX = "org.hermes.h33-cold-transaction"
_LABEL_ROLE = "org.hermes.h33-cold-role"
_MAX_BODY = 2 * 1024 * 1024
_MAX_CREATE = 256 * 1024


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise Hold(reason)


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Hold("COLD_DOCKER_JSON_DUPLICATE_KEY")
        value[key] = item
    return value


def inventory_sha256(ids: tuple[str, ...]) -> str:
    """Fingerprint the complete pre-create inventory, independent of order."""
    _require(type(ids) is tuple and len(ids) <= 300
             and all(type(value) is str and _ID.fullmatch(value) for value in ids)
             and len(set(ids)) == len(ids),
             "COLD_DOCKER_INVENTORY_INVALID")
    return hashlib.sha256("".join(value + "\n" for value in sorted(ids)).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class SocketIdentity:
    device: int
    inode: int
    uid: int
    gid: int
    mode: int
    peer_pid: int
    peer_uid: int
    peer_gid: int
    peer_start_ticks: int


def _process_start(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/stat", "rb") as source:
            raw = source.read(8192)
        return int(raw.rsplit(b")", 1)[1].split()[19])
    except (OSError, ValueError, IndexError):
        raise Hold("COLD_DOCKER_PEER_UNAVAILABLE") from None


class DockerSocket:
    """Single-request connections to an explicitly pinned UNIX socket.

    The directory descriptor and complete identity must be authenticated by
    the caller through independent host evidence, not by probing an arbitrary
    socket and trusting the result.  Replacing the path or daemon is a HOLD.
    """

    def __init__(self, directory: int, name: str, expected: SocketIdentity, *,
                 api_version: str, engine_version: str, timeout: int = 15):
        _require(type(directory) is int and directory >= 0 and type(name) is str
                 and name not in ("", ".", "..") and "/" not in name and "\0" not in name
                 and isinstance(expected, SocketIdentity)
                 and all(type(v) is int and v >= 0 for v in expected.__dict__.values())
                 and expected.peer_pid > 0 and expected.peer_start_ticks > 0
                 and type(api_version) is str and _API.fullmatch(api_version)
                 and type(engine_version) is str and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", engine_version)
                 and type(timeout) is int and 1 <= timeout <= 30, "COLD_DOCKER_ENDPOINT_INVALID")
        self.directory, self.name, self.expected = directory, name, expected
        self.api_version, self.engine_version, self.timeout = api_version, engine_version, timeout
        try:
            info = os.fstat(directory)
            _require(stat.S_ISDIR(info.st_mode), "COLD_DOCKER_DIRECTORY_INVALID")
            self.directory_identity = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)
            self._check_path()
        except OSError:
            raise Hold("COLD_DOCKER_ENDPOINT_UNAVAILABLE") from None

    def _check_path(self) -> None:
        try:
            parent = os.fstat(self.directory)
            info = os.stat(self.name, dir_fd=self.directory, follow_symlinks=False)
            identity = (info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            expected = self.expected
            _require((parent.st_dev, parent.st_ino, parent.st_uid, parent.st_gid, parent.st_mode)
                     == self.directory_identity and stat.S_ISSOCK(info.st_mode) and info.st_nlink in (1, 2)
                     and identity == (expected.device, expected.inode, expected.uid, expected.gid, expected.mode),
                     "COLD_DOCKER_SOCKET_DRIFT")
        except OSError:
            raise Hold("COLD_DOCKER_SOCKET_DRIFT") from None

    def _peer(self, connection: socket.socket) -> None:
        try:
            peer = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            expected = self.expected
            _require(peer == (expected.peer_pid, expected.peer_uid, expected.peer_gid)
                     and _process_start(peer[0]) == expected.peer_start_ticks, "COLD_DOCKER_PEER_DRIFT")
        except OSError:
            raise Hold("COLD_DOCKER_PEER_UNAVAILABLE") from None

    def _call(self, method: str, path: str, payload: dict | None = None, *, absent_ok: bool = False):
        """One connection and one request; never replay an uncertain POST."""
        try:
            self._check_path()
            body = b"" if payload is None else json.dumps(payload, separators=(",", ":"),
                ensure_ascii=True, allow_nan=False).encode("ascii")
            _require(len(body) <= _MAX_CREATE, "COLD_DOCKER_REQUEST_TOO_LARGE")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(self.timeout)
                conn.connect(f"/proc/self/fd/{self.directory}/{self.name}")
                self._peer(conn)
                self._check_path()
                headers = (f"{method} {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n"
                           f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode("ascii")
                conn.sendall(headers + body)
                response = http.client.HTTPResponse(conn)
                response.begin()
                if absent_ok and response.status == 404:
                    result = None
                else:
                    _require(response.status in (200, 201), "COLD_DOCKER_STATUS_UNEXPECTED")
                    lengths = response.headers.get_all("Content-Length", [])
                    _require(len(lengths) <= 1, "COLD_DOCKER_RESPONSE_INVALID")
                    declared_length = response.length
                    data = response.read(_MAX_BODY + 1)
                    _require(len(data) <= _MAX_BODY, "COLD_DOCKER_RESPONSE_TOO_LARGE")
                    _require(declared_length is None or len(data) == declared_length,
                             "COLD_DOCKER_RESPONSE_TRUNCATED")
                    result = json.loads(data, object_pairs_hook=_unique)
                self._peer(conn)
                self._check_path()
                return result
        except Hold:
            raise
        except (OSError, ValueError, TypeError, UnicodeError, http.client.HTTPException):
            raise Hold("COLD_DOCKER_REQUEST_FAILED") from None

    def verify_engine(self) -> None:
        doc = self._call("GET", "/version")
        _require(type(doc) is dict and doc.get("Version") == self.engine_version
                 and doc.get("ApiVersion") == self.api_version, "COLD_DOCKER_VERSION_DRIFT")

    def inventory(self) -> tuple[str, ...]:
        doc = self._call("GET", f"/v{self.api_version}/containers/json?all=1")
        _require(type(doc) is list and all(type(item) is dict for item in doc), "COLD_DOCKER_INVENTORY_INVALID")
        ids = tuple(item.get("Id") for item in doc)
        inventory_sha256(ids)
        return ids

    def inspect(self, value: str, *, absent_ok: bool = False) -> dict | None:
        _require(type(value) is str and (_ID.fullmatch(value) or _NAME.fullmatch(value)),
                 "COLD_DOCKER_IDENTIFIER_INVALID")
        doc = self._call("GET", f"/v{self.api_version}/containers/{quote(value, safe='')}/json", absent_ok=absent_ok)
        _require(doc is None or type(doc) is dict, "COLD_DOCKER_INSPECT_INVALID")
        return doc

    def inspect_existing_name(self, name: str, *, absent_ok: bool = False) -> dict | None:
        """Look up an exact existing name without accepting arbitrary API paths."""
        _require(type(name) is str and _EXISTING_NAME.fullmatch(name), "COLD_DOCKER_IDENTIFIER_INVALID")
        doc = self._call("GET", f"/v{self.api_version}/containers/{quote(name, safe='')}/json", absent_ok=absent_ok)
        _require(doc is None or type(doc) is dict, "COLD_DOCKER_INSPECT_INVALID")
        return doc

    def image(self, value: str) -> None:
        _require(type(value) is str and _IMAGE.fullmatch(value), "COLD_DOCKER_IMAGE_INVALID")
        doc = self._call("GET", f"/v{self.api_version}/images/{quote(value, safe=':')}/json")
        _require(type(doc) is dict and doc.get("Id") == value, "COLD_DOCKER_IMAGE_DRIFT")

    def create(self, name: str, request: dict) -> str:
        _require(type(name) is str and _NAME.fullmatch(name) and type(request) is dict,
                 "COLD_DOCKER_CREATE_INVALID")
        doc = self._call("POST", f"/v{self.api_version}/containers/create?name={name}", request)
        _require(type(doc) is dict and type(doc.get("Id")) is str and _ID.fullmatch(doc["Id"]),
                 "COLD_DOCKER_CREATE_RESULT_INVALID")
        _require(doc.get("Warnings") is None or doc.get("Warnings") == [], "COLD_DOCKER_CREATE_WARNING")
        return doc["Id"]


class ColdPairDocker:
    """Docker half of a ``Backend``; all host admission remains external."""

    def __init__(self, docker: DockerSocket, scope: Scope, relay: dict, proxy: dict, *,
                 retired_ids: tuple[str, ...], preexisting_ids: tuple[str, ...],
                 restored_root: str, source_replacements: dict[str, str]):
        _require(isinstance(docker, DockerSocket) and isinstance(scope, Scope), "COLD_DOCKER_SCOPE_DRIFT")
        _scope_contract(scope)
        _require(inventory_sha256(preexisting_ids) == scope.inventory_sha256, "COLD_DOCKER_SCOPE_DRIFT")
        self.docker, self.scope = docker, scope
        self.relay, self.proxy = copy.deepcopy(relay), copy.deepcopy(proxy)
        self.kwargs = dict(old_relay_id=scope.old_relay_id, old_proxy_id=scope.old_proxy_id,
            relay_image=scope.relay_image, proxy_image=scope.proxy_image, retired_ids=retired_ids,
            preexisting_ids=preexisting_ids, restored_root=restored_root,
            source_replacements=copy.deepcopy(source_replacements))
        self.baseline = frozenset(preexisting_ids)
        _require(not ({scope.old_relay_id, scope.old_proxy_id} & self.baseline), "COLD_DOCKER_OLD_PAIR_PRESENT")
        self.names = {role: f"h33-cold-{scope.transaction_id[:24]}-{role}" for role in ("relay", "proxy")}
        for i in range(100):
            placeholder = hashlib.sha256((scope.transaction_id + ":placeholder:" + str(i)).encode()).hexdigest()
            if all(placeholder[:12] != value[:12] for value in retired_ids + preexisting_ids):
                break
        else:
            raise Hold("COLD_DOCKER_PLACEHOLDER_UNAVAILABLE")
        self.placeholder = placeholder
        self.preview = self._plan(placeholder)

    def _plan(self, relay_id: str):
        try:
            return plan_pair(self.relay, self.proxy, new_relay_id=relay_id, **self.kwargs)
        except ColdPlanHold as exc:
            raise Hold(str(exc)) from None

    def _request(self, role: str, relay_id: str) -> dict:
        plan = self._plan(relay_id)
        expected_proxy = copy.deepcopy(self.preview.proxy_request)
        expected_proxy["HostConfig"]["NetworkMode"] = "container:" + relay_id
        _require(plan.relay_request == self.preview.relay_request and plan.proxy_request == expected_proxy,
                 "COLD_DOCKER_PLAN_DRIFT")
        request = copy.deepcopy(plan.relay_request if role == "relay" else plan.proxy_request)
        labels = request.get("Labels")
        _require(labels is None or type(labels) is dict, "COLD_DOCKER_LABELS_INVALID")
        labels = {} if labels is None else labels
        _require(_LABEL_TX not in labels and _LABEL_ROLE not in labels, "COLD_DOCKER_RESERVED_LABEL")
        labels.update({_LABEL_TX: self.scope.transaction_id, _LABEL_ROLE: role})
        request["Labels"] = labels
        return request

    def _scope(self, scope: Scope) -> None:
        _require(scope == self.scope, "COLD_DOCKER_SCOPE_DRIFT")
        self.docker.verify_engine()
        self.docker.image(scope.relay_image)
        self.docker.image(scope.proxy_image)

    def _inventory(self, additional: set[str]) -> None:
        ids = set(self.docker.inventory())
        _require(ids == self.baseline | additional, "COLD_DOCKER_INVENTORY_DRIFT")

    def _verify(self, role: str, cid: str, relay_id: str) -> None:
        _require(type(cid) is str and _ID.fullmatch(cid)
                 and all(cid[:12] != prior[:12] for prior in self.kwargs["retired_ids"] + tuple(self.baseline)),
                 "COLD_DOCKER_CONTAINER_ID_INVALID")
        by_id, by_name = self.docker.inspect(cid), self.docker.inspect(self.names[role])
        _require(by_id.get("Id") == by_name.get("Id") == cid
                 and by_id.get("Name") == by_name.get("Name") == "/" + self.names[role],
                 "COLD_DOCKER_CONTAINER_ID_DRIFT")
        request = self._request(role, relay_id)
        config, host, state = by_id.get("Config"), by_id.get("HostConfig"), by_id.get("State")
        _require(type(config) is dict and type(host) is dict and type(state) is dict
                 and by_id.get("Image") == (self.scope.relay_image if role == "relay" else self.scope.proxy_image)
                 and state.get("Status") == "created" and state.get("Running") is False,
                 "COLD_DOCKER_CONTAINER_STATE_DRIFT")
        for key, value in request.items():
            if key not in ("HostConfig", "NetworkingConfig"):
                _require(config.get(key) == value, "COLD_DOCKER_CONTAINER_CONFIG_DRIFT")
        for key, value in request["HostConfig"].items():
            observed = host.get(key)
            # Docker 29 serializes the default unset OOM flag as false on a
            # newly created container.  Never accept the reverse or true.
            equivalent = key == "OomKillDisable" and value is None and observed is False
            _require(observed == value or equivalent, "COLD_DOCKER_HOST_CONFIG_DRIFT")
        declared = request["HostConfig"]["Mounts"]
        actual = by_id.get("Mounts")
        _require(type(actual) is list and all(type(m) is dict and m.get("Type") == "bind"
                 and type(m.get("Source")) is str and type(m.get("Destination")) is str
                 and type(m.get("RW")) is bool for m in actual)
                 and sorted((m.get("Type"), m.get("Source"), m.get("Target"), not m.get("ReadOnly", False))
                 for m in declared) == sorted((m.get("Type"), m.get("Source"), m.get("Destination"), m.get("RW"))
                                               for m in actual),
                 "COLD_DOCKER_MOUNTS_DRIFT")
        if role == "relay":
            endpoints = request["NetworkingConfig"]["EndpointsConfig"]
            networks = by_id.get("NetworkSettings", {}).get("Networks")
            _require(type(networks) is dict and set(networks) == set(endpoints), "COLD_DOCKER_NETWORK_DRIFT")
            for name, options in endpoints.items():
                _require(type(networks[name]) is dict and all(networks[name].get(key) == value
                         for key, value in options.items()), "COLD_DOCKER_NETWORK_DRIFT")

    def create_relay(self, scope: Scope) -> str:
        self._scope(scope)
        self._inventory(set())
        _require(self.docker.inspect(self.names["relay"], absent_ok=True) is None
                 and self.docker.inspect(self.names["proxy"], absent_ok=True) is None,
                 "COLD_DOCKER_NAME_COLLISION")
        return self.docker.create(self.names["relay"], self._request("relay", self.placeholder))

    def verify_relay(self, scope: Scope, relay_id: str) -> None:
        self._scope(scope)
        self._verify("relay", relay_id, self.placeholder)
        other = self.docker.inspect(self.names["proxy"], absent_ok=True)
        extras = {relay_id}
        if other is not None:
            proxy_id = other.get("Id")
            self._verify("proxy", proxy_id, relay_id)
            extras.add(proxy_id)
        self._inventory(extras)

    def create_proxy(self, scope: Scope, relay_id: str) -> str:
        self.verify_relay(scope, relay_id)
        self._inventory({relay_id})
        _require(self.docker.inspect(self.names["proxy"], absent_ok=True) is None, "COLD_DOCKER_NAME_COLLISION")
        return self.docker.create(self.names["proxy"], self._request("proxy", relay_id))

    def verify_pair(self, scope: Scope, relay_id: str, proxy_id: str) -> None:
        self._scope(scope)
        _require(type(relay_id) is str and type(proxy_id) is str and _ID.fullmatch(relay_id)
                 and _ID.fullmatch(proxy_id) and relay_id != proxy_id and relay_id[:12] != proxy_id[:12],
                 "COLD_DOCKER_CONTAINER_ID_INVALID")
        self._verify("relay", relay_id, self.placeholder)
        self._verify("proxy", proxy_id, relay_id)
        self._inventory({relay_id, proxy_id})


class PartialProxyDocker(ColdPairDocker):
    """Stage only the missing proxy while preserving its exact old relay.

    The associated GC intent must remain intact and be verified by the
    partial transaction.  A separately implemented authority is still needed
    to exclude other writers, authenticate saved data and reconcile uncertain
    creates.  This class does not start the proxy or rewrite legacy references.
    """

    def __init__(self, docker: DockerSocket, partial_scope, relay: dict, proxy: dict, *,
                 retired_ids: tuple[str, ...], preexisting_ids: tuple[str, ...],
                 restored_root: str, source_replacements: dict[str, str]):
        from scripts import h33_partial_proxy_recovery as partial

        partial._scope(partial_scope)
        scope = partial_scope.base
        _require(isinstance(docker, DockerSocket) and inventory_sha256(preexisting_ids) == scope.inventory_sha256,
                 "COLD_DOCKER_SCOPE_DRIFT")
        self.partial_scope = partial_scope
        self.docker, self.scope = docker, scope
        self.relay, self.proxy = copy.deepcopy(relay), copy.deepcopy(proxy)
        self.kwargs = dict(old_relay_id=scope.old_relay_id, old_proxy_id=scope.old_proxy_id,
            relay_image=scope.relay_image, proxy_image=scope.proxy_image, retired_ids=retired_ids,
            preexisting_ids=preexisting_ids, restored_root=restored_root,
            source_replacements=copy.deepcopy(source_replacements))
        self.baseline = frozenset(preexisting_ids)
        _require(scope.old_relay_id in self.baseline and scope.old_proxy_id not in self.baseline,
                 "PARTIAL_OLD_PAIR_STATE_DRIFT")
        self.existing_names = partial.expected_names(partial_scope)
        self.names = {role: f"h33-cold-{scope.transaction_id[:24]}-{role}" for role in ("relay", "proxy")}
        for index in range(100):
            placeholder = hashlib.sha256((scope.transaction_id + ":placeholder:" + str(index)).encode()).hexdigest()
            if all(placeholder[:12] != value[:12] for value in retired_ids + preexisting_ids):
                break
        else:
            raise Hold("COLD_DOCKER_PLACEHOLDER_UNAVAILABLE")
        self.placeholder = placeholder
        self.preview = self._plan(placeholder)

    def _request(self, role: str, relay_id: str) -> dict:
        _require(role == "proxy" and relay_id == self.scope.old_relay_id, "PARTIAL_RELAY_ID_DRIFT")
        request = super()._request("proxy", self.placeholder)
        # plan_pair already rejected every old ID elsewhere in both requests.
        # Only the surviving, separately authenticated relay is reintroduced.
        request["HostConfig"]["NetworkMode"] = "container:" + relay_id
        return request

    def _existing_relay(self) -> None:
        relay_id = self.scope.old_relay_id
        by_id = self.docker.inspect(relay_id)
        by_name = self.docker.inspect_existing_name(self.existing_names[0])
        _require(by_id.get("Id") == by_name.get("Id") == relay_id
                 and by_id.get("Name") == by_name.get("Name") == "/" + self.existing_names[0],
                 "PARTIAL_RELAY_ID_DRIFT")
        state = by_id.get("State")
        network = by_id.get("NetworkSettings")
        _require(type(state) is dict and state.get("Status") == "exited" and state.get("Running") is False
                 and type(network) is dict and by_id.get("Image") == self.relay.get("Image") == self.scope.relay_image
                 and by_id.get("Config") == self.relay.get("Config")
                 and by_id.get("HostConfig") == self.relay.get("HostConfig")
                 and network.get("Networks") == self.relay.get("Networks"), "PARTIAL_RELAY_CONFIG_DRIFT")
        mounts = by_id.get("Mounts")
        expected = self.relay.get("Mounts")
        _require(type(mounts) is list and type(expected) is list
                 and all(type(value) is dict for value in mounts + expected)
                 and sorted(json.dumps(value, sort_keys=True) for value in mounts)
                 == sorted(json.dumps(value, sort_keys=True) for value in expected), "PARTIAL_RELAY_MOUNTS_DRIFT")
        _require(self.docker.inspect_existing_name(self.existing_names[1], absent_ok=True) is None,
                 "PARTIAL_OLD_PROXY_NAME_OCCUPIED")

    def create_relay(self, scope: Scope) -> str:
        raise Hold("PARTIAL_RELAY_CREATION_REFUSED")

    def verify_partial_scope(self, scope) -> None:
        _require(scope == self.partial_scope, "PARTIAL_SCOPE_DRIFT")

    def verify_existing_relay(self, scope: Scope) -> None:
        self._scope(scope)
        self._existing_relay()
        other = self.docker.inspect(self.names["proxy"], absent_ok=True)
        extras = set()
        if other is not None:
            proxy_id = other.get("Id")
            self._verify("proxy", proxy_id, scope.old_relay_id)
            extras.add(proxy_id)
        self._inventory(extras)

    def create_partial_proxy(self, scope: Scope) -> str:
        self.verify_existing_relay(scope)
        self._inventory(set())
        _require(self.docker.inspect(self.names["proxy"], absent_ok=True) is None, "COLD_DOCKER_NAME_COLLISION")
        return self.docker.create(self.names["proxy"], self._request("proxy", scope.old_relay_id))

    def verify_partial_proxy(self, scope: Scope, proxy_id: str) -> None:
        self._scope(scope)
        self._existing_relay()
        self._verify("proxy", proxy_id, scope.old_relay_id)
        self._inventory({proxy_id})

    def create_proxy(self, scope: Scope, relay_id: str) -> str:
        raise Hold("PARTIAL_USE_BOUND_PROXY_OPERATION")

    def verify_pair(self, scope: Scope, relay_id: str, proxy_id: str) -> None:
        raise Hold("PARTIAL_USE_BOUND_PROXY_OPERATION")
