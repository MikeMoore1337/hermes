"""HC-2. Opt-in original-directory profile for a restricted Hermes test account.

Only a trusted LOCAL adapter can supply the host pin, admission state, reviewed
test requests and live OS checks. No relay registration, shell or service start.
The read-only agent and sandbox never construct this profile.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import secrets
import stat
import sys
import threading
import time
from typing import Callable

from device_fabric.linux_native_files import LinuxNativeFiles, _kernel_openat2
from device_fabric.linux_native_process import LinuxNativeOneShotProcess, LocalProcessPolicy
from device_fabric.linux_native_read_dispatch import LinuxOriginalReadDispatcher
from device_fabric.native_effect_admission import LocalAdmissionConfig, NativeEffectAdmission

PROFILE = "hermes-linux-host-v1"
PROBE = "hc2-probe.txt"
MAX_PROBE_BYTES = 4096


class HostDenied(ValueError):
    def __init__(self):
        super().__init__("linux_host_denied")


@dataclass(frozen=True, slots=True)
class HostPin:
    # Independently recorded by the operator, never learned on first use.
    root: Path
    device: int
    inode: int
    service_uid: int
    tests: frozenset[bytes]  # exact encode_process_request outputs, including timeout


def edit_payload(previous: bytes, replacement: bytes) -> bytes:
    """Bind the owner decision to both the precondition and the new bytes."""
    if any(type(data) is not bytes or len(data) > MAX_PROBE_BYTES
           for data in (previous, replacement)):
        raise HostDenied()
    return b"hc2-edit-v1\0" + hashlib.sha256(previous).digest() + replacement


class LinuxHostProfile:
    """One local test root, one writer, a dedicated device/key and replay ledger."""

    def __init__(self, pin: HostPin, config: LocalAdmissionConfig,
                 policy: LocalProcessPolicy, *, is_revoked: Callable[[], bool]):
        if (sys.platform != "linux" or type(pin) is not HostPin
                or type(config) is not LocalAdmissionConfig
                or type(policy) is not LocalProcessPolicy
                or not callable(is_revoked)
                or config.projects != frozenset({"hermes"})
                or type(config.device_id) is not str
                or not config.device_id.startswith("hc2-")
                or not isinstance(pin.root, Path)
                or pin.root.is_relative_to("/workspace") or pin.root == Path("/")
                or type(pin.tests) is not frozenset or not 1 <= len(pin.tests) <= 16
                or any(type(p) is not bytes for p in pin.tests)):
            raise HostDenied()
        self._pin = pin
        self._policy = policy
        self._revoked = is_revoked
        self._lock = threading.Lock()
        self._files = LinuxNativeFiles(root=pin.root, project="hermes")
        try:
            for path in (policy.private_home, config.state_directory):
                if (path.resolve(strict=True) != path or path.is_relative_to(pin.root)
                        or pin.root.is_relative_to(path)):
                    raise HostDenied()
            if self._inactive():
                raise HostDenied()
            self._admission = NativeEffectAdmission(config, is_revoked=self._inactive)
            self._reads = LinuxOriginalReadDispatcher(
                device_id=config.device_id, local_roots={"hermes": self._files},
                is_device_revoked=self._inactive)
            self._runner = LinuxNativeOneShotProcess(self._files, self._admission, policy)
        except Exception:
            self._files.close()
            raise HostDenied() from None

    def _inactive(self) -> bool:
        # Reused at the child exec gate and while draining output, not merely
        # on connection. The OS check must also exclude other directory writers.
        try:
            if self._revoked() is not False or self._policy.isolation_verified() is not True:
                return True
            pin = self._pin
            info = os.fstat(self._files._root_fd)
            return (type(pin.service_uid) is not int or pin.service_uid <= 0
                    or os.getuid() != pin.service_uid or os.geteuid() != pin.service_uid
                    or info.st_uid != pin.service_uid or stat.S_IMODE(info.st_mode) != 0o700
                    or (info.st_dev, info.st_ino) != (pin.device, pin.inode)
                    or pin.root.resolve(strict=True) != pin.root
                    or not os.path.samestat(info, pin.root.lstat()))
        except Exception:
            return True

    @contextmanager
    def _exclusive(self):
        import fcntl
        if not self._lock.acquire(blocking=False):
            raise HostDenied()
        try:
            self._admission.check_active()
            fd = self._files._root_fd
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                yield fd
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except Exception:
            raise HostDenied() from None
        finally:
            self._lock.release()

    def close(self) -> None:
        with self._lock:
            self._files.close()

    def read(self, frame: bytes) -> dict:
        with self._exclusive():
            return {"profile": PROFILE, **self._reads.call(frame)}

    def run(self, grant: bytes, request: bytes) -> dict:
        with self._exclusive():
            if type(request) is not bytes or request not in self._pin.tests:
                raise HostDenied()
            result = self._runner.run(grant, request)
            self._admission.check_active()
            return {"profile": PROFILE, **result}

    def edit_probe(self, grant: bytes, previous: bytes, replacement: bytes) -> dict:
        """Atomically replace only the pre-created private acceptance marker."""
        payload = edit_payload(previous, replacement)
        with self._exclusive() as root:
            identity, effect = self._admission.reserve_effect(grant, payload)
            try:
                if effect.action != "file_edit" or effect.relative != PROBE:
                    raise HostDenied()
                self._replace(root, previous, replacement, effect.expires_at)
                self._admission.check_active()
                result = self._files.read_file(PROBE, max_bytes=MAX_PROBE_BYTES)
                if result["sha256"] != hashlib.sha256(replacement).hexdigest():
                    raise HostDenied()
            except Exception:
                self._admission.complete(identity, success=False)
                raise
            if self._admission.complete(identity, success=True) != "RECORDED":
                raise HostDenied()
            return {"profile": PROFILE, "status": "replaced", "project": "hermes",
                    "operation_id": effect.operation_id, "sha256": result["sha256"]}

    def _replace(self, root: int, previous: bytes, replacement: bytes, expiry: int):
        old = self._files.read_file(PROBE, max_bytes=MAX_PROBE_BYTES)
        if old["sha256"] != hashlib.sha256(previous).hexdigest():
            raise HostDenied()
        before = os.stat(PROBE, dir_fd=root, follow_symlinks=False)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != self._pin.service_uid
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1):
            raise HostDenied()
        stage = ".hc2-" + secrets.token_hex(16)
        fd = _kernel_openat2(root, stage, os.O_CREAT | os.O_EXCL | os.O_RDWR, mode=0o600)
        published = False
        try:
            if os.write(fd, replacement) != len(replacement):
                raise HostDenied()
            os.fsync(fd)
            self._admission.check_active()
            if (self._files.read_file(PROBE, max_bytes=MAX_PROBE_BYTES)["sha256"] != old["sha256"]
                    or not _same(root, PROBE, before) or not _same(root, stage, os.fstat(fd))
                    or time.time() >= expiry):
                raise HostDenied()
            # Same-directory rename under an exclusive, OS-protected private
            # root. The advisory flock alone is NOT protection from other UIDs.
            os.replace(stage, PROBE, src_dir_fd=root, dst_dir_fd=root)
            published = True
            os.fsync(root)
            if not _same(root, PROBE, os.fstat(fd)):
                raise HostDenied()
        finally:
            try:
                if not published and _same(root, stage, os.fstat(fd)):
                    os.unlink(stage, dir_fd=root)
            finally:
                os.close(fd)


def _same(root: int, name: str, expected: os.stat_result) -> bool:
    found = os.stat(name, dir_fd=root, follow_symlinks=False)
    return (found.st_nlink == 1 and os.path.samestat(found, expected)
            and found.st_mode == expected.st_mode and found.st_uid == expected.st_uid
            and found.st_size == expected.st_size and found.st_mtime_ns == expected.st_mtime_ns)
