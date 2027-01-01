"""One local HC-4 service session. No command line, pairing, listener or automatic grants."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

from device_fabric import host_worker, windows_native_dpapi as dpapi
from device_fabric.host_protocol import PROFILES
from device_fabric.windows_host_session import WindowsHostPin, restricted_service_token
from scripts.h454_native_win32_worker import hc4_sid_verified


def _identity():
    return hc4_sid_verified() is True and restricted_service_token() is True


def _entropy(device: str, manifest: str) -> bytes:
    if (type(device) is not str or not PROFILES["hc4"][0].fullmatch(device)
            or type(manifest) is not str or not re.fullmatch("[0-9a-f]{64}", manifest)):
        raise ValueError("hc4_scope_denied")
    return hashlib.sha256(b"HC4\0SERVICE\0V1\0" + device.encode("ascii")
                          + bytes.fromhex(manifest)).digest()


def seal(bearer: str, *, device: str, manifest: str) -> bytes:
    """Called only by the restricted service provisioning endpoint."""
    if not _identity() or type(bearer) is not str or not dpapi.TOKEN.fullmatch(bearer):
        raise ValueError("hc4_provision_denied")
    try:
        return dpapi._crypt(bearer.encode("ascii"), _entropy(device, manifest), decrypt=False)
    except Exception:
        raise ValueError("hc4_provision_denied") from None


def serve(*, sealed: bytes, manifest: str, relay, client, admission, owner,
          pin: WindowsHostPin, acl_pins: tuple[bytes, ...], connect, service_verified) -> str:
    """Trusted SCM supervisor supplies authenticated startup state, never MCP arguments.

    The supervisor checks installation integrity, desktop, ACL ancestry and network
    isolation. Recheck the distinct restricted service SID and pinned descriptors
    before accessing DPAPI and on each subsequent worker boundary.
    """
    def verified():
        return _identity() and service_verified() is True

    if (not verified() or type(pin) is not WindowsHostPin or type(sealed) is not bytes
            or not 32 <= len(sealed) <= dpapi.MAX_CIPHERTEXT or type(acl_pins) is not tuple
            or len(acl_pins) != 3):
        raise ValueError("hc4_start_denied")
    try:
        paths = pin.root, pin.private_temp, admission.state_directory
        for path, digest in zip(paths, acl_pins, strict=True):
            if (not isinstance(path, Path) or path.resolve(strict=True) != path
                    or type(digest) is not bytes or len(digest) != 32
                    or host_worker.windows_acl_digest(path) != digest):
                raise ValueError()
        bearer = dpapi._crypt(sealed, _entropy(admission.device_id, manifest),
                              decrypt=True).decode("ascii")
        if not dpapi.TOKEN.fullmatch(bearer):
            raise ValueError()
    except Exception:
        raise ValueError("hc4_start_denied") from None
    link = host_worker.HostLink(relay, client, bearer, admission, owner)
    return host_worker.run_windows(link, connect=connect, pin=pin,
                                   acl_pins=acl_pins, service_verified=verified)
