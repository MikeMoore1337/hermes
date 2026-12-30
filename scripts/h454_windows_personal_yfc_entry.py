"""Entry point for a separately provisioned owner-scoped YFC device.

The caller must first authenticate the entry point and provision the fixed
release, DPAPI config and replay database. This file installs and pairs nothing.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
import time

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from device_fabric import native_private_tls as private_tls
from device_fabric import windows_personal_commander_bundle as bundle
from device_fabric import windows_personal_commander_config as config
from device_fabric import windows_personal_commander_status as status
from device_fabric.personal_replay import PersonalReplay
from device_fabric.windows_personal_job import attach_current_worker
from device_fabric.windows_personal_yfc_psec import APP_NAME, _real_directory
from device_fabric.windows_personal_yfc_runner import run
from device_fabric.windows_personal_project_hot_registration import commit_config
from scripts.h454_windows_personal_worker import current_sid, load_ca

REPARSE = 0x400
WHEEL = "websockets-17.2-py3-none-any.whl"
EXIT_OWNER_CHANGED = 20
EXIT_ISOLATION_LOST = 21
STARTUP_BACKOFF = (5, 15, 60)


def _read_private(directory: Path, name: str, maximum: int) -> bytes:
    """Read only a bounded fixed file from a canonical, non-reparse directory."""
    try:
        if (not isinstance(directory, Path) or not directory.is_absolute()
            or name not in ("device.json", "release-manifest.json")
            or type(maximum) is not int or maximum <= 0):
            raise ValueError()
        _real_directory(directory)
        path = directory / name
        before = path.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & REPARSE or not 0 < before.st_size <= maximum):
            raise ValueError()
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            raw = stream.read(maximum + 1)
            after = os.fstat(stream.fileno())
        keys = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_nlink")
        if (len(raw) != before.st_size or not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(after.st_mode)
            or any(getattr(before, key) != getattr(opened, key) or
                   getattr(opened, key) != getattr(after, key) for key in keys)):
            raise ValueError()
        return raw
    except Exception:
        raise ValueError("yfc_entry_denied") from None


def main(argv: list[str] | None = None, *, checkpoint=lambda stage, retry=0: None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args != ["--run"] or os.name != "nt":
        return 2
    try:
        checkpoint("configuration")
        app_data = os.environ.get("LOCALAPPDATA", "")
        if not os.path.isabs(app_data):
            raise ValueError()
        base = Path(app_data) / APP_NAME
        private, release = base / "worker-private", base / "release"
        raw = _read_private(private, "device.json", config.MAX_CONFIG_BYTES)
        candidate = config.parse_config(raw)
        if candidate.profile not in ("yfc-dev", "owner-projects"):
            raise ValueError()
        checkpoint("manifest")
        expected = _read_private(private, "release-manifest.json", bundle.MAX_MANIFEST)
        checkpoint("ca")
        ca = load_ca(candidate.ca_sha256)
        # Verify the complete release before importing the bundled dependency.
        checkpoint("bundle")
        bundle.verify(release, expected, candidate.bundle_sha256)
        checkpoint("dependency")
        wheel = release / "deps" / WHEEL
        if not wheel.is_file():
            raise ValueError()
        sys.path.insert(0, str(wheel))
        from websockets.sync.client import connect
        checkpoint("connector")
        relay = private_tls.PrivateRelay("windows", candidate.release_sha,
                                         private_tls.WINDOWS_LOOPBACK, ca)
        connector = private_tls.private_websocket_connector(relay, connect)
        checkpoint("replay")
        replay = PersonalReplay(private)
        def status_factory(device_id: str, bearer: str):
            return lambda: status.bearer_state(relay, device_id=device_id, bearer=bearer)
        # The process must be dedicated: closing its job terminates all members.
        checkpoint("job")
        attach_current_worker()
        previous_raw = None
        startup_retries = 0
        while True:
            try:
                checkpoint("runner")
                outcome = run(raw, ca=ca, expected_manifest=expected, current_sid=current_sid,
                    connector=connector, status_factory=status_factory, claim_call=replay.claim, claim_exists=replay.contains,
                    attach_job=lambda: None, checkpoint=checkpoint)
                if previous_raw is not None and outcome == "dispatcher_exited":
                    # Preserve the existing checked rollback on a failed hot reload.
                    raise ValueError()
            except Exception:
                if previous_raw is None:
                    raise
                # The new worker failed before reaching a session. Restore only
                # if the on-disk config still equals exactly what was loaded.
                checkpoint("reload_rollback")
                commit_config(private, current_sid(), raw, previous_raw)
                raw, previous_raw = previous_raw, None
                time.sleep(1)
                continue
            if outcome == 'reload_requested':
                checkpoint("reload")
                next_raw = _read_private(private, 'device.json', config.MAX_CONFIG_BYTES)
                if next_raw == raw:
                    # A failed commit with an ambiguous response changed nothing.
                    time.sleep(1)
                    continue
                proposed = config.parse_config(next_raw)
                if (proposed.device_id != candidate.device_id or proposed.release_sha != candidate.release_sha
                    or proposed.bundle_sha256 != candidate.bundle_sha256 or proposed.ca_sha256 != candidate.ca_sha256):
                    raise ValueError()
                config.unseal(proposed, owner_sid=current_sid(), ca=ca, bundle_sha256=candidate.bundle_sha256)
                previous_raw, raw = raw, next_raw
                continue
            previous_raw = None
            # A dead dispatcher cannot be reused. Its job-owned process and
            # active sessions were closed by run(); start a fresh worker after
            # the same bounded delay used for relay outages. Replay claims are
            # retained in the same durable journal and calls are never retried.
            if outcome == "grant_inactive":
                return 0
            if outcome == "owner_changed":
                return EXIT_OWNER_CHANGED
            if outcome == "isolation_lost":
                return EXIT_ISOLATION_LOST
            if outcome == "dispatcher_exited":
                # The child exited before ready, without accepting any calls.
                # Keep the job and durable claims. Rebuild only from unchanged
                # inputs and let run() recheck the bundle, isolation and grant.
                if startup_retries >= len(STARTUP_BACKOFF):
                    checkpoint("dispatcher_exited")
                    return 2
                delay = STARTUP_BACKOFF[startup_retries]
                startup_retries += 1
                checkpoint("dispatcher_exited", startup_retries)
                time.sleep(delay)
                checkpoint("retry_state")
                if current_sid() != candidate.owner_sid:
                    return EXIT_OWNER_CHANGED
                if (_read_private(private, "device.json", config.MAX_CONFIG_BYTES) != raw
                    or _read_private(private, "release-manifest.json", bundle.MAX_MANIFEST) != expected
                    or load_ca(candidate.ca_sha256) != ca):
                    return 2
                continue
            if outcome not in ("reconnect_exhausted", "dispatcher_failed"):
                checkpoint("unknown_outcome")
                return 2
            checkpoint(outcome, 1)
            time.sleep(60)
    except Exception:
        return 2


if __name__ == "__main__":
    # The pinned bootstrap owns the local diagnostic sink. Standalone callers
    # do not acquire a new file-writing capability.
    raise SystemExit(main(checkpoint=globals().get("_h454_checkpoint", lambda *_: None)))
