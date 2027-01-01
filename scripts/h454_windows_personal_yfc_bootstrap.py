"""Verify the pinned release before importing its personal YFC worker.

The task scheduler must authenticate this bootstrap and supply both pinned
digests. This bootstrap neither installs nor provisions a personal device.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile

MAX_MANIFEST = 32 * 1024 * 1024
MAX_VERIFIER = 128 * 1024
REPARSE = 0x400
APP_NAME = "HermesCommanderPersonalPsec"
ISOLATION_STAGES = frozenset({
    "scan_invalid", "scan_root", "scan_deadline", "scan_directory", "scan_entry_limit",
    "scan_reparse", "scan_file", "scan_link_count", "scan_missing", "scan_permissions",
    "scan_io", "dispatcher_confinement", "dispatcher_state", "dispatcher_exited",
})
STAGES = frozenset({
    "bootstrap", "layout", "manifest", "verifier", "bundle", "entry", "configuration",
    "ca", "dependency", "connector", "replay", "job", "runner", "dispatcher_files",
    "search_pins", "unseal", "isolation_probe", "brokers", "owner", "isolation",
    "grant", "settings", "dispatcher_start", "dispatcher_handshake", "session",
    "reload", "reload_rollback", "unknown_outcome", "retry_state",
    "dispatcher_failed", "reconnect_exhausted",
}) | ISOLATION_STAGES


def _digest(value: str) -> bool:
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _read(path: Path, limit: int) -> bytes:
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
        or getattr(before, "st_file_attributes", 0) & REPARSE or not 0 < before.st_size <= limit):
        raise ValueError()
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_nlink")
    if (len(data) != before.st_size or not stat.S_ISREG(opened.st_mode)
        or not stat.S_ISREG(after.st_mode) or any(
            getattr(before, key) != getattr(opened, key) or
            getattr(opened, key) != getattr(after, key) for key in fields)):
        raise ValueError()
    return data


def _directory(path: Path) -> None:
    if not path.is_absolute() or os.path.normcase(str(path.resolve(strict=True))) != os.path.normcase(str(path)):
        raise ValueError()
    for parent in (path, *path.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE:
            raise ValueError()


def _record(private: Path, stage: str, retry: int = 0, *, exit_code: int = 2) -> None:
    """Best-effort only. No exception text, process output or input-derived labels."""
    temporary = created = None

    def own_snapshot() -> bool:
        _directory(private)
        if not os.path.samestat(parent, private.lstat()):
            return False
        current = temporary.lstat()
        return (os.path.samestat(created, current) and stat.S_ISREG(current.st_mode)
                and current.st_nlink == 1 and not getattr(current, "st_file_attributes", 0) & REPARSE)

    try:
        _directory(private)
        parent = private.lstat()
        if type(exit_code) is not int or exit_code not in (2, 21):
            return
        allowed = ISOLATION_STAGES if exit_code == 21 else STAGES
        if type(stage) is not str or stage not in allowed:
            stage = "unknown"
        if type(retry) is not int or not 0 <= retry <= 3 or (exit_code == 21 and retry):
            return
        if exit_code == 21:
            target = private / "worker-last-isolation.json"
        else:
            target = private / ("worker-last-retry.json" if retry else "worker-last-failure.json")
        try:
            info = target.lstat()
        except FileNotFoundError:
            pass
        else:
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or getattr(info, "st_file_attributes", 0) & REPARSE):
                return
        event = {"schema": "h454-personal-event-v1", "stage": stage,
                 "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                 "exit_code": None if retry else exit_code, "retry": retry}
        with tempfile.NamedTemporaryFile(dir=private, prefix=".worker-event-",
                                         delete=False, mode="wb") as stream:
            temporary = Path(stream.name)
            created = os.fstat(stream.fileno())
            stream.write(json.dumps(event, separators=(",", ":")).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        if not own_snapshot():
            return
        os.replace(temporary, target)
        temporary = None
    except Exception:
        # Offline diagnostics must never change a security decision or exit code.
        pass
    finally:
        if temporary is not None and created is not None:
            try:
                if own_snapshot():
                    temporary.unlink()
            except (OSError, ValueError):
                pass


def main(args: list[str] | None = None) -> int:
    args = sys.argv[1:] if args is None else args
    private = None
    stage = "bootstrap"

    def checkpoint(name: str, retry: int = 0) -> None:
        nonlocal stage
        stage = name
        if private is not None and retry:
            _record(private, stage, retry)

    try:
        if len(args) != 2 or not all(_digest(item) for item in args):
            raise ValueError()
        root = Path(os.environ.get("LOCALAPPDATA", "")) / APP_NAME
        if not root.is_absolute():
            raise ValueError()
        release = root / "release"
        checkpoint("layout")
        _directory(root / "worker-private")
        private = root / "worker-private"
        for directory in (release / "code" / "device_fabric", release / "code" / "scripts"):
            _directory(directory)
        checkpoint("manifest")
        manifest = _read(private / "release-manifest.json", MAX_MANIFEST)
        if hashlib.sha256(manifest).hexdigest() != args[0]:
            raise ValueError()
        checkpoint("verifier")
        verifier = release / "code" / "device_fabric" / "windows_personal_commander_bundle.py"
        source = _read(verifier, MAX_VERIFIER)
        if hashlib.sha256(source).hexdigest() != args[1]:
            raise ValueError()
        namespace = {"__name__": "_h454_pinned_bundle", "__file__": str(verifier)}
        exec(compile(source, str(verifier), "exec"), namespace)
        checkpoint("bundle")
        namespace["verify"](release, manifest, args[0])
        checkpoint("entry")
        entry = release / "code" / "scripts" / "h454_windows_personal_yfc_entry.py"
        sys.path.insert(0, str(release / "code"))
        sys.argv = [str(entry), "--run"]
        runpy.run_path(str(entry), run_name="__main__", init_globals={"_h454_checkpoint": checkpoint})
        return 0
    except SystemExit as result:
        code = result.code if type(result.code) is int else 2
    except Exception:
        code = 2
    if code in (2, 21) and private is not None:
        _record(private, stage, exit_code=code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
