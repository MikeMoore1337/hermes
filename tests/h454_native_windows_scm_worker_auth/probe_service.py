"""Disposable SCM fixture using synthetic files and a synthetic bearer."""
import hashlib
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import h454_native_win32_worker as worker
from tests.test_h454_windows_native_reenrollment import BEARER, DEVICE, RELEASE, manifest


def main() -> int:
    if len(sys.argv) != 2 or not worker.service_sid_verified():
        return 2
    root = Path(sys.argv[1])
    try:
        if (root / "read" / "sample.txt").read_bytes() != b"public fixture":
            return 3
        for path, mode in ((root / "read" / "sample.txt", "r+b"),
                           (root / "outside" / "sample.txt", "rb")):
            try:
                with path.open(mode):
                    return 4
            except PermissionError:
                pass
        payload = manifest()
        scope = {"manifest_sha256": hashlib.sha256(payload).hexdigest(),
                 "device_id": DEVICE}
        config = worker.prepare_service_device_config(
            payload, worker.Paired("windows", DEVICE, BEARER, worker.RELAY),
            expected_release=RELEASE, expires_at=int(time.time()) + 200)
        candidate = worker.parse_local_session(
            payload, config, expected_release=RELEASE,
            expected_manifest_sha256=scope["manifest_sha256"])
        if worker.unseal_service_bearer(candidate.sealed_bearer, **scope) != BEARER:
            return 5
        with (root / "receipt" / "synthetic-envelope.bin").open("xb") as stream:
            stream.write(candidate.sealed_bearer)
        return 0
    except Exception:
        return 6


if __name__ == "__main__":
    raise SystemExit(main())
