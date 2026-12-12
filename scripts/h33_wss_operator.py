"""Owner-approved H-33 WSS transaction; no production action on import.

Run only with the separately approved installed cumulative SHA and a fresh
read-only plan or recovery record. CLI flags are not proof of owner approval.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

if __name__ == "__main__":
    # Do not let caller-controlled PYTHONPATH, user site-packages, or cached
    # bytecode select code before the exact installed release is checked.
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        print('{"status":"HOLD","reason":"ISOLATED_PYTHON_REQUIRED"}')
        raise SystemExit(2)
    root = Path("/opt/hermes-agent-owner")
    try:
        info = root.lstat()
        if (os.path.realpath(root) != str(root) or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o022):
            raise OSError("unsafe root")
    except OSError:
        print('{"status":"HOLD","reason":"RELEASE_DIRECTORY_UNSAFE"}')
        raise SystemExit(2)
    sys.pycache_prefix = "/dev/null/h33-no-bytecode-cache"
    sys.path.insert(0, str(root))

from scripts import h33_wss_host as host
from scripts import h33_wss_release as release
from scripts import h33_wss_transaction as transaction
from scripts import h454_paired_rollback_gc as gc


def fingerprint(scope: str, approved_sha: str, payload: dict) -> str:
    value = {"scope": scope, "release_sha": approved_sha, "payload": payload}
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def _read_only_plan(approved_sha: str, required_free_bytes: int) -> tuple[transaction.Baseline, dict]:
    release.verify(approved_sha)
    with gc.locked(apply=False):
        baseline = host.read_current_baseline()
        storage = host.storage_observation(required_free_bytes)
    release.verify(approved_sha)
    return baseline, storage


def _plan_payload(baseline: transaction.Baseline, storage: dict) -> dict:
    # Free bytes fluctuate. The agreed reserve and filesystem identities,
    # rather than a stale measurement, are bound to the reviewed plan.
    return {"baseline": asdict(baseline), "reviewed_storage": host.storage_policy(storage)}


def run(argv: list[str] | None = None) -> dict:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("plan", "cutover", "status", "recover", "rollback"))
    parser.add_argument("--release-sha", required=True)
    parser.add_argument("--plan-hash")
    parser.add_argument("--record-hash")
    parser.add_argument("--required-free-bytes", type=int)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    if args.mode in ("plan", "status"):
        if args.execute or args.plan_hash is not None or args.record_hash is not None:
            raise transaction.Hold("READ_ONLY_MODE_ARGUMENTS")
    elif not args.execute:
        raise transaction.Hold("EXPLICIT_EXECUTE_REQUIRED")
    if args.mode in ("plan", "cutover"):
        if type(args.required_free_bytes) is not int or not 0 < args.required_free_bytes <= 2**60:
            raise transaction.Hold("STORAGE_RESERVE_REQUIRED")
    elif args.required_free_bytes is not None:
        raise transaction.Hold("RECOVERY_STORAGE_ARGUMENT_REFUSED")
    if args.mode == "plan":
        baseline, storage = _read_only_plan(args.release_sha, args.required_free_bytes)
        return {"status": "READ_ONLY_PLAN", "baseline": asdict(baseline), "storage": storage,
                "reserve_adequacy_proven": False,
                "plan_sha256": fingerprint("H33_WSS_PLAN_V2", args.release_sha, _plan_payload(baseline, storage))}
    if args.mode == "cutover":
        if args.record_hash is not None or re.fullmatch(r"[a-f0-9]{64}", args.plan_hash or "") is None:
            raise transaction.Hold("FRESH_PLAN_REQUIRED")
        baseline, storage = _read_only_plan(args.release_sha, args.required_free_bytes)
        if fingerprint("H33_WSS_PLAN_V2", args.release_sha, _plan_payload(baseline, storage)) != args.plan_hash:
            raise transaction.Hold("PLAN_CHANGED")
        backend = host.HostBackend(args.release_sha, reviewed_storage=host.storage_policy(storage))
        result = transaction.cutover(backend, baseline)
        return {"status": "WSS_SWITCHED_GC_STILL_BLOCKED", "phase": result.phase,
                "candidate_id": result.candidate_id}
    backend = host.HostBackend(args.release_sha)
    release.verify(args.release_sha)
    record = backend.read_record()
    record_hash = fingerprint("H33_WSS_RECORD_V1", args.release_sha, asdict(record))
    if args.mode == "status":
        return {"status": "READ_ONLY_RECORD", "phase": record.phase,
                "candidate_id": record.candidate_id, "record_sha256": record_hash}
    if (args.plan_hash is not None or re.fullmatch(r"[a-f0-9]{64}", args.record_hash or "") is None
            or args.record_hash != record_hash):
        raise transaction.Hold("FRESH_RECORD_REQUIRED")
    if args.mode == "rollback" and record.phase != "COMPLETE":
        raise transaction.Hold("ROLLBACK_REQUIRES_COMPLETE")
    if args.mode == "recover" and record.phase in ("COMPLETE", "RECOVERED"):
        raise transaction.Hold("RECOVER_REQUIRES_INCOMPLETE")
    result = transaction.recover(backend, record)
    return {"status": "ORIGINAL_WSS_RESTORED_GC_STILL_BLOCKED", "phase": result.phase}


def main(argv: list[str] | None = None) -> int:
    try:
        print(json.dumps(run(argv), sort_keys=True))
        return 0
    except Exception as exc:
        # Never disclose Docker stderr, protected file content or endpoints.
        text = str(exc)
        reason = text if isinstance(exc, transaction.Hold) and re.fullmatch(r"[A-Z_]{1,80}", text) else "RUNTIME_HOLD"
        print(json.dumps({"status": "HOLD", "reason": reason}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
