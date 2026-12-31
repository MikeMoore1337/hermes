"""Read-only continuation review for detached BRC/WSS copies. No execution adapter."""
import argparse
from contextlib import contextmanager, ExitStack
import json
import os
import sys
import time

from scripts import pair_journal as journal
from scripts.pair_journal import V1, OBSERVER, STAGED, REUSE, Hold, require

RESERVE = 5 << 30
MAX_AGE = 180
# Slots in immutable ID order: old relay, old proxy, new relay, new proxy.
# A live name can be running (R) or stopped (I), B is parked, S is staged.
# Undo travels back along the same edges.
STEPS = ("RRSS", "RISS", "RBSS", "IBSS", "BBSS", "BBIS", "BBRS", "BBRI", "BBRR")
INVALID = (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError, RecursionError)


def _position(ref, objects):
    tx = {V1: "h371", OBSERVER: "h297", STAGED: "h297", REUSE: "h853"}[ref["kind"]]
    label = ref["transaction"] if tx == "h371" else (
        ref["approval"] if ref["kind"] == OBSERVER else ref["prior"]["approval"])
    require(journal.hex_id(label), "LABEL_INVALID")
    ids = ref["old"] + ref["new"]
    require(type(objects) is list and len(objects) == 4, "PAIR_INCOMPLETE")
    by_id = {obj["id"]: obj for obj in objects}
    require(set(by_id) == set(ids), "PAIR_DRIFT")
    slots = ""
    restarting = False
    for i, ident in enumerate(ids):
        obj = by_id[ident]
        new = i >= 2
        name = "/" + journal.pair.NAMES[i % 2]
        suffix = "-" + tx + ("-staged" if new else "-rollback")
        state = obj["state"]
        require(obj["paused"] is False and obj["image"] == ref["images"][i]
                and obj["parent"] == (ids[i-1] if i % 2 else None), "OBJECT_DRIFT")
        if new:
            require(obj["label"] == label, "LABEL_DRIFT")
            require(tx != "h853" or state != "created", "OBJECT_STATE")
        if obj["name"] == name:
            if state == "restarting" and new and tx != "h371":
                restarting = True
                slots += "R"
            elif state == "running":
                slots += "R"
            else:
                require(state == "exited" or (new and state == "created"), "OBJECT_STATE")
                slots += "I"
        else:
            require(state == "exited" or (new and state == "created"), "OBJECT_STATE")
            if tx == "h371" and new and obj["name"] == "/h371-retained-" + ident:
                slots += "T"
            else:
                require(obj["name"] == name + suffix, "OBJECT_NAME")
                slots += "S" if new else "B"
    if slots in ("RRST", "RRTT"):
        return "retained" if slots == "RRTT" else "retaining"
    require(slots in STEPS, "IMPOSSIBLE_PAIR")
    if restarting:
        return "restart_loop"
    if slots == STEPS[0]:
        initial = "exited" if ref["kind"] == REUSE else "created"
        return "baseline" if all(by_id[i]["state"] == initial for i in ref["new"]) else "returned"
    return "new_live" if slots == STEPS[-1] else "partial"


def _report(stage, reason, verified, next_check="STOP"):
    return dict(schema="hermes-pair-review-v1", stage=stage, reason=reason,
                verified=verified, next_check=next_check, execution_authorized=False)


def _inspect(frames, evidence, now):
    ref, obs = evidence["reference"], evidence["observation"]
    kind = ref["kind"]
    verified = ["record_layout"]
    if not frames:
        return _report("empty", "NO_CHECKPOINT", verified, "RECONCILE_ONLY")
    stage = "prepared" if "prepared" in frames else ("staging" if kind == OBSERVER else "decision_only")
    try:
        expected = journal.expected(ref, frames)
        if stage == "staging":
            # Never infer the absence of an object from an unpublished ID.
            verified.append("intent_binding")
            return _report(stage, "NO_PREPARED", verified, "RECONCILE_ONLY")
        if expected is not None:
            require(frames["prepared"] == expected, "CHECKPOINT_DRIFT")
            verified.append("checkpoint_binding")
        else:
            verified.append("decision_binding")
        outcome = next(iter(journal.TERMINALS.intersection(frames)), None)
        if outcome:
            stage = outcome
            verified.append("terminal_record")
        require(obs["release"] == ref["release"] and obs["approval"] == ref["approval"]
                and obs["kind"] == kind, "ADMISSION_DRIFT")
        require(obs["binding"] == journal.fingerprint(ref), "REFERENCE_DRIFT")
        require(type(obs["observed_at"]) is int and ref["start_utc"] <= obs["observed_at"]
                and 0 <= now - obs["observed_at"] < MAX_AGE,
                "STALE_OBSERVATION")
        verified.append("fresh_scope")
        position = _position(ref, obs["objects"])
        if outcome == "committed":
            require(position == "new_live", "TERMINAL_DRIFT")
        elif outcome == "restored":
            require(position in ("baseline", "returned", "retained"), "TERMINAL_DRIFT")
        elif stage == "decision_only":
            require(position == "baseline", "STAGING_DRIFT")
        elif position in ("partial", "restart_loop"):
            stage = "partial"
        elif position == "new_live":
            stage = "commit_unconfirmed"
        elif position in ("returned", "retaining", "retained"):
            stage = "return_unconfirmed"
        verified.append("pair_" + position)
        require(obs["authority_verified"] is True and obs["policy_verified"] is True, "AUTH_UNVERIFIED")
        verified.append("external_checks")
        if not outcome:
            start = ref["start_utc"]
            end = ref["expires_utc"] if kind == V1 else start + 1200
            require(type(end) is int and now < end, "WINDOW_CLOSED")
            verified.append("window")
        require(obs["independent_return"] is True and obs["backup_verified"] is True, "RETURN_UNVERIFIED")
        verified.append("return_path")
        extra = (64 if kind == V1 else 256 if stage == "decision_only" else 192) << 20
        require(type(obs["free_bytes"]) is int and obs["free_bytes"] >= RESERVE + extra, "DISK_RESERVE")
        verified.append("disk")
        require(obs["clients"] == ref["clients"], "SESSION_DRIFT")
        verified.append("sessions")
        require(obs["healthy"] is True and position != "restart_loop", "HEALTH_UNVERIFIED")
        verified.append("health")
        if outcome:
            return _report(stage, "FINAL_RECORD", verified, "AUDIT_ONLY")
        if stage == "commit_unconfirmed":
            return _report(stage, "VERIFY_PUBLICATION", verified, "AUDIT_ONLY")
        if stage == "decision_only":
            return _report(stage, "DECISION_WITHOUT_SWITCH", verified, "REVIEW_RESUME")
        return _report(stage, "NO_TERMINAL_RECORD", verified, "REVIEW_RECOVERY")
    except Hold as exc:
        return _report(stage, str(exc), verified)


@contextmanager
def review_locked(directory, evidence, *, request="inspect", clock=time.time):
    """Both future review paths share a lock and re-read. The report is never a permit."""
    with ExitStack() as stack:
        try:
            require(request in ("inspect", "resume", "recover"), "UNKNOWN_REQUEST")
            require(evidence["schema"] == "hermes-pair-copy-v1", "UNKNOWN_SCHEMA")
            kind = evidence["reference"]["kind"]
            fd = stack.enter_context(journal.locked_copy(directory))
            directory_stamp = os.fstat(fd)
            frames, stamps = journal.snapshot(fd, kind)
            result = _inspect(frames, evidence, int(clock()))
            require((frames, stamps) == journal.snapshot(fd, kind)
                    and os.fstat(fd).st_ctime_ns == directory_stamp.st_ctime_ns
                    and os.path.samestat(directory_stamp, os.stat(directory, follow_symlinks=False)),
                    "COPY_CHANGED")
            require(result == _inspect(frames, evidence, int(clock())), "RECHECK_REQUIRED")
            # A request selects a review path, never a command. No fallback between paths.
            if request != "inspect" and result["next_check"] != "STOP":
                needed = {"resume": "REVIEW_RESUME", "recover": "REVIEW_RECOVERY"}[request]
                if result["next_check"] != needed:
                    result = _report(result["stage"], "REQUEST_MISMATCH", result["verified"])
        except Hold as exc:
            result = _report("unknown", str(exc), [])
        except INVALID:
            result = _report("unknown", "INVALID_OR_INCOMPLETE", [])
        yield result


def review(directory, evidence, *, request="inspect"):
    with review_locked(directory, evidence, request=request) as report:
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("copy", help="Private journal copy below cwd. Read independent evidence from stdin.")
    parser.add_argument("--review", default="inspect", choices=("inspect", "resume", "recover"))
    args = parser.parse_args()
    try:
        report = review(args.copy, journal.decode(sys.stdin.buffer.read(journal.LIMIT + 1)), request=args.review)
    except INVALID:
        report = _report("unknown", "INVALID_INPUT", [])
    print(json.dumps(report, sort_keys=True))
    return 2 if report["next_check"] == "STOP" else 0


if __name__ == "__main__":
    raise SystemExit(main())
