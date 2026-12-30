"""Shared synthetic inputs and independent expected outcomes for Package 03."""
from datetime import UTC, datetime, timedelta

from tests.commander_cases import observation

NOW = datetime(2026, 12, 29, 0, 0, tzinfo=UTC)
SHA, BRC, WSS, PREVIOUS = "a" * 40, "b" * 40, "c" * 64, "d" * 40
CASES = {
    "healthy": [],
    "pr_failed": ["github:pull_request"],
    "unexpected_agent": ["systemd:agent"],
    "expired_commander": ["commander:stale"],
    "switch_pending": ["release:incomplete"],
    "low_space": ["disk:reserve"],
    "recovered": [],
}


def stamp(seconds=0):
    return (NOW - timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def ticks():
    # 40 distinct slots, including the lower bound and crossing UTC midnight.
    return [dict(observed_at=stamp(86400 - i * 2160), **(
        dict(status="SKIPPED_PRECHECK", reason="load_above_operating_limit")
        if i >= 34 else dict(status="NO_ADVISOR_CANDIDATE", calls_today=0)))
        for i in range(40)]


def commander(case="healthy"):
    return dict(observation(), observed_at=stamp(301 if case == "expired_commander" else 10))


def release(case="healthy"):
    return dict(observed_at=stamp(), marker_observed_at=stamp(15), source_sha=SHA, previous_available=True,
                previous_sha=PREVIOUS,
                restore=dict(source_sha=SHA, previous_sha=PREVIOUS, observed_at=stamp(3600), restore_verified=True),
                pair=dict(source_sha=SHA, observed_at=stamp(10), progress_at=stamp(),
                          phase="prepared" if case == "switch_pending" else "committed",
                          expected_brc=BRC, expected_wss=WSS, brc=BRC, wss=WSS))


def disk(case="healthy"):
    return dict(schema=1, host="hermes", source="linux_procfs_local", observed_at=stamp(),
                metrics=dict(ram_total_bytes=100, ram_used_bytes=50, ram_used_percent=50,
                             disk_total_bytes=10 << 30,
                             disk_used_bytes=(6 if case == "low_space" else 4) << 30,
                             disk_used_percent=60 if case == "low_space" else 40))


def overview(case="healthy"):
    from control_center.github_observe_view import SCHEMA, WORKFLOW_ID
    from control_center.snapshot import UNITS
    comment = dict(event="issue_comment", action="created", subject_number=10,
                   run_id=11, occurred_at=stamp(120), candidate="REVIEW_FOLLOWUP", outcome="none")
    pr = dict(event="pull_request", action="opened", subject_number=12,
              run_id=13, occurred_at=stamp(60), candidate="REVIEW_PR", outcome="none")
    failure = case == "pr_failed"
    feed = dict(schema=SCHEMA, repo="MikeMoore1337/hermes", workflow_id=WORKFLOW_ID,
                observed_at=stamp(30), scope="GITHUB_ACTIONS_METADATA_ONLY", inspected_count=2,
                events=[comment] if failure else [pr, comment], owner_approval="NOT_GRANTED",
                execution_authorized=False, observer_failures={"pull_request": {"startup_failure": 1}}
                if failure else {})
    services = [dict(id=key, unit=unit, state="inactive" if key == "agent" and case != "unexpected_agent"
                     else "active") for key, _, unit, _ in UNITS]
    return dict(schema=1, mode="read_only", generated_at=stamp(10), services=services, github_observe_feed=feed)


def evidence(case="healthy"):
    return dict(schema="hermes-evidence-v1", journal=dict(observed_at=stamp(), runs=ticks(), incomplete=False),
                ops=dict(observed_at=stamp(60), active=[], events=[], more=False), release=release(case))


def write_case(root, case):
    import json
    for name, doc in (("overview", overview(case)), ("diagnostics", evidence(case)),
                      ("brc", commander(case)), ("hermes", disk(case))):
        path = root / (name + ".json")
        path.write_text(json.dumps(doc), encoding="utf-8")
        path.chmod(0o600)


def browser_examples():
    """Render the actual server projection, including its legacy queue."""
    import json
    from pathlib import Path
    from tempfile import TemporaryDirectory
    from control_center.operator_inbox import read_owner_inbox

    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        def read():
            return read_owner_inbox(snapshot_path=root / "overview.json", brc_snapshot_path=root / "brc.json",
                                    infrastructure_dir=root, now=NOW)
        result = {"empty": read()}
        write_case(root, "healthy")
        result["healthy"] = read()
        write_case(root, "expired_commander")
        result["stale"] = read()
        write_case(root, "pr_failed")
        data = evidence()
        data["release"]["pair"]["phase"] = "source_only"
        data["ops"]["events"] = [
            dict(code="drain_failures", id=i, phase=phase, at=stamp(age), ack=stamp(age-1))
            for i, phase, age in ((1, "new", 4300), (2, "resolved", 3440))]
        (root / "diagnostics.json").write_text(json.dumps(data))
        (root / "hermes.json").write_text(json.dumps(disk("low_space")))
        result["mixed"] = read()
        return result


if __name__ == "__main__":
    import json
    print(json.dumps(browser_examples()))
