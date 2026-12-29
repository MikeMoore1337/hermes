"""Shared synthetic inputs and independent expected outcomes for Package 03."""
from datetime import UTC, datetime, timedelta

from tests.commander_cases import observation

NOW = datetime(2026, 12, 29, 0, 0, tzinfo=UTC)
SHA, BRC, WSS = "a" * 40, "b" * 40, "c" * 64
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
    return dict(observed_at=stamp(), source_sha=SHA, previous_available=True,
                pair=dict(observed_at=stamp(10), phase="prepared" if case == "switch_pending" else "committed",
                          expected_brc=BRC, expected_wss=WSS, brc=BRC, wss=WSS,
                          restore_verified=True))


def disk(case="healthy"):
    return dict(schema=1, host="hermes", source="linux_procfs_local", observed_at=stamp(),
                metrics=dict(ram_total_bytes=100, ram_used_bytes=50, ram_used_percent=50,
                             disk_total_bytes=10 << 30,
                             disk_used_bytes=(6 if case == "low_space" else 4) << 30,
                             disk_used_percent=60 if case == "low_space" else 40))
