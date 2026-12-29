"""Offline producer inputs. Never executed on a tool call. All operational states are synthetic."""

from datetime import UTC, datetime
import hashlib

from control_center.snapshot import UNITS
from qa_advisor import (deppilot, engineering_feed, github_observe_feed as github, merge_control,
                        opensource_radar, release_guard)
from research_scout import daily_digest, report_view

from .quality import REPO

NOW = datetime(2026, 12, 29, 12, tzinfo=UTC)
AT = "2026-12-29T11:59:00Z"
OLD = "2026-12-29T10:00:00Z"
HEAD = "a" * 40
PR = 17
QUESTION = {"pr": PR, "sha": HEAD}
TOPIC = {"query": "восстановление", "start": "2026-09-01", "end": "2026-10-31", "limit": 3}

# Test statements only, independent of the existing Inbox. No inference from service health.
STATES = {
    "normal": ("active", AT, ["tick", AT], ["useful", AT], ["clear", AT]),
    "incident": ("failed", AT, ["tick", AT], ["absent", AT], ["active", AT]),
    "recovery": ("active", AT, ["tick", AT], ["useful", AT], ["recovered", AT]),
    "missing": (None, None, ["unknown", None], ["unknown", None], ["unknown", None]),
    "stale": ("active", OLD, ["tick", OLD], ["stale", OLD], ["stale", OLD]),
    "partial": ("active", AT, ["tick", AT], ["useful", AT], ["unknown", None]),
}


def ops(case):
    state, at, tick, result, incident = STATES[case]
    services = [{"id": key, "unit": unit, "state": "inactive" if key == "agent" else
                 state if key == "ops" else "active"} for key, _, unit, _ in UNITS]
    overview = dict(schema=1, mode="read_only", services=services, generated_at=at) if state else None
    return {"overview": overview, "fixture": {"timer": tick, "result": result, "incident": incident}}


def research():
    citation = report_view.curated_reports()[2]
    item = {
        "topic": daily_digest.TOPIC_IDS[-1], "title": citation["title"],
        "identifier": citation["pmid"], "doi": citation["doi"].upper(),
        "source_url": "https://europepmc.org/article/MED/" + citation["pmid"],
        "publication_date": citation["publication_date"], "status": "MANUAL_REVIEW",
        "reason": "metadata_only", "crossref_doi_status": "MATCHED_METADATA_ONLY",
        "article_notice_state": "NOT_CHECKED", "article_notice_codes": [],
        "scientific_claims_verified": False,
    }
    return report_view.project_packet({
        "schema": daily_digest.SCHEMA, "observed_at": AT, "status": "MANUAL_REVIEW",
        "scientific_claims_verified": False, "automatic_publication": False,
        "report_requires_manual_review": True, "requests_attempted": 3,
        "topics": list(daily_digest.TOPIC_IDS), "items": [item], "errors": [],
    })


def observer(broken):
    def run(i, event, title, outcome):
        return dict(id=i, workflow_id=github.OBSERVE_WORKFLOW_ID, path=github.OBSERVE_PATH,
                    repository={"full_name": REPO}, head_repository={"full_name": REPO},
                    name=title, display_title=title, event=event, head_branch="main",
                    status="completed", conclusion=outcome, created_at=AT)

    return github.from_runs({"workflow_runs": [
        run(21, "issue_comment", "observe:issue_comment:created:19:none:21", "success"),
        run(22, "workflow_run", f"observe:pr:synchronize:{PR}:none:22",
            "failure" if broken else "success"),
    ]}, now=NOW)


def engineering(case="base"):
    """Build the four actual source results once, using synthetic evidence and no watcher."""
    check = dict(workflow_id=381262090, run_id=12, head_sha=HEAD, status="completed",
                 conclusion="failure" if case == "failure" else "success")
    if case == "mismatch":
        check["head_sha"] = "b" * 40
    guard = release_guard.evaluate(dict(
        schema=release_guard.SCHEMA, repo=REPO, stage="RELEASE", branch="main",
        candidate_sha=HEAD, observed_head_sha=HEAD, observed_at=AT, required_workflows=[381262090],
        checks=[check], review=dict(state="not_applicable", head_sha=None),
        mergeability="not_applicable", draft=None), now=NOW)

    def pr(n, sha, dirty=False):
        return dict(number=n, head_sha=sha, base_branch="main", base_sha="c" * 40, draft=False,
                    mergeable="dirty" if dirty else "clean", files_complete=True, depends_on=[],
                    files=[dict(path="tests/example.py", status="modified", previous_path=None)])

    merge = merge_control.review(dict(
        schema=merge_control.SCHEMA, repo=REPO, observed_at=AT, window_complete=False,
        prs=[pr(PR, HEAD, case == "conflict"), pr(18, "d" * 40)]), now=NOW)
    lock = b'version = 1\n[[package]]\nname = "pytest"\nversion = "8.4.0"\n'
    deps = deppilot.plan("uv.lock", lock, dict(
        schema=deppilot.SCHEMA, repo=REPO, lock_sha256=hashlib.sha256(lock).hexdigest(),
        observed_at=AT, runtime_version="3.14.0", candidates=[
            dict(ecosystem="pypi", name="pytest", candidate_version="8.4.2",
                 min_runtime="3.11.0", max_runtime_exclusive="3.15.0")]), now=NOW)
    radar = opensource_radar.assess(dict(
        schema=opensource_radar.SCHEMA, source_repo="example-org/oss-lib", target_repo=REPO,
        observed_at=AT, commit_sha="e" * 40, default_branch="main", is_archived=False,
        is_fork=False, pushed_at=AT, last_release_at=OLD, license_spdx="MIT",
        advisory_signal="NONE_OBSERVED", compatibility_signal="COMPATIBLE"), now=NOW)
    reports = dict(release_guard=guard, merge_control=merge, deppilot=deps, opensource_radar=radar)
    return dict(reports=reports, engineering=engineering_feed.build(reports, now=NOW),
                observe=observer(case == "lost"))
