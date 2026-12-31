"""#468 protected read-only inbox projection: scope, no false green, stale/dedup."""
from __future__ import annotations

import datetime as dt
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from control_center.operator_inbox import (
    InboxUnavailable, MAX_EVENTS, assemble, load_overview,
)
from control_center.snapshot import UNITS, collect
from qa_advisor.github_observe_feed import from_runs, OBSERVE_WORKFLOW_ID, OBSERVE_WORKFLOW

NOW = dt.datetime(2026, 10, 22, 12, 0, tzinfo=dt.timezone.utc)


def fixture(states=None, *, age_seconds=20):
    choices = states or {}
    return {"schema": 1, "mode": "read_only",
            "generated_at": (NOW-dt.timedelta(seconds=age_seconds)).isoformat(),
            "services": [
                {"id": ident, "name": name, "unit": unit, "kind": kind,
                 "state": choices.get(ident, "blocked" if ident == "agent" else "active")}
                for ident, name, unit, kind in UNITS],
            "agent_policy": "do not copy this unverified text into the inbox"}


def scheduler(counts=None, *, queue_state="available"):
    return {"schema": 1, "mode": "read_only", "queue_state": queue_state,
            "counts": {"queued": 0, "deferred": 0, "running": 0,
                       "blocked": 0, "completed": 0, **(counts or {})},
            "jobs": [{"job_id": "secret-id-do-not-echo",
                      "wait_reason": "token=never-echo"}]}


class InboxTests(unittest.TestCase):
    def test_release_findings_have_separate_evidence_and_deadlines(self):
        from tests.diagnostics_cases import NOW as clock, evidence, stamp, write_case
        from control_center.operator_inbox import read_owner_inbox
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_case(root, "healthy")

            def findings(data):
                (root / "diagnostics.json").write_text(json.dumps(data))
                report = read_owner_inbox(snapshot_path=root / "overview.json", infrastructure_dir=root,
                                          brc_snapshot_path=root / "brc.json", now=clock)["diagnostics"]
                return {i["key"]: i for i in report["issues"]}

            data = evidence()
            release = data["release"]
            release["pair"]["observed_at"] = stamp(180)
            self.assertEqual(set(findings(data)), {"release:versions"})
            release["restore"]["observed_at"] = stamp(86400)
            self.assertEqual(set(findings(data)), {"release:rollback", "release:versions"})
            release["pair"]["observed_at"] = stamp(175)
            self.assertEqual(set(findings(data)), {"release:rollback"})
            release["restore"].update(observed_at=stamp(86390), restore_verified=False)
            release["pair"]["wss"] = "e"*64
            items = findings(data)
            self.assertEqual(set(items), {"release:rollback", "release:mismatch"})
            self.assertEqual(items["release:rollback"]["expires_at"], stamp(-10))
            self.assertEqual(items["release:mismatch"]["expires_at"], stamp(-5))
            self.assertTrue(items["release:mismatch"]["confirmed"])
            self.assertFalse(items["release:rollback"]["confirmed"])

    def test_source_failures_do_not_hide_critical_items_or_repeat_disk_warning(self):
        from control_center.operator_inbox import read_owner_inbox
        from tests.diagnostics_cases import NOW as clock, write_case, evidence, stamp
        from control_center.diagnostic_history import TITLES
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_case(root, "low_space")
            data = evidence()
            data["journal"] = {"runs": "PRIVATE", "observed_at": stamp()}
            codes = ["infra_hermes_disk_high", *list(TITLES)[:24]]
            data["ops"].update(active=codes, events=[
                dict(code=code, id=i+1, phase="new", at=stamp(120), ack=None)
                for i, code in enumerate(codes)])
            (root / "diagnostics.json").write_text(json.dumps(data))
            (root / "brc.json").write_text("PRIVATE")
            result = read_owner_inbox(snapshot_path=root / "overview.json", infrastructure_dir=root,
                                      brc_snapshot_path=root / "brc.json", now=clock)
            report = result["diagnostics"]
            self.assertEqual(report["sources"]["h01"]["freshness"], "missing")
            self.assertEqual(report["sources"]["commander"]["status"], "unknown")
            self.assertEqual(report["sources"]["release"]["status"], "ok")
            self.assertEqual(sum(it["key"] == "disk:reserve" for it in report["issues"]), 1)
            self.assertEqual(sum(e["event_id"] == "disk:reserve" for e in result["events"]), 1)
            self.assertTrue(report["truncated"])
            self.assertTrue(report["sources"]["ops"]["episodes_truncated"])
            self.assertEqual(len(report["issues"]), 12)
            self.assertGreater(report["total"], len(report["issues"]))
            self.assertEqual(report["issues"][0]["severity"], "critical")
            self.assertNotIn("PRIVATE", json.dumps(result))

    def test_prepared_transition_is_fresh_even_if_other_release_receipts_expired(self):
        from tests.diagnostics_cases import NOW as clock, evidence, stamp, write_case
        from control_center.operator_inbox import read_owner_inbox
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_case(root, "healthy")
            data = evidence("switch_pending")
            data["release"]["observed_at"] = stamp(400)
            data["release"]["pair"].update(observed_at=stamp(400), progress_at=stamp(15))
            (root / "diagnostics.json").write_text(json.dumps(data))
            result = read_owner_inbox(snapshot_path=root / "overview.json", infrastructure_dir=root,
                                      brc_snapshot_path=root / "brc.json", now=clock)["diagnostics"]
            issue = next(row for row in result["issues"] if row["key"] == "release:incomplete")
            self.assertEqual(issue["freshness"], "fresh")
            self.assertTrue(issue["confirmed"])
            self.assertEqual(issue["observed_at"], stamp(15))
            self.assertEqual(issue["expires_at"], stamp(-165))
            self.assertIsNone(result["sources"]["release"]["source_sha"])
            self.assertIsNone(result["sources"]["release"]["brc"])

    def test_fresh_pr_cannot_mask_ci_or_refresh_old_comments(self):
        from tests.diagnostics_cases import NOW as clock, overview, write_case, stamp
        from control_center.operator_inbox import read_owner_inbox
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_case(root, "healthy")
            data = overview()
            feed = data["github_observe_feed"]
            feed["inspected_count"] += 1
            feed["events"].append(dict(event="workflow_run", action="completed", subject_number=3,
                                       run_id=42, occurred_at=stamp(120), candidate="REVIEW_CI_FAILURE",
                                       outcome="failure"))
            comment = next(row for row in feed["events"] if row["event"] == "issue_comment")
            comment["occurred_at"] = stamp(80000)
            data["generated_at"] = "9999-12-31T23:59:55Z"
            (root / "overview.json").write_text(json.dumps(data))
            result = read_owner_inbox(snapshot_path=root / "overview.json", infrastructure_dir=root,
                                      brc_snapshot_path=root / "brc.json", now=clock)["diagnostics"]
            self.assertEqual(result["issues"][0]["key"], "ci:3")
            self.assertEqual(result["issues"][0]["severity"], "critical")
            self.assertFalse(result["sources"]["github"]["comments"])
            self.assertEqual(result["sources"]["systemd"]["freshness"], "future")
            self.assertEqual(result["sources"]["commander"]["status"], "ok")

    def test_restricted_unit_keeps_technical_state_and_launch_denial(self):
        for source in ("read_github_observe_feed", "read_public_projects_feed",
                       "read_engineering_feed", "read_owner_view"):
            self.enterContext(patch(f"control_center.snapshot.{source}", return_value=None))
        for observed, expected, severity in (
            ("inactive", "inactive", None),
            ("active", "unexpected_active", "critical"),
            ("failed", "failed", "critical"),
            ("timeout", "unknown", "warning"),
            ("unknown", "unknown", "warning"),
        ):
            def runner(argv, **kwargs):
                state = "active"
                if argv[-1] == "hermes-agent-sandbox.service":
                    if observed == "timeout":
                        raise subprocess.TimeoutExpired(argv, 3)
                    state = observed
                return subprocess.CompletedProcess(argv, 0, f"LoadState=loaded\nActiveState={state}\n")

            with self.subTest(observed=observed):
                snapshot = collect(runner, now=NOW)
                self.assertIs(snapshot["agent_runtime"]["full_agent_allowed"], False)
                self.assertEqual(snapshot["agent_runtime"]["scheduler_state"], "active")
                inbox = assemble(snapshot, None, now=NOW)
                signals = [(e["event_id"], e["severity"]) for e in inbox["events"]]
                self.assertEqual((snapshot["services"][-1]["state"], signals),
                                 (expected, [("systemd:agent", severity)] if severity else []))

    def test_source_coverage_not_fabricated(self):
        result = assemble(fixture(), scheduler(), now=NOW)
        self.assertEqual(result["mode"], "read_only")
        self.assertFalse(result["actions_enabled"])
        self.assertEqual(result["completeness"], "PARTIAL")
        self.assertEqual(result["events"], [])
        self.assertEqual(result["summary"]["total"], 0)
        self.assertEqual(result["sources"]["systemd"]["status"], "SUPPORTED")
        self.assertEqual(result["sources"]["scheduler"]["status"], "PARTIAL")
        self.assertEqual(result["sources"]["brc"]["status"], "NOT_AVAILABLE")
        self.assertEqual(result["sources"]["delivery"]["status"], "NOT_AVAILABLE")
        self.assertEqual(result["sources"]["ops_incidents"]["status"], "NOT_AVAILABLE")
        self.assertEqual(result["sources"]["github_observe"]["status"], "NOT_AVAILABLE")
        self.assertIn("не доказывает", result["note"])

    def test_legacy_blocked_has_no_invented_state_or_diagnostic(self):
        snapshot = fixture()
        result = assemble(snapshot, None, now=NOW)
        self.assertEqual(result["events"], [])
        self.assertNotIn("inactive", json.dumps(result))
        self.assertIn("неизвестно", result["sources"]["systemd"]["details"])
        snapshot["services"][-1]["state"] = "active"
        result = assemble(snapshot, None, now=NOW)
        self.assertEqual(result["summary"]["critical"], 1)

    def test_full_inbox_cannot_hide_observer_or_service_diagnostics_behind_comments(self):
        from control_center import engineering_view, github_projects_view

        stamp = NOW.isoformat()
        common = {"observed_at": stamp, "owner_approval": "NOT_GRANTED", "execution_authorized": False}
        projects = {}
        for key, (repo, workflow_id) in github_projects_view.PROJECTS.items():
            rows = [{"kind": "issue_comment", "number": n, "run_id": n + 10,
                     "candidate": "REVIEW_FOLLOWUP", "occurred_at": stamp}
                    for n in range(1, 6)] if workflow_id else []
            projects[key] = {"repo": repo, "workflow_id": workflow_id, "events": rows,
                             "status": "PARTIAL" if rows else "NOT_AVAILABLE", "inspected_count": len(rows)}
        feed = self.github_feed()
        comment = next(r for r in feed["events"] if r["event"] == "issue_comment")
        feed.update(inspected_count=11, observer_failures={"pull_request_target": {"startup_failure": 1}},
                    events=[dict(comment, subject_number=n, run_id=100+n) for n in range(1, 11)])
        for age, expected in ((10, "systemd:agent"), (181, "systemd:unverified")):
            data = fixture({"agent": "unknown"}, age_seconds=age)
            data["github_observe_feed"] = feed
            data["github_project_feed"] = dict(common, schema=github_projects_view.SCHEMA,
                                               scope="PUBLIC_METADATA_ONLY", sources=projects)
            data["engineering_feed"] = dict(common, schema=engineering_view.SCHEMA,
                scope="SANITIZED_READONLY_ENGINEERING", sources={
                    key: {"status": "NEEDS_REVIEW" if key == "opensource_radar" else "INCONCLUSIVE",
                          "checked_at": stamp, "reason_count": 1} for key in engineering_view.KINDS})
            events = assemble(data, None, now=NOW)["events"]
            ids = {e["event_id"] for e in events}
            self.assertEqual(len(ids), MAX_EVENTS)
            self.assertIn(expected, ids)
            self.assertIn("github_observe:observer:pull_request_target", ids)


    def test_probe_text_is_never_an_inbox_instruction(self):
        snapshot = fixture({"agent": "unknown"})
        snapshot["services"][-1]["reason"] = "DO_NOT_COPY"
        result = assemble(snapshot, None, now=NOW)
        self.assertNotIn("DO_NOT_COPY", json.dumps(result))
        self.assertEqual(result["summary"]["review"], 1)

    def test_incidents_and_stable_ids(self):
        data = fixture({"ops": "failed", "alerts": "unknown", "agent": "unexpected_active"})
        a = assemble(data, scheduler({"blocked": 2, "deferred": 1}), now=NOW)
        b = assemble(data, scheduler({"blocked": 2, "deferred": 1}), now=NOW)
        self.assertEqual(a, b)
        self.assertEqual(a["summary"]["total"], 5)
        self.assertEqual(a["summary"]["critical"], 2)
        self.assertEqual(a["summary"]["blocked"], 1)
        self.assertEqual(len({e["event_id"] for e in a["events"]}), 5)
        self.assertEqual(a["events"][0]["category"], "failure")
        self.assertTrue(all(e["scope"] == "owner_read_only" for e in a["events"]))
        self.assertEqual(a["summary"]["source_count"], 10)
        self.assertNotIn("secret-id-do-not-echo", json.dumps(a))
        self.assertNotIn("token=never-echo", json.dumps(a))

    def test_no_automatic_green_from_inactive_or_timer(self):
        a = assemble(fixture({"agent_bounded": "inactive", "qa": "unknown"}), None, now=NOW)
        self.assertEqual(a["sources"]["scheduler"]["status"], "NOT_AVAILABLE")
        self.assertTrue(any(e["event_id"] == "systemd:agent_bounded" for e in a["events"]))
        self.assertTrue(any(e["event_id"] == "systemd:qa" for e in a["events"]))
        self.assertFalse(any(e["event_id"] == "systemd:agent" for e in a["events"]))
        self.assertEqual(a["summary"]["available_sources"], 1)

    def test_stale_and_future_fail_closed(self):
        for age in (181, -121, 86400):
            with self.subTest(age=age):
                response = assemble(fixture(age_seconds=age), scheduler(), now=NOW)
                self.assertEqual(response["sources"]["systemd"]["status"], "STALE")
                self.assertEqual(response["summary"]["total"], 1)
                self.assertEqual(response["events"][0]["event_id"], "systemd:unverified")
                self.assertFalse(any(e["status"] == "healthy" for e in response["events"]))

    def test_duplicate_unknown_and_forged_unit_fail_closed(self):
        for changed in ({"id": "ops", "state": "impossible"},
                        {"id": "brc", "state": "active"},
                        {"id": "ops", "unit": "sudo.service"}):
            with self.subTest(changed=changed):
                obj = fixture()
                obj["services"][0].update(changed)
                result = assemble(obj, None, now=NOW)
                self.assertEqual(result["sources"]["systemd"]["status"], "PARTIAL")
                self.assertEqual(len(result["events"]), 1)
        bad = fixture()
        bad["services"].append(bad["services"][0].copy())
        with self.assertRaisesRegex(InboxUnavailable, "overview_invalid"):
            assemble(bad, None, now=NOW)

    def test_unknown_scheduler_source_stays_unavailable(self):
        for obj in (None, {}, scheduler(queue_state="not_configured"),
                    scheduler({"blocked": "1"})):
            with self.subTest(obj=obj):
                r = assemble(fixture(), obj, now=NOW)
                self.assertEqual(r["sources"]["scheduler"]["status"], "NOT_AVAILABLE")
                self.assertEqual(r["summary"]["total"], 0)

    def test_bounded_loader_no_raw_leak_or_symlink(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            file = directory / "overview.json"
            file.write_text(json.dumps(fixture()), encoding="utf-8")
            self.assertEqual(load_overview(file)["schema"], 1)
            link = directory / "fake.json"
            link.symlink_to(file)
            with self.assertRaises(InboxUnavailable):
                load_overview(link)
            file.write_bytes(b"{" + b"x"*131072)
            with self.assertRaises(InboxUnavailable):
                load_overview(file)
            file.write_text(json.dumps({"schema": 1, "mode": "write"}))
            with self.assertRaises(InboxUnavailable):
                load_overview(file)

    def github_feed(self, *, now=NOW):
        def entry(number, run_id, kind, action, outcome="none"):
            return {
                "id": run_id, "workflow_id": OBSERVE_WORKFLOW_ID,
                "name": f"observe:{kind}:{action}:{number}:{outcome}:{run_id}", "repository": {"full_name": "MikeMoore1337/hermes"},
                "event": kind, "status": "completed", "conclusion": "success",
                "display_title": f"observe:{kind}:{action}:{number}:{outcome}:{run_id}",
                "created_at": (now-dt.timedelta(minutes=2)).isoformat(),
                "body": "SAMPLE_SECRET_PROMPT_INJECTION",
                "html_url": "https://evil.example/SAMPLE_SECRET_PROMPT_INJECTION",
            }
        return from_runs({"workflow_runs": [
            entry(42, 1000, "issues", "opened"),
            entry(42, 1001, "issue_comment", "created"),
            entry(777, 1002, "workflow_run", "completed", "failure"),
        ]}, now=now)

    def test_github_feed_uses_approved_dynamic_inbox_without_new_ui(self):
        overview = fixture()
        overview["github_observe_feed"] = self.github_feed()
        result = assemble(overview, scheduler(), now=NOW)
        self.assertEqual(result["sources"]["github_observe"]["status"], "PARTIAL")
        self.assertEqual(result["summary"]["available_sources"], 3)
        self.assertEqual(result["summary"]["critical"], 1)
        self.assertEqual(result["summary"]["review"], 2)
        self.assertEqual(result["summary"]["total"], 3)
        self.assertFalse(result["actions_enabled"])
        events = [e for e in result["events"] if e["source"] == "github_observe"]
        self.assertEqual(len(events), 3)
        self.assertTrue(all(e["evidence_link"] is None for e in events))
        self.assertTrue(all(e["scope"] == "owner_read_only" for e in events))
        self.assertTrue(any("№42" in e["title"] for e in events))
        self.assertTrue(any(e["event_id"] == "github_observe:workflow_run:777"
                            and e["category"] == "failure" for e in events))
        raw = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("SAMPLE_SECRET_PROMPT_INJECTION", raw)
        self.assertNotIn("evil.example", raw)
        self.assertNotIn("GRANTED", raw)

    def test_missing_or_stale_github_feed_never_proves_health(self):
        baseline = assemble(fixture(), scheduler(), now=NOW)
        self.assertEqual(baseline["sources"]["github_observe"]["status"], "NOT_AVAILABLE")
        overview = fixture()
        overview["github_observe_feed"] = self.github_feed(now=NOW-dt.timedelta(minutes=46))
        stale = assemble(overview, scheduler(), now=NOW)
        self.assertEqual(stale["sources"]["github_observe"]["status"], "STALE")
        self.assertEqual(stale["summary"]["review"], 1)
        self.assertEqual(stale["events"][0]["event_id"], "github_observe:stale")
        self.assertNotIn("№777", json.dumps(stale, ensure_ascii=False))

    def test_forged_permission_in_snapshot_is_hidden_from_operator(self):
        overview = fixture()
        source = self.github_feed()
        source["execution_authorized"] = True
        overview["github_observe_feed"] = source
        result = assemble(overview, scheduler(), now=NOW)
        self.assertEqual(result["sources"]["github_observe"]["status"], "PARTIAL")
        self.assertEqual(result["summary"]["total"], 0)
        self.assertFalse(result["actions_enabled"])
        self.assertNotIn("GRANTED", json.dumps(result))

    def test_no_unauthorized_details_or_brc_fetch(self):
        data = fixture({"ops": "failed"})
        data["services"][1]["name"] = "secret token=top-secret"
        data["agent_policy"] = "sk-proj-not-for-frontend"
        reply = assemble(data, scheduler(), now=NOW)
        encoded = json.dumps(reply, ensure_ascii=False)
        self.assertNotIn("top-secret", encoded)
        self.assertNotIn("sk-proj", encoded)
        self.assertTrue(all(e["evidence_link"] in ("/api/overview", "/api/codex/tasks")
                            for e in reply["events"]))
        self.assertLessEqual(len(reply["events"]), MAX_EVENTS)


if __name__ == "__main__":
    unittest.main()
