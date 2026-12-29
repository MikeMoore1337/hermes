"""#717: independent Control Center release boundary for sanitized GitHub feeds."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import tempfile
import unittest

from control_center import github_observe_view as ui
from control_center.operator_inbox import assemble
from qa_advisor import github_observe_feed as qa

NOW = datetime(2026, 11, 1, 21, 0, tzinfo=UTC)


def sample():
    run = {
        "id": 1998,
        "workflow_id": qa.OBSERVE_WORKFLOW_ID,
        "name": "observe:pull_request_target:opened:512:none:1998",
        "repository": {"full_name": qa.REPO},
        "event": "pull_request_target", "status": "completed",
        "conclusion": "success",
        "display_title": "observe:pull_request_target:opened:512:none:1998",
        "created_at": (NOW-timedelta(minutes=3)).isoformat(),
        "html_url": "https://untrusted.example/SAMPLE_SECRET",
    }
    return qa.from_runs({"workflow_runs": [run]}, now=NOW)


class GitHubControlCenterBoundaryTests(unittest.TestCase):
    def test_mixed_window_to_inbox_stale_recovery_and_legacy(self):
        def observer(ident, event, action, number, outcome, conclusion):
            name = f"observe:{event}:{action}:{number}:{outcome}:{ident}"
            return {"id": ident, "workflow_id": ui.WORKFLOW_ID, "repository": {"full_name": ui.REPO},
                    "status": "completed", "conclusion": conclusion, "event": event,
                    "name": name, "display_title": name, "created_at": NOW.isoformat()}

        def inbox(value, clock=NOW):
            data = {"schema": 1, "mode": "read_only", "generated_at": clock.isoformat(),
                    "services": [], "github_observe_feed": value}
            result = assemble(data, None, now=clock)
            return (result["sources"]["github_observe"],
                    [e for e in result["events"] if e["source"] == "github_observe"])

        runs = [observer(10+i, "issue_comment", "created", n, "none", "success")
                for i, n in enumerate((41, 41, 42, 43, 44))]
        runs += [observer(20+i, "workflow_run", "completed", 600+i, "success", "success")
                 for i in range(3)]
        runs += [dict(observer(30+i, "pull_request_target", "opened", 51, "none", "startup_failure"),
                      name="SAMPLE_SECRET", display_title="SAMPLE_SECRET") for i in range(4)]
        current = qa.from_runs({"workflow_runs": runs}, now=NOW)
        coverage, events = inbox(current)
        self.assertEqual(coverage["status"], "PARTIAL")
        self.assertEqual(len(events), 5)
        self.assertEqual(sum("issue_comment:" in e["event_id"] for e in events), 4)
        warning, = [e for e in events if e["event_id"] == "github_observe:observer:pull_request_target"]
        self.assertIn("startup_failure × 4", warning["detail"])
        self.assertIn("PR", warning["title"])
        self.assertFalse(any(e["category"] == "failure" for e in events))
        self.assertNotIn("SAMPLE_SECRET", json.dumps(events))
        self.assertEqual(inbox(current)[1], events)
        stale, expired = inbox(current, NOW + timedelta(minutes=46))
        self.assertEqual(stale["status"], "STALE")
        self.assertEqual([e["event_id"] for e in expired], ["github_observe:stale"])
        empty, events = inbox(qa.from_runs({"workflow_runs": []}, now=NOW))
        self.assertEqual((empty["status"], events), ("PARTIAL", []))
        self.assertIn("пусто", empty["details"])

        ok = dict(observer(40, "workflow_run", "completed", 51, "none", "success"),
                  name="observe:pr:synchronize:51:none:40", display_title="observe:pr:synchronize:51:none:40",
                  path=qa.OBSERVE_PATH, head_branch="main", head_repository={"full_name": ui.REPO})
        restored = qa.from_runs({"workflow_runs": [ok]}, now=NOW)
        self.assertEqual([e["event_id"] for e in inbox(restored)[1]], ["github_observe:pull_request:51"])
        legacy = {**sample(), "schema": qa.LEGACY_SCHEMA}
        del legacy["observer_failures"]
        self.assertEqual(qa._validate(legacy), ui.validate(legacy))
        label, old = inbox(legacy)
        self.assertIn("нет данных", label["details"])
        self.assertEqual(len(old), 1)

    def test_both_release_boundaries_refuse_unknown_or_impossible_counts(self):
        self.assertEqual((ui.CHANNELS, ui.FAILURES), (qa.CHANNELS, qa.FAILURES))
        for counts in ({"pull_request": {"failure": True}}, {"pull_request": {"failure": 0}},
                       {"pull_request": {"failure": 13}}, {"issues": {"failure": 1}},
                       {"unknown": {"failure": 1}}, {"issues": {"SAMPLE_SECRET": 1}}, []):
            data = {**sample(), "observer_failures": counts}
            with self.subTest(counts=counts):
                with self.assertRaises(qa.FeedRefused):
                    qa._validate(data)
                with self.assertRaises(ui.FeedRefused):
                    ui.validate(data)
        for data in ({**sample(), "schema": "unknown"}, {**sample(), "schema": qa.LEGACY_SCHEMA}):
            with self.assertRaises(qa.FeedRefused):
                qa._validate(data)
            with self.assertRaises(ui.FeedRefused):
                ui.validate(data)

    def test_ui_accepts_qa_safe_schema_without_any_raw_git_data(self):
        report = sample()
        self.assertEqual(ui.validate(report), report)
        self.assertTrue(ui.fresh(report, now=NOW))
        self.assertFalse(ui.fresh(report, now=NOW+timedelta(minutes=46)))
        self.assertFalse(ui.fresh(report, now=NOW-timedelta(minutes=3)))
        self.assertEqual(ui.WORKFLOW_ID, qa.OBSERVE_WORKFLOW_ID)
        self.assertEqual(ui.SCHEMA, qa.SCHEMA)
        self.assertEqual(ui.REPO, qa.REPO)
        self.assertNotIn("SAMPLE_SECRET", json.dumps(report))
        self.assertNotIn("untrusted.example", json.dumps(report))

    def test_ui_rejects_extra_fields_and_forged_actions(self):
        base = sample()
        variants = [
            {**base, "execution_authorized": True},
            {**base, "owner_approval": "GRANTED"},
            {**base, "workflow_id": True},
            {**base, "repo": "untrusted/foreign"},
            {**base, "unexpected": "SAMPLE_SECRET"},
            {**base, "events": [{**base["events"][0], "candidate": "RUN_MODEL"}]},
            {**base, "events": [{**base["events"][0], "subject_number": "512"}]},
            {**base, "events": [{**base["events"][0], "event": "wrong"}]},
            {**base, "events": [base["events"][0], base["events"][0]]},
            {**base, "inspected_count": 0},
        ]
        for v in variants:
            with self.subTest(variant=list(v)), self.assertRaises(ui.FeedRefused):
                ui.validate(v)

    def test_root_only_reader_rejects_symlink_mode_and_corruption(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root)
            folder.chmod(0o700)
            path = folder/"feed.json"
            self.assertIsNone(ui.load(path))
            report = sample()
            path.write_text(json.dumps(report), encoding="utf-8")
            path.chmod(0o600)
            self.assertEqual(ui.load(path), report)
            path.chmod(0o644)
            with self.assertRaisesRegex(ui.FeedRefused, "feed_file_unsafe"):
                ui.load(path)
            path.unlink()
            outside = folder/"outside"
            outside.write_text(json.dumps(report))
            path.symlink_to(outside)
            with self.assertRaises(ui.FeedRefused):
                ui.load(path)
            path.unlink()
            path.write_bytes(b"{" + b"x" * ui.MAX_BYTES)
            path.chmod(0o600)
            with self.assertRaises(ui.FeedRefused):
                ui.load(path)
            folder.chmod(0o755)
            with self.assertRaisesRegex(ui.FeedRefused, "feed_directory_unsafe"):
                ui.load(path)

    def test_controller_does_not_import_qa_advisor(self):
        # The installed Control Center release only contains control_center/
        # and research_scout/. A hidden import here breaks production start.
        import inspect
        from control_center import operator_inbox, snapshot
        for source in (inspect.getsource(ui), inspect.getsource(operator_inbox),
                       inspect.getsource(snapshot)):
            self.assertNotIn("from qa_advisor", source)
            self.assertNotIn("import qa_advisor", source)


if __name__ == "__main__":
    unittest.main()
