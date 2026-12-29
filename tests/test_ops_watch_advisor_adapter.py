"""Read-only Ops Watch to Advisor projection tests."""
from __future__ import annotations

import os
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from ops_watch import advisor_adapter as adapter
from ops_watch.advisor_adapter import (
    ADAPTER_SCHEMA,
    AdvisorAdapterError,
    read_events,
    rules_assessment,
)
from ops_watch.core import InputError
from ops_watch.incident_preview import ACTIONS, CRITICAL, TITLES, resolved_action, resolved_title
from ops_watch.state_store import persist

NOW = datetime(2026, 10, 15, 12, tzinfo=UTC)


class OpsWatchAdvisorAdapterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="hermes-advisor-adapter-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def row(self, event_id: int, code: str, phase: str = "new") -> dict[str, object]:
        resolved = phase == "resolved"
        return {
            "id": event_id,
            "fingerprint": "ops:" + code,
            "phase": phase,
            "severity": "resolved" if resolved else (
                "critical" if code in CRITICAL else "warning"
            ),
            "title": resolved_title(code) if resolved else TITLES[code],
            "action": resolved_action(code) if resolved else ACTIONS[code],
            "created_at": NOW.isoformat(),
        }

    def read(self, rows, **kwargs):
        with patch.object(adapter, "inspect", return_value=rows) as reader:
            result = read_events(self.directory, **kwargs)
        reader.assert_called_once()
        return result

    def test_active_event_is_mapped_without_writing_source(self) -> None:
        adapted = self.read(
            [self.row(1, "provider_rate_limited")],
            provenance="anonymized_copy",
            max_items=10,
        )
        self.assertEqual(adapted[0]["schema"], ADAPTER_SCHEMA)
        self.assertEqual(adapted[0]["provenance"], "anonymized_copy")
        self.assertEqual(adapted[0]["event"]["error_code"], "HTTP_429")
        self.assertEqual(adapted[0]["event"]["recovery_state"], "active")
        self.assertEqual(adapted[0]["analysis"]["decision"], "RULES_ONLY")

    def test_recovery_is_not_reported_as_active(self) -> None:
        recovered = self.read(
            [self.row(2, "timer_inactive", "resolved")],
            provenance="readonly_snapshot",
            event_id=2,
        )[0]
        self.assertEqual(recovered["phase"], "resolved")
        self.assertEqual(recovered["event"]["recovery_state"], "recovered")
        self.assertEqual(recovered["event"]["service_state"], "healthy")
        self.assertEqual(recovered["analysis"]["decision"], "RULES_ONLY")
        self.assertEqual(rules_assessment(recovered)["status"], "resolved")

    def test_all_ops_codes_are_mapped_before_h01_claims_any_event(self) -> None:
        from ops_watch.core import INCIDENT_CODES
        self.assertEqual(set(adapter.CODE_MAPPING), INCIDENT_CODES)
        for code in sorted(INCIDENT_CODES):
            for phase in ("new", "resolved"):
                with self.subTest(code=code, phase=phase):
                    item = self.read(
                        [self.row(10, code, phase)], provenance="readonly_snapshot",
                    )[0]
                    expected = ("ADVISOR_CANDIDATE"
                                if phase == "new" and code in {
                                    "drain_failures", "outbox_backlog",
                                    "outbox_oldest", "worker_unhealthy"
                                } else "RULES_ONLY")
                    self.assertEqual(item["analysis"]["decision"], expected)
                    self.assertEqual(item["event"]["technical_metadata"]["component"],
                                     adapter.CODE_MAPPING[code][3])
                    self.assertEqual(item["event"]["recovery_state"],
                                     "recovered" if phase == "resolved" else "active")

    def test_codex_quota_exhausted_and_recovery_never_trigger_model(self) -> None:
        rows = [
            self.row(3, "codex_exhausted", "resolved"),
            self.row(2, "codex_exhausted", "new"),
            self.row(1, "codex_low", "new"),
        ]
        adapted = self.read(rows, provenance="readonly_snapshot")
        self.assertEqual([x["analysis"]["decision"] for x in adapted],
                         ["RULES_ONLY"] * len(rows))
        self.assertEqual(adapted[1]["event"]["error_code"], "CODEX_QUOTA_EXHAUSTED")
        self.assertEqual(adapted[0]["event"]["error_code"], "RECOVERY_CONFIRMED")
        self.assertTrue(resolved_title("codex_exhausted").startswith("Снят сигнал:"))

    def test_multiple_events_and_repeat_reads_are_bounded(self) -> None:
        rows = [self.row(2, "outbox_backlog"), self.row(1, "provider_rate_limited")]
        first = self.read(rows, provenance="synthetic")
        second = self.read(rows, provenance="synthetic")
        self.assertEqual(first, second)
        self.assertEqual(len(first), 2)
        self.assertIn("ADVISOR_CANDIDATE", {item["analysis"]["decision"] for item in first})

    def test_window_does_not_invent_or_backfill_a_missing_opening(self):
        opening = self.row(1, "drain_failures")
        later = [self.row(i, "ci_failed", "new" if i % 2 == 0 else "resolved")
                 for i in range(51, 1, -1)]
        for count in (49, 50):
            rows = (later[50-count:] + [opening])[:50]
            with self.subTest(count=count), patch.object(adapter, "inspect", return_value=rows) as read:
                projected = read_events(self.directory, provenance="synthetic")
                read.assert_called_once_with(self.directory, max_items=50)
                self.assertEqual([r["event_id"] for r in projected
                                  if r["analysis"]["decision"] == "ADVISOR_CANDIDATE"],
                                 [1] if count == 49 else [])
        with self.assertRaisesRegex(AdvisorAdapterError, "event_limit_invalid"):
            read_events(self.directory, provenance="synthetic", max_items=51)

    def test_old_episodes_and_recovery_never_inflate_current_repeats(self) -> None:
        rows = [
            self.row(5, "provider_rate_limited", "new"),
            self.row(4, "provider_rate_limited", "resolved"),
            self.row(3, "provider_rate_limited", "new"),
            self.row(2, "provider_rate_limited", "resolved"),
            self.row(1, "provider_rate_limited", "new"),
        ]
        adapted = self.read(rows, provenance="synthetic")
        self.assertEqual([item["event"]["repeat_count"] for item in adapted],
                         [1, 0, 1, 0, 1])
        self.assertTrue(all(not item["event"]["previous_similar"] for item in adapted))
        self.assertTrue(all(item["analysis"]["decision"] == "RULES_ONLY" for item in adapted))

    def test_missing_source_is_rejected_without_creating_database(self) -> None:
        with patch.object(adapter, "inspect", side_effect=InputError("unavailable")):
            with self.assertRaisesRegex(AdvisorAdapterError, "source_unavailable"):
                read_events(self.directory, provenance="readonly_snapshot")
        self.assertFalse((self.directory / "incidents.sqlite3").exists())

    def test_unknown_or_tampered_records_are_rejected(self) -> None:
        unknown = {
            "id": 1, "fingerprint": "ops:unknown", "phase": "new",
            "severity": "warning", "title": "x", "action": "x",
            "created_at": NOW.isoformat(),
        }
        with patch.object(adapter, "inspect", return_value=[unknown]):
            with self.assertRaisesRegex(AdvisorAdapterError, "unknown_event_code"):
                read_events(self.directory, provenance="readonly_snapshot")

        tampered = self.row(1, "ci_failed")
        tampered["title"] = "private"
        with patch.object(adapter, "inspect", return_value=[tampered]):
            with self.assertRaisesRegex(AdvisorAdapterError, "event_record_invalid"):
                read_events(self.directory, provenance="readonly_snapshot")

    def test_legacy_disk_action_in_immutable_history_is_read_only(self) -> None:
        old_action = adapter.LEGACY_DISK_ACTIONS["infra_hermes_disk_high"]
        legacy = self.row(69, "infra_hermes_disk_high")
        legacy["action"] = old_action
        current = self.row(70, "infra_hermes_disk_high")
        with patch.object(adapter, "inspect", return_value=[current, legacy]):
            projected = read_events(self.directory, provenance="readonly_snapshot")
        self.assertEqual([item["event_id"] for item in projected], [70, 69])
        self.assertEqual([item["analysis"]["decision"] for item in projected],
                         ["RULES_ONLY", "RULES_ONLY"])
        self.assertEqual(legacy["action"], old_action)
        self.assertFalse((self.directory / "incidents.sqlite3").exists())

    def test_legacy_action_only_allowed_for_matching_disk_new_event(self) -> None:
        for code in ("infra_hermes_disk_high", "infra_yfc_disk_high"):
            historical = self.row(69, code)
            historical["action"] = adapter.LEGACY_DISK_ACTIONS[code]
            with self.subTest(code=code):
                self.assertEqual(self.read(
                    [historical], provenance="readonly_snapshot",
                )[0]["event_id"], 69)
                wrong = self.row(69, "ci_failed")
                wrong["action"] = historical["action"]
                with self.assertRaisesRegex(AdvisorAdapterError, "event_record_invalid"):
                    self.read([wrong], provenance="readonly_snapshot")
                forged = dict(historical, action=historical["action"] + " / altered")
                with self.assertRaisesRegex(AdvisorAdapterError, "event_record_invalid"):
                    self.read([forged], provenance="readonly_snapshot")
                resolved = self.row(69, code, "resolved")
                resolved["action"] = historical["action"]
                with self.assertRaisesRegex(AdvisorAdapterError, "event_record_invalid"):
                    self.read([resolved], provenance="readonly_snapshot")

    def test_event_selection_and_provenance_are_explicit(self) -> None:
        with patch.object(adapter, "inspect", return_value=[self.row(1, "ci_failed")]):
            with self.assertRaisesRegex(AdvisorAdapterError, "event_not_found"):
                read_events(self.directory, provenance="readonly_snapshot", event_id=999)
        with self.assertRaisesRegex(AdvisorAdapterError, "event_provenance_invalid"):
            read_events(self.directory, provenance="production")

    @unittest.skipUnless(os.name == "posix", "state_store uses POSIX ownership checks")
    def test_real_state_store_projection_preserves_recovery_and_repeats(self) -> None:
        code = "provider_rate_limited"
        current = [{"code": code, "fingerprint": "ops:" + code}]
        persist(self.directory, current, lambda: [], observed=NOW)
        persist(self.directory, [], lambda: [], observed=NOW.replace(second=1))
        persist(self.directory, current, lambda: [], observed=NOW.replace(second=2))
        database = self.directory / "incidents.sqlite3"
        before = database.read_bytes()

        adapted = read_events(
            self.directory,
            provenance="readonly_snapshot",
            max_items=10,
        )

        self.assertEqual(database.read_bytes(), before)
        self.assertEqual(len(adapted), 3)

        self.assertEqual(adapted[0]["event"]["repeat_count"], 1)
        self.assertFalse(adapted[0]["event"]["previous_similar"])
        self.assertEqual(adapted[0]["analysis"]["decision"], "RULES_ONLY")
        self.assertEqual(adapted[1]["phase"], "resolved")
        self.assertEqual(adapted[1]["event"]["repeat_count"], 0)
        self.assertFalse(adapted[1]["event"]["previous_similar"])
        self.assertEqual(adapted[1]["analysis"]["decision"], "RULES_ONLY")
        self.assertEqual(adapted[2]["event"]["repeat_count"], 1)
        self.assertEqual(adapted[2]["analysis"]["decision"], "RULES_ONLY")


if __name__ == "__main__":
    unittest.main()
