"""Rules-vs-Advisor comparison never claims live LLM value."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
import subprocess
import sys
import unittest

from agent_budget.pilot import RESULT_SCHEMA
from agent_budget.quality_report import summarize
from control_center.diagnostic_history import history
from ops_watch.advisor_adapter import _adapt
from ops_watch.advisor_outcomes import summarize_outcomes

from ops_watch.advisor_comparison import compare_result, compare_scenarios
from ops_watch.incident_advisor import SCENARIOS, mock_result, prepare_context


class AdvisorComparisonTests(unittest.TestCase):
    def test_not_run_is_explicit(self) -> None:
        context = prepare_context(SCENARIOS["provider_http_429"])
        result = compare_result(context)
        self.assertEqual(result["ai"]["execution"], "NOT_RUN")
        self.assertEqual(result["difference"], "NOT_RUN")
        self.assertEqual(result["worth_using_ai"], "NOT_RUN")
        self.assertEqual(result["rules"]["root_cause"], "NOT_ESTABLISHED_BY_RULES")

    def test_mock_is_not_live_advantage(self) -> None:
        context = prepare_context(SCENARIOS["provider_http_429"])
        result = compare_result(
            context, advisor_result=mock_result(context), execution="MOCK_ONLY"
        )
        self.assertEqual(result["ai"]["execution"], "MOCK_ONLY")
        self.assertEqual(result["worth_using_ai"], "NOT_PROVEN")
        self.assertTrue(result["difference"]["status_match"])

    def test_same_bounded_cases_are_compared(self) -> None:
        rows = compare_scenarios()
        self.assertEqual(len(rows), 11)
        self.assertEqual({row["ai"]["execution"] for row in rows}, {"NOT_RUN"})
        self.assertTrue(all(row["input_provenance"] == "synthetic" for row in rows))


def sample(index=1, *, origin="mock", code="outbox_backlog", step="additional", decision="improved"):
    """All fixtures, including tests of the natural input contract, are synthetic."""
    now = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(days=index)

    def stamp(age):
        return (now - timedelta(seconds=age)).isoformat().replace("+00:00", "Z")

    # Use the actual #1132 projection and the H-01 envelope, without a model or DB.
    ops = dict(observed_at=stamp(0), more=False, active=[], events=[
        dict(id=index, code=code, phase="new", at=stamp(300), ack=stamp(290)),
        dict(id=index + 100, code=code, phase="resolved", at=stamp(50), ack=None),
    ])
    episode, = history(dict(ops=ops, reservations={str(index): "pass"}), now)["ops"]["episodes"]
    item = _adapt(dict(id=index, created_at=stamp(300), code=code, phase="new"), repeat_count=1,
                  provenance="anonymized_copy" if origin == "natural" else "synthetic")
    run = dict(event_id=index, observed_at=stamp(200), calls_today=1, status="PASS", quality="PASS",
               result=mock_result(prepare_context(item["event"])))
    review = dict(opening=index, advice_at=stamp(200), verified_at=stamp(30),
                  basis="independent_check", step=step, decision=decision)
    return dict(origin=origin, episode=episode, run=run, review=review)


def mock_group(*rows):
    return summarize_outcomes(list(rows))["groups"]["mock"]


class AdvisorOutcomeTests(unittest.TestCase):
    def test_outcome_depends_on_independent_check_not_wording_or_recovery(self):
        rows = [sample(1, code="drain_failures", step="same", decision="unchanged"),
                sample(2), sample(3, code="worker_unhealthy", step="wrong_cause", decision="unknown"),
                sample(4, code="outbox_oldest", decision="unchanged"), sample(5, decision="unknown"),
                sample(6), sample(7)]
        del rows[-1]["review"]
        rows[-2]["review"]["basis"] = "recovered"
        group = mock_group(*rows)
        self.assertEqual(group["compared"], 7)
        self.assertEqual((group["different_wording"], group["recorded_recoveries"],
                          group["acknowledged"], group["assessed"]), (7, 7, 7, 4))
        self.assertEqual(group["outcomes"], dict(useful_change=1, repeat=1, no_change=1, misleading=1))
        self.assertEqual(group["excluded"], dict(unverified_outcome=2, missing_review=1))

    def test_skipped_failed_no_dispatch_evidence_and_unlinked_are_distinct(self):
        rows = [sample(i) for i in range(1, 8)]
        for row, value in zip(rows, ("skipped", "failed", "reserved", "unknown", "pass")):
            row["episode"].update(analysis=value, reserved=value in ("failed", "reserved", "pass") or None)
            del row["run"], row["review"]
        rows[5]["episode"]["opening"] = None
        rows[6]["episode"]["code"] = "ci_failed"
        group = mock_group(*rows)
        self.assertEqual(group["excluded"], dict(skipped=1, failed=1, dispatch_unknown=1,
                                                missing_confirmation=1, missing_reply=1, rules_only=1))
        self.assertEqual((group["assessed"], group["unlinked_records"], group["attempts_or_reservations"]),
                         (0, 1, 3))

    def test_reopening_counts_once_and_conflict_is_independent_of_order(self):
        one, two = sample(), sample(2)
        self.assertEqual(mock_group(one, one, two)["assessed"], 2)
        rows = [one, two, one, sample(2, decision="worse")]
        group = mock_group(*rows)
        self.assertEqual(group, mock_group(*reversed(rows)))
        self.assertEqual((group["unique_episodes"], group["duplicate_rows"], group["assessed"]), (2, 2, 1))
        self.assertEqual(group["excluded"], {"conflicting_copies": 1})

    def test_mismatched_openings_answers_and_times_not_assessed(self):
        rows = [sample(i) for i in range(1, 11)]
        rows[0]["run"]["event_id"] = 2
        rows[1]["run"]["result"] = sample(10)["run"]["result"]
        rows[2]["run"]["result"]["evidence"] = ["Источник: ops_watch"]
        rows[3]["run"]["observed_at"] = rows[3]["review"]["verified_at"]
        rows[4]["episode"]["reserved"] = None
        rows[5]["review"]["verified_at"] = rows[5]["episode"]["opened_at"]
        rows[6]["review"]["opening"] = 8
        rows[7]["review"]["advice_at"] = rows[7]["episode"]["opened_at"]
        rows[8]["run"]["quality"] = "FAIL"
        rows[9]["run"]["calls_today"] = True
        group = mock_group(*rows)
        self.assertEqual(group["assessed"], 0)
        self.assertEqual(group["excluded"], dict(unverified_reply=6, unverified_outcome=3, invalid_timeline=1))

    def test_reported_zero_partial_and_unknown_costs_compatible_with_quality_report(self):
        row = sample()
        row["metrics"] = dict(provider_cost_usd=0.0, provider_neurons=None, provider_response_seconds=0.8)
        pilot = dict(schema=RESULT_SCHEMA, case="ops:provider_http_429", task="ops",
                     model_execution="MOCK_ONLY", status="PASS", model_calls=1, metrics=row["metrics"])
        self.assertEqual(summarize([pilot])["llm_better_than_rules"],
                         summarize_outcomes([row])["llm_better_than_rules"])
        self.assertEqual(mock_group(row, row)["metrics"]["provider_cost_usd"]["total"], "0.0")
        two = sample(2)
        two["metrics"] = dict(provider_cost_usd="NOT_VERIFIED", provider_response_seconds=0.1)
        result = mock_group(row, two)["metrics"]
        self.assertEqual(result["provider_cost_usd"], dict(reported=1, reported_sum="0.0", total=None))
        self.assertEqual(result["provider_neurons"], dict(reported=0, reported_sum=None, total=None))
        self.assertEqual(result["provider_response_seconds"]["total"], "0.9")
        for value in (True, -1, float("inf"), "0"):
            with self.assertRaises(ValueError):
                mock_group(dict(row, metrics=dict(provider_cost_usd=value)))

    def test_no_natural_observations_and_mock_success_never_change_scope(self):
        for rows in ([], [sample(i) for i in range(1, 16)] + [sample(origin="example", decision="worse")]):
            report = summarize_outcomes(rows)
            self.assertEqual(report["groups"]["natural"]["records"], 0)
            self.assertFalse(report["sufficient_for_review"])
            self.assertEqual(report["recommendation"], "KEEP_CURRENT_LIMITS")
            self.assertEqual(report["llm_better_than_rules"], "NOT_PROVEN")
            self.assertFalse(report["actions_enabled"])

    def test_review_thresholds_and_precedence_using_synthetic_envelopes(self):
        def natural(i, code="outbox_oldest", decision="unchanged"):
            return sample(i, origin="natural", code=code, decision=decision)

        rows = [natural(i) for i in range(1, 11)]
        self.assertFalse(summarize_outcomes(rows)["sufficient_for_review"])
        rows[0] = natural(1, "worker_unhealthy")
        self.assertFalse(summarize_outcomes(rows[:-1])["sufficient_for_review"])
        self.assertEqual(summarize_outcomes(rows)["recommendation"], "REVIEW_SCOPE")
        rows += [natural(i, decision="unknown") for i in range(11, 14)]
        self.assertTrue(summarize_outcomes(rows[:-1])["sufficient_for_review"])
        self.assertFalse(summarize_outcomes(rows)["sufficient_for_review"])
        report = summarize_outcomes(rows + [natural(14, decision="worse")])
        self.assertEqual(report["recommendation"], "REVIEW_ERRORS")
        self.assertFalse(report["source_verified_by_report"])
        self.assertFalse(report["causal_effect_established"])
        self.assertEqual(report["llm_better_than_rules"], "NOT_PROVEN")

    def test_cli_returns_only_aggregates_and_bounded_sanitized_errors(self):
        def command(payload):
            return subprocess.run([sys.executable, "-m", "scripts.ops_incident_advisor", "--outcomes-stdin"],
                                  input=payload, capture_output=True, check=False, timeout=15)

        rows = [sample(37)]
        response = command(json.dumps(rows).encode())
        self.assertEqual(response.returncode, 0, response.stderr)
        self.assertEqual(json.loads(response.stdout), summarize_outcomes(rows))
        for marker in (b"outbox_backlog", b"event_id", b"2026-", b"evidence", b"probable_cause"):
            self.assertNotIn(marker, response.stdout)
        for payload in (b"PRIVATE", b" " * 262145, b'[{"origin":"PRIVATE","origin":"mock"}]',
                        b'[{"origin":"mock","episode":{},"metrics":{"provider_neurons":NaN}}]',
                        json.dumps(rows * 101).encode()):
            bad = command(payload)
            self.assertEqual(bad.returncode, 2)
            self.assertEqual(json.loads(bad.stdout), dict(status="REJECTED", reason="invalid_outcomes"))
            self.assertEqual(bad.stderr, b"")


if __name__ == "__main__":
    unittest.main()
