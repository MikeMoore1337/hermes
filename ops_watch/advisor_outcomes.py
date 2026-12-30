"""Offline evaluation of existing, anonymized Ops Watch episodes. Never calls H-01."""
from collections import Counter
from datetime import datetime
from decimal import Decimal
import json
import math

from .advisor_adapter import ADVISOR_CODES, CODE_MAPPING, _timestamp
from .advisor_comparison import compare_opening

ORIGINS = ("example", "mock", "natural")
METRICS = ("provider_response_seconds", "provider_neurons", "provider_cost_usd")
LIMIT = 100
MIN_EVALUATED = 10
MIN_CODES = 2


def _time(value):
    return datetime.fromisoformat(_timestamp(value))


def _outcome(row):
    """Classify a review of one bound reply, never the text difference itself."""
    review = row.get("review")
    if review is None:
        return "missing_review"
    run = row["run"]
    if (type(review) is not dict or set(review) != {
            "opening", "advice_at", "verified_at", "basis", "step", "decision"}
            or type(review["opening"]) is not int or review["opening"] != run["event_id"]
            or _time(review["advice_at"]) != _time(run["observed_at"])
            or _time(review["verified_at"]) < _time(review["advice_at"])
            or review["basis"] != "independent_check"):
        return "unverified_outcome"
    step, decision = review["step"], review["decision"]
    if step not in ("same", "additional", "wrong_cause", "unknown") or decision not in (
            "improved", "unchanged", "worse", "unknown"):
        raise ValueError("invalid_review")
    if step == "wrong_cause" or decision == "worse":
        return "misleading"
    if step == "same" and decision == "unchanged":
        return "repeat"
    if step == "additional":
        if decision == "improved":
            return "useful_change"
        if decision == "unchanged":
            return "no_change"
    return "unverified_outcome"


def _metrics(records):
    result = {}
    for key in METRICS:
        values = []
        for row in records:
            value = row.get("metrics", {}).get(key)
            if value is not None and value not in ("UNKNOWN", "NOT_REPORTED", "NOT_VERIFIED"):
                if type(value) not in (int, float) or not 0 <= value < 10**18 or not math.isfinite(value):
                    raise ValueError("invalid_metric")
                values.append(Decimal(str(value)))
        # Never publish a partial sum as the cost of the entire sample.
        reported_sum = str(sum(sorted(values))) if values else None
        result[key] = dict(reported=len(values), reported_sum=reported_sum,
                           total=reported_sum if len(values) == len(records) else None)
    return result


def _group(rows):
    by_opening, conflicts = {}, set()
    duplicates = missing = 0
    for row in rows:
        episode = row["episode"]
        opening = episode.get("opening")
        if opening is None:
            missing += 1
            continue
        if type(opening) is not int or not 1 <= opening < 2**63:
            raise ValueError("invalid_opening")
        if opening in by_opening:
            duplicates += 1
            if json.dumps(row, sort_keys=True) != json.dumps(by_opening[opening], sort_keys=True):
                conflicts.add(opening)
        else:
            by_opening[opening] = row

    excluded, counts, codes = Counter(), Counter(), set()
    recovered = acknowledged = compared = different = 0
    attempts = []
    for opening, row in sorted(by_opening.items()):
        episode = row["episode"]
        if opening in conflicts:
            excluded["conflicting_copies"] += 1
            continue
        if episode["code"] not in CODE_MAPPING:
            raise ValueError("invalid_episode")
        if episode["code"] not in ADVISOR_CODES:
            excluded["rules_only"] += 1
            continue
        if episode.get("opened_at") is None:
            excluded["missing_opening_time"] += 1
            continue
        start = _time(episode["opened_at"])
        end = _time(episode["recovered_at"]) if episode.get("recovered_at") else None
        ack = _time(episode["acknowledged_at"]) if episode.get("acknowledged_at") else None
        if (end is not None and end < start) or (ack is not None and ack < start):
            excluded["invalid_timeline"] += 1
            continue
        recovered += end is not None
        acknowledged += ack is not None
        analysis = episode["analysis"]
        if analysis in ("pass", "failed", "reserved"):
            attempts.append(row)
        if analysis != "pass":
            reason = {"skipped": "skipped", "reserved": "dispatch_unknown", "failed": "failed",
                      "unknown": "missing_confirmation"}[analysis]
            excluded[reason] += 1
            continue
        run = row.get("run")
        if run is None:
            excluded["missing_reply"] += 1
            continue
        if type(run) is not dict or not run.get("observed_at"):
            excluded["unverified_reply"] += 1
            continue
        when = _time(run["observed_at"])
        if when < start or (end is not None and when > end):
            excluded["invalid_timeline"] += 1
            continue
        try:
            diff = compare_opening(episode, run, synthetic=row["origin"] != "natural")
        except (ValueError, KeyError, TypeError):
            excluded["unverified_reply"] += 1
            continue
        compared += 1
        different += diff["recommendation_difference"]
        outcome = _outcome(row)
        if outcome in ("missing_review", "unverified_outcome"):
            excluded[outcome] += 1
        else:
            codes.add(episode["code"])
            counts[outcome] += 1
    return dict(records=len(rows), unique_episodes=len(by_opening), duplicate_rows=duplicates,
                unlinked_records=missing, recorded_recoveries=recovered, acknowledged=acknowledged,
                compared=compared, assessed=sum(counts.values()),
                assessed_codes=len(codes), different_wording=different,
                outcomes={key: counts[key] for key in ("useful_change", "repeat", "no_change", "misleading")},
                excluded=dict(sorted(excluded.items())), attempts_or_reservations=len(attempts),
                metrics=_metrics(attempts))


def summarize_outcomes(records):
    """One local journal per origin. Source labels are supplied, not authenticated."""
    if type(records) is not list or len(records) > LIMIT:
        raise ValueError("invalid_batch")
    groups = {origin: [] for origin in ORIGINS}
    for row in records:
        if (type(row) is not dict or set(row) - {"origin", "episode", "run", "review", "metrics"}
                or row.get("origin") not in ORIGINS or type(row.get("episode")) is not dict
                or type(row.get("metrics", {})) is not dict or set(row.get("metrics", {})) - set(METRICS)):
            raise ValueError("invalid_record")
        groups[row["origin"]].append(row)
    results = {key: _group(rows) for key, rows in groups.items()}
    natural = results["natural"]
    enough = (natural["assessed"] >= MIN_EVALUATED and natural["assessed_codes"] >= MIN_CODES
              and natural["assessed"] * 5 >= 4 * (natural["unique_episodes"] + natural["unlinked_records"])
              and not natural["excluded"].get("conflicting_copies"))
    outcomes = natural["outcomes"]
    decision = "KEEP_CURRENT_LIMITS"
    if outcomes["misleading"]:
        decision = "REVIEW_ERRORS"
    elif enough and not outcomes["useful_change"]:
        decision = "REVIEW_SCOPE"
    return dict(schema="hermes-h01-decision-review-v1", groups=results,
                minimum_assessed=MIN_EVALUATED, minimum_codes=MIN_CODES, minimum_coverage_percent=80,
                sufficient_for_review=enough, recommendation=decision,
                llm_better_than_rules="NOT_PROVEN", source_verified_by_report=False,
                causal_effect_established=False, actions_enabled=False)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate_field")
    return result


def _reject_constant(_):
    raise ValueError("nonfinite")


def report_stdin(stream):
    """Bounded stdin only, no paths and no echo of invalid input."""
    try:
        raw = stream.read(262145)
        if len(raw) > 262144:
            raise ValueError("too_large")
        rows = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_reject_constant)
        report = summarize_outcomes(rows)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        print('{"status":"REJECTED","reason":"invalid_outcomes"}')
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0
