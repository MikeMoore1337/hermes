"""Bounded comparison of deterministic Ops Watch rules and Advisor output."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .incident_advisor import (
    SCENARIOS,
    PRIORITY_RANK,
    _priority_for,
    _status_for,
    mock_result,
    prepare_context,
    validate_result,
)
from .incident_preview import ACTIONS


def rules_assessment(context: Mapping[str, Any]) -> dict[str, Any]:
    """Return only what the existing factual rules can establish."""
    incident = context.get("incident")
    if not isinstance(incident, dict):
        raise ValueError("comparison_context_invalid")
    status = _status_for(incident)
    priority = _priority_for(incident, status)
    codes = incident["technical_metadata"].get("active_codes", [])
    recommendation = "Сверить последний безопасный сигнал состояния с источником события."
    if codes:
        recommendation = " ".join(ACTIONS[code] for code in codes if code in ACTIONS)
    return {
        "status": status,
        "priority": priority,
        "recommendation": recommendation,
        "known_codes": list(codes),
        "root_cause": "NOT_ESTABLISHED_BY_RULES",
        "source": "ops_watch_rules",
    }


def compare_result(
    context: Mapping[str, Any], *, advisor_result: Mapping[str, Any] | None = None,
    execution: str = "NOT_RUN",
) -> dict[str, Any]:
    """Compare one case without treating a mock response as live AI evidence."""
    rules = rules_assessment(context)
    if advisor_result is None:
        ai = {
            "execution": "NOT_RUN",
            "status": "NOT_RUN",
            "priority": "NOT_RUN",
            "root_cause": "NOT_RUN",
        }
        difference = "NOT_RUN"
        use_ai = "NOT_RUN"
    else:
        result = validate_result(advisor_result, context)
        ai = {
            "execution": execution,
            "status": result["status"],
            "priority": result["priority"],
            "root_cause": "UNVERIFIED_LANGUAGE_OUTPUT",
        }
        difference = {
            "status_match": result["status"] == rules["status"],
            "priority_not_overstated": (
                PRIORITY_RANK[result["priority"]]
                <= PRIORITY_RANK[rules["priority"]]
            ),
            "recommendation_difference": result["recommendation"] != rules["recommendation"],
        }
        use_ai = "NOT_PROVEN" if execution == "MOCK_ONLY" else "MANUAL_REVIEW"
    return {
        "rules": rules,
        "ai": ai,
        "difference": difference,
        "worth_using_ai": use_ai,
    }


def compare_scenarios(*, include_mock: bool = False) -> list[dict[str, Any]]:
    """Use one fixed set for rules and Advisor; live providers are never called."""
    rows: list[dict[str, Any]] = []
    for name, event in SCENARIOS.items():
        if name in {"invalid_input", "prompt_injection", "contradictory_state"}:
            continue
        context = prepare_context(event)
        mock = mock_result(context) if include_mock else None
        rows.append({
            "scenario": name,
            "input_provenance": event["technical_metadata"]["environment"],
            **compare_result(
                context,
                advisor_result=mock,
                execution="MOCK_ONLY" if include_mock else "NOT_RUN",
            ),
        })
    return rows


def compare_opening(episode: dict, run: dict, *, synthetic: bool) -> dict:
    """Compare an existing H-01 reply against the rule for its exact opening.

    Return only comparisons. The event, prompts, checks and answer stay local.
    """
    from .advisor_adapter import ADVISOR_CODES, _adapt, _timestamp

    opening = episode["opening"]
    opened = _timestamp(episode["opened_at"])
    code = episode["code"]
    if (type(opening) is not int or opening <= 0 or code not in ADVISOR_CODES
            or episode.get("reserved") is not True or episode["analysis"] != "pass"
            or type(run.get("event_id")) is not int or run["event_id"] != opening
            or run.get("status") != "PASS" or run.get("quality") != "PASS"
            or type(run.get("calls_today")) is not int or run["calls_today"] != 1
            or type(run.get("result")) is not dict):
        raise ValueError("unconfirmed_opening")
    item = _adapt(dict(id=opening, created_at=opened, code=code, phase="new"), repeat_count=1,
                  provenance="synthetic" if synthetic else "anonymized_copy")
    context = prepare_context(item["event"])
    comparison = compare_result(context, advisor_result=run["result"],
                                execution="MOCK_ONLY" if synthetic else "LIVE_OBSERVED")
    # A generic subset of matching evidence alone could describe another opening.
    required = {fact for fact in context["evidence_catalog"]
                if fact.startswith(("Время обнаружения:", "Метаданные active_codes:"))}
    if len(required) != 2 or not required.issubset(run["result"]["evidence"]):
        raise ValueError("unbound_advice")
    return comparison["difference"]
