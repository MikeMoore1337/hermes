"""Offline YFC opportunity review using the existing Hermes SEO adapters.

The input is a bounded, operator-prepared export. Search queries and rejected values
never leave the process. The output has no publishing or write capabilities.
"""

from __future__ import annotations

import re
from collections.abc import Set
from datetime import date, timedelta
from typing import Any
from urllib.parse import urlsplit

from marketing.gsc_analytics import GscEvidenceError, normalize_analytics
from marketing.seo_research import INTENTS, SeoResearchDenied, _day, build_packet, normalize_observations

INPUT_SCHEMA = "hermes-yfc-growth-review-input-v1"
OUTPUT_SCHEMA = "hermes-yfc-growth-review-v1"
ORIGIN = "https://your-fitness-coach.ru"
PATH = re.compile(r"/(?:[a-z0-9]+(?:-[a-z0-9]+)*(?:/[a-z0-9]+(?:-[a-z0-9]+)*)*)?")
PRIVATE_PREFIXES = {"api", "app", "auth", "login", "register", "invite", "share", "shares", "foods"}
FUNNEL_SOURCES = {"yandex_metrica", "yfc_aggregate"}
OUTCOMES = {
    "calculator_result", "calculator_saved", "public_program_saved",
    "exercise_added_from_public_page", "first_workout_started",
}
WINDOW_DAYS = 28
MIN_FUNNEL_COHORT = 30
MIN_SEARCH_IMPRESSIONS = 100
SEARCH_PROVIDERS = {"google_search_console", "yandex_webmaster"}

# Only these released YFC assets have reviewed, deterministic editorial templates.
DRAFT_ASSETS = {
    "/programs/full-body-3-days": {
        "telegram": "Собираете план на три дня? Откройте готовую программу, посмотрите упражнения по дням и решите, подходит ли она вам. Программу можно добавить в свой аккаунт.",
        "vk": "Программа тренировок на три дня. На странице можно сверить упражнения и дни, а после входа — добавить программу в свой список.",
        "dzen": "Как устроена программа на три тренировочных дня. Откройте план и сравните упражнения по дням. Добавление в аккаунт доступно после просмотра программы.",
        "short_video": "Кадр 1 — заголовок программы. Кадр 2 — переключение между днями и просмотр упражнений. Кадр 3 — кнопка добавления программы в свой аккаунт.",
        "fitness_community": "Материал для обсуждения с модератором. Покажите открытый план на три тренировочных дня и предложите участникам сравнить его со своим расписанием.",
    },
    "/calculators/1rm": {
        "telegram": "Если тренировка задаёт нагрузку в процентах, калькулятор 1ПМ даёт ориентир по весу и числу повторений из одного подхода.",
        "vk": "Калькулятор 1ПМ. Введите вес и число повторений. Оценку можно использовать как ориентир при чтении программы с процентами нагрузки.",
        "dzen": "Как читать оценку 1ПМ. Калькулятор использует введённые вес и число повторений. Результат пригоден как ориентир для программы с процентами нагрузки.",
        "short_video": "Кадр 1 — веса в процентах в тренировочном плане. Кадр 2 — поля веса и повторений на калькуляторе. Кадр 3 — подпись «Расчётная оценка».",
        "fitness_community": "Материал для обсуждения с модератором. Предложите показать оценочный калькулятор в разговоре о программах с процентами нагрузки.",
    },
}


def _record(value: object, required: set[str], optional: Set[str] = frozenset()) -> dict[str, Any]:
    if type(value) is not dict or required - value.keys() or value.keys() - required - optional:
        raise SeoResearchDenied("growth_fields_invalid")
    return value


def _path(value: object) -> str:
    if (type(value) is not str or len(value) > 160 or not PATH.fullmatch(value)
            or value.split("/")[1] in PRIVATE_PREFIXES):
        raise SeoResearchDenied("growth_path_invalid")
    return value


def _scope(record: dict[str, Any], as_of: date) -> dict[str, str]:
    start, end, observed = (_day(record[key]) for key in ("period_start", "period_end", "observed_at"))
    if not start <= end <= observed <= as_of:
        raise SeoResearchDenied("growth_period_invalid")
    return {"period_start": str(start), "period_end": str(end), "observed_at": str(observed)}


def _inventory(data: object, as_of: date) -> tuple[str, dict[str, dict[str, Any]]]:
    inventory = _record(data, {"observed_at", "pages"})
    checked = _day(inventory["observed_at"])
    if not checked <= as_of or type(inventory["pages"]) is not list or not 1 <= len(inventory["pages"]) <= 80:
        raise SeoResearchDenied("growth_inventory_invalid")
    pages = {}
    for value in inventory["pages"]:
        page = _record(value, {"path", "intent", "status", "canonical", "in_sitemap", "indexable",
                               "reachable_from_home"}, {"coverage"})
        path = _path(page["path"])
        if (path in pages or type(page["intent"]) is not str or page["intent"] not in INTENTS
                or type(page["status"]) is not int or not 100 <= page["status"] <= 599
                or type(page["in_sitemap"]) is not bool
                or (page["canonical"] is not None
                    and (type(page["canonical"]) is not str or len(page["canonical"]) > 300))
                or any(page[key] is not None and type(page[key]) is not bool
                       for key in ("indexable", "reachable_from_home"))):
            raise SeoResearchDenied("growth_inventory_row_invalid")
        coverage = None
        if page.get("coverage") is not None:
            checked_coverage = _record(page["coverage"], {"source", "observed_at", "status"})
            if (checked_coverage["source"] not in ("google_search_console", "yandex_webmaster")
                    or checked_coverage["status"] not in ("indexed", "excluded", "unknown")
                    or _day(checked_coverage["observed_at"]) > as_of):
                raise SeoResearchDenied("growth_coverage_invalid")
            coverage = dict(checked_coverage)
        pages[path] = {
            "intent": page["intent"], "status": page["status"], "in_sitemap": page["in_sitemap"],
            "canonical_ok": page["canonical"] == ORIGIN + path,
            "indexable": page["indexable"], "reachable_from_home": page["reachable_from_home"],
            "coverage": coverage,
        }
    return str(checked), pages


def _page_report(value: object, as_of: date, pages: dict[str, Any]) -> list[dict[str, Any]]:
    if value is None:
        return []
    try:
        report = normalize_analytics(value)
    except GscEvidenceError as exc:
        raise SeoResearchDenied(str(exc)) from None
    if report["dimensions"] != ["page"] or report["search_type"] != "web":
        raise SeoResearchDenied("growth_gsc_page_report_required")
    scope = _scope(report, as_of)
    results = []
    for row in report["rows"]:
        path = urlsplit(row["page"]).path or "/"
        if path not in pages or row["page"] != ORIGIN + path:
            continue
        results.append({
            **scope, "page": path, "source": report["source"], "provenance": report["source_kind"],
            "data_latest_date": report["data_latest_date"], "metrics": row["metrics"],
            "evidence_sha256": report["evidence_sha256"],
            "limitations": ["Search Analytics page rows may be incomplete"],
        })
    return results


def _query_evidence(value: object, as_of: date, pages: dict[str, Any]) -> list[dict[str, Any]]:
    results = []
    for row in normalize_observations(value, as_of=as_of):
        # Only an actual GSC page/query input may describe intent for a specific page.
        # Webmaster and Wordstat observations stay at the query/report level.
        path = None
        if row["source"] == "google_search_console" and row.get("page"):
            parsed = urlsplit(row["page"]).path or "/"
            if parsed in pages and row["page"] == ORIGIN + parsed:
                path = parsed
        evidence = {
            **_scope(row, as_of), "source": row["source"], "page": path,
            "provenance": row["data_quality"], "intent": row["search_intent"], "stale": row["stale"],
            "metrics": row["metrics"], "context": "query_export",
            "limitations": ["Individual query omitted", "Export provenance is operator-supplied"],
        }
        if "evidence_sha256" in row:
            evidence["evidence_sha256"] = row["evidence_sha256"]
        if row["source"] == "yandex_wordstat":
            evidence["wordstat"] = {
                "operator": row["wordstat_operator"], "region": row["wordstat_region"],
                "device": row["wordstat_device"],
            }
            evidence["limitations"].append("Historical query frequency, separate from search performance")
        results.append(evidence)
    return results


def _funnel_windows(records: object, as_of: date, pages: dict[str, Any]) -> list[dict[str, Any]]:
    if type(records) is not list or len(records) > 24:
        raise SeoResearchDenied("growth_funnel_invalid")
    output = []
    seen = set()
    for value in records:
        raw = _record(value, {"source", "page", "period_start", "period_end", "observed_at",
                              "outcome_event", "eligible", "completed"})
        path = _path(raw["page"])
        scope = _scope(raw, as_of)
        eligible, completed = raw["eligible"], raw["completed"]
        if (path not in pages or type(raw["source"]) is not str or raw["source"] not in FUNNEL_SOURCES
                or type(raw["outcome_event"]) is not str or raw["outcome_event"] not in OUTCOMES
                or type(eligible) is not int or type(completed) is not int
                or not 0 <= completed <= eligible <= 100_000_000):
            raise SeoResearchDenied("growth_funnel_row_invalid")
        identity = (raw["source"], path, raw["outcome_event"], scope["period_start"], scope["period_end"])
        if identity in seen:
            raise SeoResearchDenied("growth_funnel_duplicate")
        seen.add(identity)
        enough = eligible >= MIN_FUNNEL_COHORT
        output.append({
            **scope, "source": raw["source"], "page": path, "outcome_event": raw["outcome_event"],
            "eligible": eligible if enough else None, "completed": completed if enough else None,
            "quality": "AGGREGATE" if enough else "LOW_VOLUME",
            "limitations": ["Operator-supplied organic cohort, subject to attribution coverage"],
        })
    return output


def _opportunities(pages, checked, gsc, query, funnel, *, as_of):
    findings = []

    def add(kind, priority, path, brief, evidence):
        findings.append({"kind": kind, "priority": priority, "page": path, "brief": brief,
                         "evidence": evidence, "requires_yfc_owner_ready": True})

    if (as_of - _day(checked)).days <= WINDOW_DAYS:
        for path, facts in pages.items():
            observation = {"source": "public_http_inventory", "observed_at": checked, **facts}
            if facts["in_sitemap"] and (facts["status"] != 200 or not facts["canonical_ok"]
                                        or facts["indexable"] is False):
                add("CANONICAL_OR_INDEXABILITY", 1, path,
                    "Проверить URL в sitemap, HTTP-ответ, canonical и директивы индексации.", observation)
            elif facts["in_sitemap"] and facts["reachable_from_home"] is False:
                add("INTERNAL_LINK", 2, path,
                    "Найти естественную ссылку на страницу в серверном HTML существующего раздела.",
                    observation)
    for path, facts in pages.items():
        coverage = facts["coverage"]
        if (facts["in_sitemap"] and coverage is not None and coverage["status"] == "excluded"
                and (as_of - _day(coverage["observed_at"])).days <= WINDOW_DAYS):
            add("INDEX_COVERAGE_REVIEW", 2, path,
                "Сверить официальный статус URL и найти причину исключения в отчёте индексации.",
                coverage)
    for row in gsc:
        if (as_of - _day(row["period_end"])).days > WINDOW_DAYS:
            continue
        metrics = row["metrics"]
        impressions, position, ctr = (metrics.get(key) for key in ("impressions", "average_position", "ctr"))
        if impressions is None or impressions < MIN_SEARCH_IMPRESSIONS or position is None:
            continue
        if ctr is not None and position <= 10 and ctr < 0.02:
            add("CTR_REVIEW", 3, row["page"],
                "Сверить сниппет с содержанием и фактическими запросами. Порог используется для отбора на ручное ревью.",
                row)
        elif 8 <= position <= 30:
            add("RANKING_REVIEW", 3, row["page"],
                "Проверить полноту ответа на странице и внутренние ссылки для наблюдаемого спроса.", row)
    for row in query:
        if (row["page"] and not row["stale"] and row["provenance"] == "OWNER_ATTESTED_NOT_PROVIDER_VERIFIED"
                and row["metrics"].get("impressions", 0) >= MIN_SEARCH_IMPRESSIONS
                and row["intent"] != pages[row["page"]]["intent"]):
            add("INTENT_REVIEW", 3, row["page"],
                "Сопоставить заявленный интент запроса с назначением канонической страницы.", row)
    for row in funnel:
        if (row["quality"] == "AGGREGATE" and row["completed"] == 0
                and (as_of - _day(row["period_end"])).days <= WINDOW_DAYS):
            add("CONVERSION_REVIEW", 2, row["page"],
                "Проверить завершение действия на тестовом аккаунте и полноту регистрации события.", row)
    return sorted(findings, key=lambda row: (row["priority"], row["page"], row["kind"]))


def _compare_search(raw, review, as_of, pages):
    windows = []
    for side in ("before", "after"):
        matching = [row for row in _page_report(raw.get("search_" + side), as_of, pages)
                    if row["page"] == review["page"]]
        if len(matching) != 1:
            return {"status": "NO_DATA"}
        row = matching[0]
        if [row["period_start"], row["period_end"]] != review[side + "_period"]:
            raise SeoResearchDenied("growth_search_windows_not_comparable")
        if row["data_latest_date"] != row["period_end"] or row["observed_at"] <= row["period_end"]:
            return {"status": "COVERAGE_PENDING"}
        windows.append(row["metrics"])
    before, after = windows
    changes = {metric: round(after[metric] - before[metric], 4)
               for metric in before.keys() & after.keys()}
    return {"status": "DESCRIPTIVE", "before": before, "after": after, "difference": changes}


def _measurement(value: object, as_of: date, pages: dict[str, Any]) -> dict[str, Any]:
    if value is None:
        return {"decision": "NOT_PUBLISHED", "window_days": WINDOW_DAYS}
    raw = _record(value, {"page", "published_on", "observed_issue"}, {"before", "after", "search_before", "search_after"})
    path = _path(raw["page"])
    published = _day(raw["published_on"])
    issue = raw["observed_issue"]
    if (path not in pages or published > as_of
            or type(issue) is not str or issue not in {"none", "broken_flow", "privacy", "unsupported_claim"}):
        raise SeoResearchDenied("growth_measurement_invalid")
    before_end = published - timedelta(days=1)
    after_start = published + timedelta(days=1)
    after_end = published + timedelta(days=WINDOW_DAYS)
    before_start = published - timedelta(days=WINDOW_DAYS)
    review = {"page": path, "published_on": str(published), "window_days": WINDOW_DAYS,
              "before_period": [str(before_start), str(before_end)],
              "after_period": [str(after_start), str(after_end)],
              "limitations": ["Operator records the placement date", "Changes in rates do not establish attribution"]}
    if issue in {"privacy", "unsupported_claim"}:
        return {**review, "decision": "STOP", "reason": issue}
    if issue == "broken_flow":
        return {**review, "decision": "REFINE", "reason": issue}
    if as_of <= after_end:
        return {**review, "decision": "WAIT", "reason": "measurement_window_open"}
    if raw.get("search_before") is not None or raw.get("search_after") is not None:
        review["search_comparison"] = _compare_search(raw, review, as_of, pages)
    if raw.get("before") is None or raw.get("after") is None:
        return {**review, "decision": "STOP", "reason": "NO_DATA"}
    before = _funnel_windows([raw["before"]], as_of, pages)[0]
    after = _funnel_windows([raw["after"]], as_of, pages)[0]
    if (before["page"] != path or after["page"] != path or before["source"] != after["source"]
            or before["outcome_event"] != after["outcome_event"]
            or [before["period_start"], before["period_end"]] != review["before_period"]
            or [after["period_start"], after["period_end"]] != review["after_period"]):
        raise SeoResearchDenied("growth_measurement_windows_not_comparable")
    if min(_day(before["observed_at"]) - before_end, _day(after["observed_at"]) - after_end).days < 1:
        return {**review, "decision": "WAIT", "reason": "period_not_complete"}
    if before["quality"] != "AGGREGATE" or after["quality"] != "AGGREGATE":
        return {**review, "decision": "STOP", "reason": "LOW_VOLUME"}
    before_rate = before["completed"] / before["eligible"]
    after_rate = after["completed"] / after["eligible"]
    decision = "KEEP" if after["completed"] > 0 and after_rate >= before_rate else "REFINE"
    return {**review, "decision": decision, "source": before["source"], "outcome_event": before["outcome_event"],
            "before": before, "after": after, "rate_difference": round(after_rate - before_rate, 4),
            "reason": "descriptive_as_observed"}


def _expansion_candidate(value: object, as_of: date) -> dict[str, Any] | None:
    if value is None:
        return None
    packet = build_packet(value)
    gap = value["site_gap"]
    if (packet["as_of"] != str(as_of) or packet["theme"] != "market_research"
            or (gap is not None and gap.get("site") not in {ORIGIN, ORIGIN + "/"})):
        raise SeoResearchDenied("growth_expansion_scope_invalid")
    if packet["status"] != "READY_FOR_REVIEW":
        return {"status": "UNPROVEN", "reasons": packet["reasons"]}
    active = [row for row in packet["observations"] if not row["stale"]
              and row["data_quality"] == "OWNER_ATTESTED_NOT_PROVIDER_VERIFIED"]
    if not any(row["source"] in SEARCH_PROVIDERS
               and row["metrics"].get("impressions", 0) >= MIN_SEARCH_IMPRESSIONS for row in active):
        return {"status": "UNPROVEN", "reasons": ["INSUFFICIENT_ATTESTED_SEARCH"]}
    return {"status": "REVIEW", "scope": "one_existing_h12_cluster", "source": "hermes_h12",
            "limits": ["Offline site-gap heuristic", "Wave 2 expansion remains DEFER"]}


def _query_source_status(rows, source):
    statuses = {row["provenance"] for row in rows if row["source"] == source}
    if not statuses:
        return "NO_DATA"
    if statuses == {"SYNTHETIC_TEST_ONLY"}:
        return "SYNTHETIC_ONLY"
    return "OPERATOR_EXPORT"


def build_growth_review(payload: object) -> dict[str, Any]:
    data = _record(payload, {"schema", "as_of", "inventory"},
                   {"gsc_page_snapshot", "observations", "funnel", "draft_asset", "measurement", "expansion_evidence"})
    if data["schema"] != INPUT_SCHEMA:
        raise SeoResearchDenied("growth_schema_invalid")
    as_of = _day(data["as_of"])
    checked, pages = _inventory(data["inventory"], as_of)
    page_evidence = _page_report(data.get("gsc_page_snapshot"), as_of, pages)
    query_evidence = _query_evidence(data.get("observations", []), as_of, pages)
    funnel = _funnel_windows(data.get("funnel", []), as_of, pages)
    opportunities = _opportunities(pages, checked, page_evidence, query_evidence, funnel, as_of=as_of)
    asset = data.get("draft_asset")
    drafts = {}
    if asset is not None:
        path = _path(asset)
        facts = pages.get(path)
        if (path not in DRAFT_ASSETS or facts is None or facts["status"] != 200
                or not facts["canonical_ok"] or not facts["in_sitemap"] or facts["indexable"] is not True
                or (as_of - _day(checked)).days > WINDOW_DAYS):
            raise SeoResearchDenied("growth_draft_asset_unverified")
        drafts = {channel: {"body": text, "canonical_url": ORIGIN + path, "status": "DRAFT",
                            "requires_yfc_owner_ready": True}
                  for channel, text in DRAFT_ASSETS[path].items()}
    review = _measurement(data.get("measurement"), as_of, pages)
    has_1rm_signal = any(row["page"] == "/calculators/1rm" and row["metrics"].get("clicks", 0) > 0
                         and (as_of - _day(row["period_end"])).days <= WINDOW_DAYS for row in page_evidence)
    return {
        "schema": OUTPUT_SCHEMA, "status": "REVIEW", "as_of": str(as_of),
        "sources": {
            "public_http_inventory": {"observed_at": checked, "pages": len(pages)},
            "gsc": "OBSERVED" if page_evidence else "NO_DATA",
            "yandex_webmaster": _query_source_status(query_evidence, "yandex_webmaster"),
            "wordstat": _query_source_status(query_evidence, "yandex_wordstat"),
            "organic_funnel": "OBSERVED" if any(r["quality"] == "AGGREGATE" for r in funnel) else "NO_DATA",
        },
        "page_search_evidence": page_evidence, "query_context": query_evidence, "funnel": funnel,
        "opportunities": opportunities, "drafts": drafts, "measurement": review,
        "wave_2": {"existing_1rm": "PILOT_GO" if has_1rm_signal else "NO_DATA", "expansion": "DEFER",
                   "expansion_evidence": _expansion_candidate(data.get("expansion_evidence"), as_of)},
        "requires_yfc_owner_ready": True, "publication_allowed": False, "yfc_write_allowed": False,
        "outbound_messages_allowed": False,
    }
