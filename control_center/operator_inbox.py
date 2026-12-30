"""Hermes #468 owner-only operator inbox: bounded read-only projection.

Existing systemd and scheduler status are read from their already-approved
snapshots. Optional owner diagnostics use only reduced local snapshots.
Missing evidence becomes NOT_AVAILABLE, never a fabricated green status.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from control_center import diagnostics
from control_center.snapshot import PROBE_REASONS, UNITS, DEFAULT_OUTPUT
from control_center.brc_snapshot import DEFAULT_OUTPUT as BRC_OUTPUT
from control_center.infrastructure import ROOT as INFRA_ROOT
from control_center.github_observe_view import (
    FeedRefused, validate as validate_github_feed, fresh as github_feed_fresh,
)
from control_center.github_projects_view import (
    ProjectFeedRefused, validate as validate_public_feed, fresh as public_feed_fresh,
)
from control_center.engineering_view import (
    EngineeringViewRefused, validate as validate_engineering_feed,
    fresh as engineering_feed_fresh,
)

MAX_SNAPSHOT_BYTES = 131072
MAX_EVENTS = 24
MAX_AGE_SECONDS = 180
FUTURE_SKEW_SECONDS = 120
ALLOWED_STATES = {"active", "inactive", "failed", "unknown", "blocked", "unexpected_active"}
LABELS = {key: (label, kind) for key, label, _unit, kind in UNITS}
SCHEMA = 1

class InboxUnavailable(ValueError):
    pass


def _utc(value):
    if not isinstance(value, str) or len(value) > 40:
        raise InboxUnavailable("invalid_timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("timezone_required")
        return parsed.astimezone(dt.timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise InboxUnavailable("invalid_timestamp") from exc


def load_overview(path: Path) -> dict:
    """Use a fixed, already-configured snapshot path, never caller input."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_SNAPSHOT_BYTES:
            raise InboxUnavailable("overview_unavailable")
        raw = path.read_bytes()
        if not raw or len(raw) > MAX_SNAPSHOT_BYTES:
            raise InboxUnavailable("overview_unavailable")
        value = json.loads(raw)
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError) as exc:
        raise InboxUnavailable("overview_unavailable") from exc
    if not isinstance(value, dict) or value.get("schema") != SCHEMA or value.get("mode") != "read_only":
        raise InboxUnavailable("overview_invalid")
    _utc(value.get("generated_at"))
    if not isinstance(value.get("services"), list) or len(value["services"]) > len(UNITS):
        raise InboxUnavailable("overview_invalid")
    return value


def _event(source, key, *, category, severity, status, observed, hint, evidence):
    return {
        "source": source, "event_id": f"{source}:{key}", "status": status,
        "severity": severity, "category": category, "observed_at": observed,
        "last_verified_at": observed, "action_hint": hint,
        "evidence_link": evidence, "scope": "owner_read_only",
    }



# Labels are fixed in source. GitHub never supplies UI text or an action.
_GITHUB_CANDIDATES = {
    "REVIEW_ISSUE": ("Новая задача GitHub", "Задача", "issues"),
    "REVIEW_FOLLOWUP": ("Новое обсуждение GitHub", "Обсуждение", "issues"),
    "REVIEW_PR": ("Обновление PR GitHub", "PR", "pull"),
    "REVIEW_CI_FAILURE": ("Сбой CI GitHub", "Проверка CI", "actions/runs"),
    "REVIEW_CI_UNCERTAIN": ("Результат CI не подтверждён", "Проверка CI", "actions/runs"),
}


_OBSERVE_CHANNELS = {
    "issues": "задачи", "issue_comment": "комментарии", "workflow_run": "наблюдение за CI",
    "pull_request_target": "PR (прежний канал)", "pull_request": "PR",
}


def _add_github_observations(overview, now, coverage, events):
    source = "github_observe"
    if not isinstance(overview, dict):
        return
    raw = overview.get("github_observe_feed")
    if raw is None:
        return
    try:
        value = validate_github_feed(raw)
    except (FeedRefused, AttributeError, TypeError, ValueError, OverflowError):
        coverage[source]["status"] = "PARTIAL"
        coverage[source]["details"] = "Недопустимый снимок GitHub; записи скрыты"
        return
    captured = value["observed_at"]
    if not github_feed_fresh(value, now=now):
        coverage[source]["status"] = "STALE"
        coverage[source]["details"] = "Проверка GitHub давно не подтверждена"
        events.append({
            **_event(source, "stale", category="needs_review", severity="warning",
                     status="needs_review", observed=captured,
                     hint="Проверить доступность наблюдателя и существующего QA Advisor.",
                     evidence=None),
            "title": "Наблюдения GitHub устарели",
            "detail": "Старый снимок не доказывает наличие новых или отсутствие ошибок.",
        })
        return value
    coverage[source]["status"] = "PARTIAL"
    coverage[source]["details"] = (
        "Только последние 12 запусков GitHub Actions; не полный журнал"
    )
    if "observer_failures" not in value:
        coverage[source]["details"] += ". В старом снимке нет данных об отказах наблюдателя"
    elif not value["inspected_count"]:
        coverage[source]["details"] = "Окно наблюдений пусто. Работа каналов не подтверждена"
    for channel, counts in sorted(value.get("observer_failures", {}).items()):
        label = _OBSERVE_CHANNELS[channel]
        total = sum(counts.values())
        reasons = ", ".join(f"{key} × {count}" for key, count in sorted(counts.items()))
        coverage[source]["details"] += f". Отказы ({label}) — {total}"
        events.append({
            **_event(source, f"observer:{channel}", category="needs_review", severity="warning",
                     status="needs_review", observed=captured,
                     hint="Проверить запуски GitHub Observe и доступность канала.",
                     evidence=None),
            "title": f"Сбой наблюдателя GitHub · {label}",
            "detail": f"Неудачных наблюдений в окне — {total} ({reasons}).",
        })
    for record in value["events"]:
        candidate = record["candidate"]
        label, subject_label, route = _GITHUB_CANDIDATES[candidate]
        number, run_id = record["subject_number"], record["run_id"]
        is_failure = candidate == "REVIEW_CI_FAILURE"
        events.append({
            **_event(source, f'{record["event"]}:{number}',
                     category="failure" if is_failure else "needs_review",
                     severity="critical" if is_failure else "warning",
                     status="failure" if is_failure else "needs_review",
                     observed=record["occurred_at"],
                     hint=(f"Проверить {subject_label.lower()} №{number} в "
                           "MikeMoore1337/hermes и текущие разрешения. "
                           "Наблюдение не запускает задачи."),
                     evidence=None),
            "title": f"{label} №{number}",
            "detail": (f"Подтверждён запуск наблюдателя №{run_id}; "
                       "содержимое GitHub не проверялось. "
                       "Это рекомендация оператору, не разрешение на выполнение."),
        })

    return value


_PUBLIC_SOURCES = {
    "toolkit": ("gh_toolkit", "AI Development Toolkit"),
    "yfc": ("gh_yfc", "Your Fitness Coach"),
    "second_brain": ("gh_second_brain", "Second Brain (код)"),
}


def _add_public_projects(overview, now, coverage, events):
    """Project messages are GitHub-run metadata, never execution approvals."""
    if not isinstance(overview, dict) or overview.get("github_project_feed") is None:
        return
    try:
        data = validate_public_feed(overview["github_project_feed"])
    except (ProjectFeedRefused, ValueError, TypeError, AttributeError, OverflowError):
        for source, label in _PUBLIC_SOURCES.values():
            coverage[source]["details"] = "Снимок источника не прошёл проверку"
        return
    fresh = public_feed_fresh(data, now=now)
    captured = data["observed_at"]
    for key, (source, label) in _PUBLIC_SOURCES.items():
        part = data["sources"][key]
        if part["status"] != "PARTIAL":
            coverage[source]["details"] = "Нет подтверждённого ответа от GitHub Actions"
            continue
        if not fresh:
            coverage[source]["status"] = "STALE"
            coverage[source]["details"] = "Последний подтверждённый опрос устарел"
            events.append({
                **_event(source, "stale", category="needs_review",
                         severity="warning", status="needs_review",
                         observed=captured, hint="Проверить QA Watcher и источник GitHub Actions.",
                         evidence=None),
                "title": f"{label}: устарели наблюдения",
                "detail": "Прошлые события скрыты; состояние проекта не подтверждено.",
            })
            continue
        coverage[source]["status"] = "PARTIAL"
        coverage[source]["details"] = (
            "Последние 6 запусков GitHub Observe, до 5 событий; история неполная"
            if key == "yfc" else
            "Последние 6 запусков GitHub Actions; неполная история"
        )
        for item in part["events"]:
            candidate = item["candidate"]
            fixed_title, subject_label, _ = _GITHUB_CANDIDATES[candidate]
            number, run_id = item["number"], item["run_id"]
            failed = candidate == "REVIEW_CI_FAILURE"
            events.append({
                **_event(source, f'{item["kind"]}:{number}',
                         category="failure" if failed else "needs_review",
                         severity="critical" if failed else "warning",
                         status="failure" if failed else "needs_review",
                         observed=item["occurred_at"],
                         hint=f"Проверить {subject_label.lower()} №{number} в {part['repo']}. "
                              "Операции и разрешения проверяются отдельно.",
                         evidence=None),
                "title": f"{label}: {fixed_title} №{number}",
                "detail": (
                    (f"Публичный идентификатор GitHub №{run_id}. " if key == "yfc"
                     else f"GitHub Actions: проверенный запуск №{run_id}. ")
                    + "Текст задач и комментариев не отображается. "
                    + "Запуск агента запрещён."
                ),
            })


# Fixed UI text only. Input reports provide enumerated statuses and counts,
# never arbitrary descriptions, PR titles, URLs or permission grants.
_ENGINEERING_LABELS = {
    "release_guard": "ReleaseGuard",
    "merge_control": "MergeControl",
    "deppilot": "DepPilot",
    "opensource_radar": "OpenSource Radar",
}
_ENGINEERING_STATUS = {
    "BLOCKED": "Обнаружены блокировки",
    "INCONCLUSIVE": "Недостаточно доказательств",
    "READY_FOR_OWNER_REVIEW": "Нужно решение владельца",
    "REVIEW_REQUIRED": "Требуется проверка",
    "NO_OVERLAP_IN_SUPPLIED_WINDOW": "Пересечений в выборке не найдено",
    "NO_CHANGES_IN_SUPPLIED_CANDIDATES": "В выбранных пакетах нет изменений",
    "PILOT_REVIEW": "Требуется проверка перед пилотом",
    "NEEDS_REVIEW": "Требуется проверка источника",
    "HOLD_FOR_REVIEW": "Отложено до проверки",
    "REJECT_RECOMMENDED": "Рекомендовано отказаться",
}
_ENGINEERING_BLOCKED = frozenset({
    "BLOCKED", "HOLD_FOR_REVIEW", "REJECT_RECOMMENDED",
})
_ENGINEERING_NO_EVENT = frozenset({
    "NO_OVERLAP_IN_SUPPLIED_WINDOW", "NO_CHANGES_IN_SUPPLIED_CANDIDATES",
})


def _add_engineering_reports(overview, now, coverage, events):
    source = "engineering_control"
    if not isinstance(overview, dict) or overview.get("engineering_feed") is None:
        return
    try:
        report = validate_engineering_feed(overview["engineering_feed"])
    except (EngineeringViewRefused, ValueError, AttributeError, TypeError, OverflowError):
        coverage[source]["status"] = "PARTIAL"
        coverage[source]["details"] = "Некорректный отчёт скрыт, проверка недоступна"
        return
    if not engineering_feed_fresh(report, now=now):
        coverage[source]["status"] = "STALE"
        coverage[source]["details"] = "Последний отчёт проверки устарел"
        events.append({
            **_event(source, "stale", category="needs_review", severity="warning",
                     status="needs_review", observed=report["observed_at"],
                     hint="Запустить явную повторную проверку источника.",
                     evidence=None),
            "title": "Engineering Control: отчёт устарел",
            "detail": "Старый отчёт не подтверждает готовность релиза или отсутствие конфликтов.",
        })
        return
    present = sum(item["status"] != "NOT_AVAILABLE" for item in report["sources"].values())
    if not present:
        return
    coverage[source]["status"] = "PARTIAL"
    coverage[source]["details"] = (
        f"Доступно {present} из 4 проверок; запуск действий и релизов запрещён"
    )
    for key, item in report["sources"].items():
        status = item["status"]
        if status == "NOT_AVAILABLE" or status in _ENGINEERING_NO_EVENT:
            continue
        blocked = status in _ENGINEERING_BLOCKED
        events.append({
            **_event(source, key, category="blocked" if blocked else "needs_review",
                     severity="warning", status="blocked" if blocked else "needs_review",
                     observed=item["checked_at"],
                     hint="Проверить исходные свидетельства отдельно. "
                          "Отчёт не разрешает исполнение, merge или production.",
                     evidence=None),
            "title": f"{_ENGINEERING_LABELS[key]}: {_ENGINEERING_STATUS[status]}",
            "detail": f"Санитизированный отчёт, причин: {item['reason_count']}. "
                      "Подлинность и полнота источника проверяются отдельно.",
        })


def read_owner_inbox(*, snapshot_path=DEFAULT_OUTPUT, brc_snapshot_path=BRC_OUTPUT,
                     infrastructure_dir=INFRA_ROOT, scheduler=None, now=None):
    """Call only after owner authentication. All paths are server configuration."""
    clock = now or dt.datetime.now(dt.timezone.utc)
    try:
        overview = load_overview(snapshot_path)
    except InboxUnavailable:
        overview = None
    facts = diagnostics.inputs(snapshot_path.with_name("diagnostics.json"),
                               brc_snapshot_path, infrastructure_dir, clock) if diagnostics.enabled() else None
    return assemble(overview, scheduler, now=clock, diagnostic_sources=facts)


def assemble(overview: dict | None, scheduler: dict | None, *, now: dt.datetime | None = None,
             diagnostic_sources=None, runtime_flags=()) -> dict:
    """Only fixed labels and counts are copied. Never expose raw job IDs or error strings."""
    clock = now or dt.datetime.now(dt.timezone.utc)
    clock = clock.astimezone(dt.timezone.utc)
    events = []
    coverage = {
        "systemd": {"status": "NOT_AVAILABLE", "label": "Службы и Ops Watch", "details": "Нет проверенного снимка"},
        "scheduler": {"status": "NOT_AVAILABLE", "label": "Планировщик задач", "details": "Очередь не подтверждена"},
        "brc": {"status": "NOT_AVAILABLE", "label": "Hermes BRC", "details": "Нет подключённого источника состояния"},
        "delivery": {"status": "NOT_AVAILABLE", "label": "Подтверждение доставки", "details": "Нет отдельной квитанции"},
        "ops_incidents": {"status": "NOT_AVAILABLE", "label": "События Ops Watch", "details": "Журнал инцидентов не подключён"},
        "github_observe": {"status": "NOT_AVAILABLE", "label": "GitHub Observe", "details": "Нет проверенного снимка наблюдений"},
        "gh_toolkit": {"status": "NOT_AVAILABLE", "label": "AI Development Toolkit", "details": "Нет проверенного снимка GitHub"},
        "gh_yfc": {"status": "NOT_AVAILABLE", "label": "Your Fitness Coach", "details": "Нет проверенного снимка GitHub"},
        "gh_second_brain": {"status": "NOT_AVAILABLE", "label": "Second Brain (код)", "details": "Нет проверенного снимка GitHub"},
        "engineering_control": {"status": "NOT_AVAILABLE", "label": "Engineering Control", "details": "Нет отчёта о проверках"},
    }
    if overview is not None:
        if not isinstance(overview, dict) or overview.get("schema") != SCHEMA or overview.get("mode") != "read_only":
            raise InboxUnavailable("overview_invalid")
        stamp = _utc(overview.get("generated_at"))
        age = (clock - stamp).total_seconds()
        recent = -FUTURE_SKEW_SECONDS <= age <= MAX_AGE_SECONDS
        raw = overview.get("services")
        if not isinstance(raw, list) or len(raw) > len(UNITS):
            raise InboxUnavailable("overview_invalid")
        names = set()
        valid = True
        for item in raw:
            if (not isinstance(item, dict) or not isinstance(item.get("id"), str)
                    or item["id"] not in LABELS or item["id"] in names
                    or not isinstance(item.get("state"), str) or item["state"] not in ALLOWED_STATES
                    or not isinstance(item.get("unit"), str)
                    or item["unit"] != next(unit for key, _label, unit, _kind in UNITS if key == item["id"])):
                valid = False
                break
            names.add(item["id"])
        if valid and len(raw) == len(UNITS) and recent:
            coverage["systemd"] = {"status": "SUPPORTED", "label": "Службы и Ops Watch",
                                   "details": "Актуальный защищённый снимок systemd"}
            for item in raw:
                code = item["state"]
                ident = item["id"]
                detail = ""
                if ident == "agent":
                    if code == "blocked":
                        # The old collector collapsed every non-active result.
                        coverage["systemd"]["details"] += ". Состояние полного агента в старом снимке неизвестно"
                        continue
                    if code == "inactive":
                        continue
                    if code == "active":
                        code = "unexpected_active"
                    if code == "unknown":
                        reason = item.get("reason")
                        if type(reason) is str and reason in PROBE_REASONS:
                            detail = f". {PROBE_REASONS[reason]} ({reason})"
                        coverage["systemd"]["status"] = "PARTIAL"
                        coverage["systemd"]["details"] += f". Состояние полного агента неизвестно{detail}"
                if code == "active":
                    continue
                if code in ("failed", "unexpected_active"):
                    severity, status, category = "critical", "failure", "failure"
                elif code == "blocked":
                    severity, status, category = "warning", "blocked", "blocked"
                else:
                    severity, status, category = "warning", "needs_review", "needs_review"
                events.append({
                    **_event("systemd", ident, category=category, severity=severity,
                             status=status, observed=stamp.isoformat().replace("+00:00", "Z"),
                             hint="Проверить состояние службы в реестре; запуск недоступен.",
                             evidence="/api/overview"),
                    "title": LABELS[ident][0], "detail": f"Наблюдаемое состояние: {code}{detail}",
                })
        else:
            coverage["systemd"]["status"] = "STALE" if valid and not recent else "PARTIAL"
            coverage["systemd"]["details"] = "Снимок устарел" if valid and not recent else "Некорректный или неполный список"
            events.append({
                **_event("systemd", "unverified", category="needs_review", severity="warning",
                         status="needs_review", observed=stamp.isoformat().replace("+00:00", "Z"),
                         hint="Обновить исходный снимок. Не считать состояние служб здоровым.",
                         evidence="/api/overview"),
                "title": "Нет подтверждения свежести служб", "detail": coverage["systemd"]["details"],
            })
    # Optional HA-6 lab projection, never populated from HTTP or a legacy overview.
    # Only fixed codes may add alerts. They cannot suppress any existing finding.
    for key, title, detail in (
        ("original_gateway", "Gateway Hermes", "Запуск, версия или состояние Gateway не подтверждены."),
        ("bounded_worker", "H-01 Ops AI", "Состояние ограниченного обработчика не подтверждено."),
    ):
        if key in runtime_flags:
            events.append({
                **_event("systemd", key, category="failure", severity="critical", status="failure",
                         observed=None, hint="Сверить допуск и свежий снимок службы. Запуск недоступен.",
                         evidence="/api/overview"),
                "title": title, "detail": detail,
            })
    if scheduler is not None:
        if (isinstance(scheduler, dict) and scheduler.get("schema") == 1
                and scheduler.get("mode") == "read_only" and scheduler.get("queue_state") == "available"
                and isinstance(scheduler.get("counts"), dict)
                and all(type(scheduler["counts"].get(k)) is int and
                        0 <= scheduler["counts"][k] <= 100000
                        for k in ("queued", "deferred", "running", "blocked", "completed"))):
            coverage["scheduler"] = {"status": "PARTIAL", "label": "Планировщик задач",
                                     "details": "Агрегированные счётчики без доказательств отдельных действий"}
            for category, status, severity, title, hint in (
                ("blocked", "blocked", "warning", "Заблокированные задания", "Проверить причину блокировки в планировщике."),
                ("deferred", "needs_review", "warning", "Отложенные задания", "Проверить окно и условия запуска."),
            ):
                count = scheduler["counts"][category]
                if count:
                    events.append({
                        **_event("scheduler", category, category="blocked" if category == "blocked" else "needs_review",
                                 severity=severity, status=status, observed=None,
                                 hint=hint, evidence="/api/codex/tasks"),
                        "title": title, "detail": f"Заданий: {count}. Время проверки отдельных задач не подтверждено.",
                    })
        else:
            coverage["scheduler"]["details"] = "Данные отсутствуют или недостаточны"
    github = _add_github_observations(overview, clock, coverage, events)
    report = None
    if diagnostic_sources is not None:
        report = diagnostics.summarize(clock, diagnostic_sources, overview, github, coverage, events)
        diagnostics.extend_inbox(report, coverage, events)
    _add_public_projects(overview, clock, coverage, events)
    _add_engineering_reports(overview, clock, coverage, events)
    seen = set()
    unique = []
    for ev in events:
        if ev["event_id"] in seen:
            continue
        seen.add(ev["event_id"])
        unique.append(ev)
    # Within a severity, retain service and observer diagnostics ahead of
    # routine review prompts when the bounded Inbox is full.
    def priority(ev):
        key = ev["event_id"]
        diagnostic = (ev["source"] == "systemd" or key == "github_observe:stale"
                      or key.startswith("github_observe:observer:"))
        return ({"critical": 0, "warning": 1, "info": 2}[ev["severity"]], not diagnostic, key)

    unique.sort(key=priority)
    truncated = len(unique) > MAX_EVENTS
    unique = unique[:MAX_EVENTS]
    summary = {
        "total": len(unique),
        "critical": sum(x["severity"] == "critical" for x in unique),
        "review": sum(x["category"] == "needs_review" for x in unique),
        "blocked": sum(x["category"] == "blocked" for x in unique),
        "available_sources": sum(v["status"] in ("SUPPORTED", "PARTIAL") for v in coverage.values()),
        "source_count": len(coverage),
    }
    return {"schema": SCHEMA, "mode": "read_only", "generated_at": clock.isoformat().replace("+00:00", "Z"),
            "events": unique, "sources": coverage, "summary": summary,
            **({"diagnostics": report, "truncated": truncated} if report is not None else {}),
            "actions_enabled": False, "completeness": "PARTIAL",
            "note": "Отсутствие событий не доказывает отсутствие неисправностей."}
