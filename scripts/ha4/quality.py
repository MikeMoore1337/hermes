"""Read existing Hermes reports. A module status never grants release authority."""

import re

from control_center import engineering_view, github_observe_view
from qa_advisor import engineering_feed

from .inbox import age

REPO = "MikeMoore1337/hermes"
FIELDS = {"pr": "integer", "sha": "string"}
NAMES = {"release_guard": "ReleaseGuard", "merge_control": "MergeControl",
         "deppilot": "DepPilot", "opensource_radar": "OpenSource Radar"}


def revision(value):
    if type(value) is not str or not re.fullmatch("[0-9a-f]{40}", value):
        raise ValueError("revision")
    return value


def target(args):
    if type(args["pr"]) is not int or not 0 <= args["pr"] <= 10**9:
        raise ValueError("number")
    return args["pr"], revision(args["sha"])


def observe(feed, now, number):
    if not github_observe_view.fresh(feed, now=now):
        return "GitHub Observe · нет свежих данных"
    events = feed["events"]
    lines = [f'GitHub Observe · частичное окно · {age(feed["observed_at"], now)}']
    if any(e["candidate"] == "REVIEW_FOLLOWUP" for e in events):
        lines.append("есть комментарии")
    if set(feed.get("observer_failures", {})) & {"pull_request", "pull_request_target"}:
        lines.append("сбой наблюдения PR, результат основного CI отсюда неизвестен")
    if number:
        match = next((e for e in events if e["candidate"] == "REVIEW_PR"
                      and e["subject_number"] == number), None)
        lines.append("нет REVIEW_PR в окне" if not match else
                     f'REVIEW_PR #{number} · {age(match["occurred_at"], now)} · без SHA')
    return " · ".join(lines)


def scope(key, report, number, sha):
    if report.get("target_repo" if key == "opensource_radar" else "repo") != REPO:
        raise ValueError("repository")
    if key == "release_guard":
        candidate = revision(report["candidate_sha"])
        if report["expected_sha"] != candidate or report["branch"] != "main":
            raise ValueError("candidate")
        if report["stage"] not in ("PR", "RELEASE"):
            raise ValueError("stage")
        notes = [f'{report["stage"]} · main · {candidate} · номер PR отсутствует']
        if candidate != sha or report["observed_sha"] != candidate:
            notes.append("другой или неподтверждённый SHA")
        reasons = report["reasons"]
        if "check_sha_mismatch" in reasons:
            notes.append("CI для другого SHA")
        if "required_check_failed" in reasons:
            notes.append("падение обязательного CI кандидата")
        if "merge_conflict" in reasons:
            notes.append("конфликт по данным кандидата")
        if "required_check_missing" in reasons or "required_check_pending" in reasons:
            notes.append("нет полного результата CI")
        if "stale_evidence" in reasons or "future_evidence" in reasons:
            notes.append("время доказательств недостоверно")
        return " · ".join(notes)
    if key == "merge_control":
        refs = report["pr_refs"]
        if type(refs) is not list or len(refs) > 24:
            raise ValueError("window")
        matches = [r for r in refs if type(r["number"]) is int and r["number"] == number]
        reasons = report["reasons"]
        window = ("неполное окно" if "pr_window_incomplete" in reasons else "окно") + f" из {len(refs)} PR"
        if report["evidence_verified"] is not True:
            window += " · исходные сведения независимо не проверены"
        if "stale_evidence" in reasons:
            window += " · данные устарели"
        if "future_evidence" in reasons:
            window += " · время наблюдения из будущего"
        if not number or len(matches) != 1:
            return window + " · нет привязки к запросу"
        row, = matches
        head = revision(row["head_sha"])
        if head != sha:
            return f"{window} · PR #{number} · другой SHA {head}"
        notes = [f"{window} · PR #{number} · {head}"]
        if any(o["classification"] == "POTENTIAL_OVERLAP_NOT_PROVEN_CONFLICT"
               and number in o["prs"] for o in report["overlaps"]):
            notes.append("возможно пересечение файлов, оно не доказывает конфликт")
        if row["mergeability"] == "dirty":
            if "stale_evidence" in reasons or "future_evidence" in reasons:
                notes.append("значение dirty на входе, текущее состояние неизвестно")
            else:
                notes.append("в отчёте указан конфликт (dirty)")
        if row["files_complete"] is not True or row["mergeability"] == "unknown":
            notes.append("неполные сведения")
        return " · ".join(notes)
    if key == "deppilot":
        if type(report["findings"]) is not list or len(report["findings"]) > 120:
            raise ValueError("candidates")
        return f'кандидатов зависимостей {len(report["findings"])} · без PR и SHA'
    repo = report["source_repo"]
    if not re.fullmatch(r"[a-zA-Z0-9-]{1,39}/[a-zA-Z0-9_.-]{1,100}", repo):
        raise ValueError("project")
    link = report.get("commit_url")
    if link is None:
        return f"{repo} · без SHA и привязки к PR"
    prefix = f"https://github.com/{repo}/commit/"
    if not link.startswith(prefix):
        raise ValueError("origin")
    return f"{repo} · SHA источника {revision(link[len(prefix):])} · без привязки к PR"


def explain(data, args, now):
    number, sha = target(args)
    subject = f"PR #{number}" if number else "выпуск"
    lines = [f"Hermes · {subject} · запрос {sha}", observe(data.get("observe"), now, number)]
    feed = data.get("engineering")
    if engineering_view.fresh(feed, now=now):
        lines.append("Агрегат Engineering Control не содержит номеров PR и SHA. "
                     "Детали ниже только из связанных отчётов.")
        for key, name in NAMES.items():
            item = feed["sources"][key]
            if item["status"] == "NOT_AVAILABLE":
                lines.append(f"{name} · нет данных")
                continue
            row = f'{name} · {age(item["checked_at"], now)} · {item["status"]}'
            detail = "только агрегат, без привязки к PR"
            raw = data.get("reports", {}).get(key)
            if raw is not None:
                try:
                    if engineering_feed.build({key: raw}, now=now)["sources"][key] != item:
                        raise ValueError("different_report")
                    detail = scope(key, raw, number, sha)
                except (KeyError, ValueError, TypeError, AttributeError):
                    detail = "детали отклонены, нужна сверка отчёта"
            lines.append(f"{row} · {detail}")
    else:
        lines.append("Engineering Control · нет свежего проверенного отчёта")
    lines.append("Готовность не подтверждена. Рассмотрение владельцем не разрешает выпуск. "
                 "Сверьте обязательные проверки и ревизию.")
    return "\n".join(lines)
