"""Read the trusted #1134 server projection only. Never recalculate health from events."""

from datetime import datetime

LABELS = {"systemd": "Службы", "h01": "H-01", "ops": "Ops Watch", "github": "GitHub Observe",
          "commander": "Commander", "release": "Выпуск и откат", "disk": "Диск"}
UNKNOWN = "нет данных"
UNAVAILABLE = "Operator Inbox недоступен. Срабатывание, результат и восстановление неизвестны. Проверьте источник."


def age(at, now):
    if at is None:
        return "время и давность неизвестны"
    stamp = datetime.fromisoformat(at)
    if stamp.utcoffset() != now.utcoffset():
        raise ValueError("unverified_time")
    seconds = (now - stamp).total_seconds()
    relative = f"{int(seconds)} с назад" if seconds >= 0 else "будущее время"
    return f"{stamp.isoformat()} ({relative})"


def count(value):
    if value is None:
        return UNKNOWN
    if type(value) is not int or value < 0:
        raise ValueError("count")
    return str(value)


def read(report, now):
    """Input exclusively from read_owner_inbox after host authorization, never from tool arguments."""
    if (not report or report.get("schema") != "hermes-diagnostics-v1"
            or report["actions_enabled"] is not False or datetime.fromisoformat(report["checked_at"]) != now):
        return UNAVAILABLE
    sources = report["sources"]
    coverage = report["coverage"]
    lines = [f'Operator Inbox · {report["status"]} · {report["checked_at"]} · '
             f'свежих источников {coverage["fresh"]}/{coverage["total"]}']
    for issue in report["issues"]:
        proof = "подтверждено" if issue["confirmed"] else "требуется проверка"
        lines.append(f'{LABELS[issue["source"]]} · {issue["severity"]} · {age(issue["observed_at"], now)} · '
                     f'{issue["freshness"]} · {proof} · {issue["reason"]} {issue["action"]}')
    if report["truncated"]:
        lines.append(f'Показана часть отклонений из {count(report["total"])}')
    for key, label in LABELS.items():
        row = sources.get(key)
        if not row:
            lines.append(f"{label} · нет данных · проверить источник")
            continue
        line = f'{label} · {row["status"]} · {row["freshness"]} · {age(row["observed_at"], now)}'
        if key in ("h01", "ops"):
            line += " · полные сведения" if row["complete"] else " · неполные сведения"
        if key == "h01":
            line += (f' · таймер за 24 ч {count(row["actual"])}/{count(row["expected"])}'
                     f' · полезных циклов {count(row["useful"])}')
            if row["last_useful_cycle"]:
                line += " · последний " + age(row["last_useful_cycle"], now)
        if key == "ops":
            line += f' · активных {count(row["active"])} · восстановлений {count(row["resolved"])}'
            for episode in row["episodes"]:
                if episode["recovered_at"]:
                    line += " · восстановление подтверждено " + age(episode["recovered_at"], now)
            if row["episodes_truncated"]:
                line += " · часть эпизодов скрыта"
        if key == "github" and row.get("pr"):
            line += f' · PR {row["pr"]}'
        lines.append(line)
    lines.append("Пустая выборка не подтверждает исправность. По остальным источникам продолжайте наблюдение.")
    return "\n".join(lines)
