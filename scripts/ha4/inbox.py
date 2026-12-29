"""Consume the existing owner Inbox. No monitor, log reader or HA-4 status calculation."""

from datetime import datetime

from control_center.operator_inbox import assemble


def age(at, now):
    stamp = datetime.fromisoformat(at)
    if stamp.utcoffset() != now.utcoffset() or stamp > now:
        raise ValueError("unverified_time")
    return f"{stamp.isoformat()} ({int((now - stamp).total_seconds())} с назад)"


def inbox(overview, now):
    """Project only fixed producer labels. Never serialize the overview or event envelope."""
    panel = assemble(overview, None, now=now)
    source = panel["sources"]["systemd"]
    observed = age(overview["generated_at"], now) if overview else "время и давность неизвестны"
    lines = [f'Operator Inbox · systemd · {observed} · {source["status"]} · '
             f'{source["details"]} · охват {panel["completeness"]}']
    for event in panel["events"]:
        if event["source"] == "systemd":
            lines.append(f'{event["title"]} — {event["status"]} · {event["detail"]} · '
                         f'{event["action_hint"]}')
    lines.append("Сверьте последний полезный цикл. Пустая выборка не подтверждает исправность.")
    return lines


# No #1134 wire format exists in the base revision. Only reviewed lab statements
# may supplement the current panel. Never accept arbitrary prose from a source.
FIXTURE = {
    "timer": {
        "tick": "таймер сработал · проверить результат",
        "unknown": "срабатывание неизвестно · проверить связь",
    },
    "result": {
        "useful": "полезный результат подтверждён · наблюдать",
        "absent": "полезный результат не подтверждён · проверить последний цикл",
        "unknown": "результат неизвестен · восстановить наблюдение",
        "stale": "результат просрочен · запросить свежие сведения",
    },
    "incident": {
        "clear": "активных инцидентов в окне нет · наблюдать",
        "active": "активный инцидент, нет полезного результата · проверить H-01",
        "recovered": "восстановление подтверждено повторной проверкой · наблюдать",
        "unknown": "нет связи, восстановление не подтверждено · проверить канал",
        "stale": "сведения об инцидентах просрочены · обновить снимок",
    },
}


def read(overview, sample, now):
    try:
        lines = inbox(overview, now)
    except (ValueError, TypeError, KeyError, AttributeError):
        lines = ["Operator Inbox · нет проверенного снимка · проверить источник"]
    if sample is None:
        return "\n".join(lines + ["#1134 недоступна. Срабатывание, результат и восстановление неизвестны."])
    lines.append("Тестовые сведения, без контракта #1134")
    for key, label in (("timer", "H-01"), ("result", "H-01"), ("incident", "Ops Watch")):
        try:
            code, at = sample[key]
            time = age(at, now) if at else "время и давность неизвестны"
            if code != "unknown" and not at:
                raise ValueError("missing_time")
            lines.append(f"{label} · {time} · {code} · {FIXTURE[key][code]}")
        except (ValueError, TypeError, KeyError, AttributeError):
            lines.append(f"{label} · {key} · нет данных · проверить источник")
    return "\n".join(lines)
