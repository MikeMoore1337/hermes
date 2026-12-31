"""One owner view for Inbox and the unregistered MCP read tool."""
import os

from control_center.diagnostic_data import evidence, iso, source, timestamp
from control_center.diagnostic_history import CRITICAL, TITLES, history
from control_center.diagnostic_release import commander, release
from control_center.disk_forecast import project as disk
from control_center.github_observe_view import MAX_AGE

MAX_ISSUES = 12
LABELS = {"systemd": "Службы", "github": "GitHub Observe", "h01": "H-01",
          "ops": "Ops Watch", "commander": "Commander", "release": "Выпуск и откат",
          "disk": "Диск Hermes"}
ALIASES = {"infra_hermes_disk_high": "disk:reserve", "agent_guard_inactive": "systemd:network",
           "agent_guard_missing": "systemd:network", "timer_inactive": "systemd:news",
           "alert_sender_inactive": "systemd:alerts"}
MISSING = {"stale": "Снимок устарел", "future": "Время снимка не подтверждено",
           "missing": "Нет проверенных данных", "fresh": "Неполное подтверждение"}


def enabled():
    return os.environ.get("HERMES_CC_DIAGNOSTICS", "1") == "1"


def inputs(path, brc, infra, now):
    private = evidence(path)
    deployed = release(private.get("release"), now)
    return {**history(private, now), "commander": commander(brc, now),
            "release": deployed, "disk": disk(infra, now, plan=private.get("release_peak"),
                                            source_sha=deployed["source_sha"])}


def summarize(now, sources, overview, github, coverage, events):
    """Reuse Inbox's validated observations, before truncating its legacy queue."""
    services = [item for item in events if item["source"] == "systemd"]
    valid = coverage["systemd"]["status"] == "SUPPORTED"
    agent = next((s["state"] for s in (overview or {}).get("services", [])
                  if isinstance(s, dict) and s.get("id") == "agent"), None) if valid else None
    system = source(now, (overview or {}).get("generated_at"),
                    status="attention" if services else "ok" if valid and agent == "inactive" else "unknown")
    feed = github or {}
    failures = feed.get("observer_failures", {})
    channels = {row["event"] for row in feed.get("events", [])
                if now - MAX_AGE < timestamp(row["occurred_at"]) <= now}
    ci = [row for row in feed.get("events", []) if row["candidate"] in
          ("REVIEW_CI_FAILURE", "REVIEW_CI_UNCERTAIN")]
    observed = source(now, feed.get("observed_at"), MAX_AGE.total_seconds(),
                      status="attention" if failures or ci else "ok" if "observer_failures" in feed
                      and "pull_request" in channels else "unknown")
    if observed["freshness"] == "fresh":
        observed.update(inspected=feed.get("inspected_count"), comments="issue_comment" in channels,
                        pr="failed" if "pull_request" in failures else
                        "observed" if "pull_request" in channels else "unknown",
                        failures={k: sum(v.values()) for k, v in failures.items()})
    sources = {"systemd": system, "github": observed, **sources}
    issues = {}

    def add(key, origin, reason, action, *, critical=False, confirmed=True, at=None):
        src = sources[origin]
        # A fresh transition survives an expired source or runtime receipt.
        progress = key == "release:incomplete" and src.get("progress_at")
        freshness = "fresh" if progress else src["freshness"]
        expires = src.get("progress_expires_at") if progress else src["expires_at"]
        if key in ("release:rollback", "release:versions", "release:mismatch"):
            proof = "restore" if key == "release:rollback" else "pair"
            if src[proof + "_freshness"] == "fresh":
                expires = min(expires, src[proof + "_expires_at"], key=timestamp)
                at = src[proof + "_observed_at"]
        item = dict(key=key, source=origin, observed_at=at or src["observed_at"],
                    expires_at=expires,
                    freshness=freshness, confirmed=confirmed and freshness == "fresh",
                    severity="critical" if critical else "warning", reason=reason, action=action)
        if key not in issues or (critical and issues[key]["severity"] != "critical"):
            issues[key] = item

    for item in services:
        agent_active = item["event_id"] == "systemd:agent" and "unexpected_active" in item["detail"]
        add(item["event_id"], "systemd",
            "Полный агент активен без допуска" if agent_active else item["title"] + ". " + item["detail"],
            "Проверить состояние полного агента в реестре служб." if agent_active else item["action_hint"],
            critical=item["severity"] == "critical",
            confirmed=valid and "unknown" not in item["detail"])

    if observed["freshness"] == "fresh":
        for row in ci:
            failure = row["candidate"] == "REVIEW_CI_FAILURE"
            key = "ci:" + str(row["subject_number"])
            reason = "Сбой CI" if failure else "Результат CI не подтверждён"
            add(key, "github", f"{reason} · проверка №{row['subject_number']}",
                "Проверить итог запуска GitHub Actions.", critical=failure,
                at=iso(timestamp(row["occurred_at"])), confirmed=failure)
    for event in events:
        if event["event_id"].startswith("github_observe:observer:") and observed["freshness"] == "fresh":
            channel = event["event_id"].split(":")[-1]
            reason = ("Сбой канала PR." if channel == "pull_request" else
                      event["title"] + ". " + event["detail"])
            if channel == "pull_request" and observed["comments"]:
                reason += " Комментарии поступают."
            add("github:" + channel, "github", reason, "Проверить последний запуск наблюдателя этого канала.")

    h01, ops, brc, deploy, space = (sources[key] for key in ("h01", "ops", "commander", "release", "disk"))
    if h01["status"] in ("partial", "empty", "error"):
        reason = ("История запусков пуста" if h01["actual"] is None else
                  f"Эпизодов с неудачным разбором — {h01['failed_episodes']}" if h01["failed_episodes"] else
                  f"Ошибок за сутки — {h01['errors']}" if h01["errors"] else
                  f"Нет подтверждения результата для запусков — {h01['unconfirmed']}" if h01["unconfirmed"] else
                  f"История неполная. Подтверждено запусков — {h01['actual']} из {h01['expected']}")
        add("h01:history", "h01", reason, "Сверить отчёт таймера с результатами запусков.",
            confirmed=bool(h01.get("errors") or h01.get("failed_episodes")))
    if brc["status"] in ("loss", "deviation", "incomplete"):
        add("commander:presence", "commander",
            f"Обязательных подключений {brc['required_online']} из {brc['required']}. "
            f"Не найдены — {len(brc['missing'])}, вне плана — {len(brc['unexpected'])}.",
            "Сверить отклонения с подтверждённым планом Commander.", critical=bool(brc["lost"]))
    trend = space.get("forecast", {})
    impact = space.get("release_impact", {})
    if space["status"] == "low":
        free = f"{(space['free_bytes'] * 100 // 2**30) / 100:.2f}".replace(".", ",")
        add("disk:reserve", "disk", f"Свободно {free} ГиБ при резерве 5 ГиБ",
            "Проверить, что занимает место на сервере.", critical=True)
    elif impact.get("status") == "insufficient":
        deficit = -impact["remaining_bytes"]
        add("disk:reserve", "disk",
            f"Для выпуска {impact['target_sha'][:8]} с резервом 5 ГиБ не хватает {deficit} байт",
            "Проверить пиковый расход по плану выпуска.", at=impact["observed_at"])
        issues["disk:reserve"]["expires_at"] = min(
            space["expires_at"], impact["expires_at"], sources["release"]["expires_at"], key=timestamp)
    elif trend.get("status") == "risk":
        minutes = (trend["seconds_to_reserve"] + 59) // 60
        add("disk:reserve", "disk", f"При текущем расходе до порога 5 ГиБ около {minutes} мин.",
            "Проверить рост данных до следующего выпуска.")
    elif trend.get("unresolved_warning"):
        add("disk:reserve", "disk", "Пока нет данных для снятия предупреждения о резерве 5 ГиБ",
            "Сверить новые замеры диска.", confirmed=False)
    if deploy["status"] in ("incomplete", "mismatch"):
        add("release:" + deploy["status"], "release",
            "Подготовка пары без подтверждённого переключения" if deploy["phase"] == "staged" else
            "Переключение пары не завершено" if deploy["status"] == "incomplete" else
            "Работающая пара расходится с ожидаемыми версиями",
            "Сверить последний этап переключения в журнале владельца.",
            at=deploy.get("progress_at"), critical=deploy["phase"] != "staged")
    elif deploy["status"] == "partial":
        if not deploy["brc"] or not deploy["wss"] or not deploy["expected_brc"] or not deploy["expected_wss"]:
            add("release:versions", "release", "Нет подтверждения версии или плана BRC/WSS",
                "Сверить версии по свежей проверке пары.", confirmed=False)
    if deploy["previous_available"] is False or (deploy["source_sha"] and
            (deploy["previous_available"] is None or deploy["restore_verified"] is not True)):
        add("release:rollback", "release",
            "Предыдущий выпуск недоступен" if deploy["previous_available"] is False else
            "Возможность восстановления не подтверждена",
            "Проверить свидетельство восстановления предыдущего выпуска.",
            confirmed=deploy["previous_available"] is False)

    if ops.get("complete") is False and ops["freshness"] == "fresh":
        add("ops:history", "ops", "История переходов неполная", "Сверить активные коды с журналом.", confirmed=False)
    for episode in ops["episodes"]:
        if episode["recovered_at"] is not None:
            continue
        code = episode["code"]
        key = ALIASES.get(code, f"ops:{code}:{episode['opening'] or 'unknown'}")
        add(key, "ops", TITLES[code], "Проверить открытый эпизод Ops Watch.",
            critical=code in CRITICAL, at=episode["opened_at"])

    for key, row in sources.items():
        fresh = row["freshness"]
        if row["status"] == "unknown" and not (key == "systemd" and services):
            reason = MISSING[fresh]
            if key == "commander" and fresh == "fresh":
                reason = "План подключений не подтверждён"
            if key == "github" and fresh == "fresh":
                reason = "Нет подтверждения наблюдения за PR"
            add(key + ":" + fresh, key, reason, "Проверить доступность источника и время снимка.",
                confirmed=False)
    ordered = sorted(issues.values(), key=lambda i: (i["severity"] != "critical", i["key"]))
    # Retain active incidents ahead of completed ones for bounded clients.
    episodes = sorted(ops["episodes"], key=lambda e: (bool(e["recovered_at"]), -(e["opening"] or 0)))
    ops = dict(ops, episodes=episodes[:16], episodes_truncated=len(episodes) > 16)
    sources["ops"] = ops
    return dict(schema="hermes-diagnostics-v1", checked_at=iso(now), actions_enabled=False,
                status="attention" if ordered else "ok",
                coverage=dict(fresh=sum(s["freshness"] == "fresh" for s in sources.values()), total=len(sources)),
                sources=sources, issues=ordered[:MAX_ISSUES], total=len(ordered),
                truncated=len(ordered) > MAX_ISSUES)


def extend_inbox(report, coverage, events):
    """Preserve old clients and event IDs. Missing inputs do not invent incidents."""
    for key, name in (("ops", "ops_incidents"), ("commander", "brc"), ("h01", "h01"),
                      ("release", "release"), ("disk", "disk")):
        row = report["sources"][key]
        status = ("STALE" if row["freshness"] == "stale" else "NOT_AVAILABLE"
                  if row["freshness"] != "fresh" else "PARTIAL"
                  if row["status"] in ("unknown", "partial", "empty", "incomplete") or row.get("complete") is False
                  else "SUPPORTED")
        coverage[name] = dict(label=LABELS[key], status=status,
                              details="Снимок самодиагностики" if status == "SUPPORTED"
                              else MISSING[row["freshness"]])
    for item in report["issues"]:
        if not item["confirmed"] or item["source"] in ("systemd", "github"):
            continue
        severity = item["severity"]
        category = "failure" if severity == "critical" else "needs_review"
        events.append(dict(source=LABELS[item["source"]], event_id=item["key"], status=category,
                           severity=severity, category=category, observed_at=item["observed_at"],
                           last_verified_at=report["checked_at"], action_hint=item["action"],
                           title=LABELS[item["source"]], detail=item["reason"],
                           evidence_link=None, scope="owner_read_only"))
