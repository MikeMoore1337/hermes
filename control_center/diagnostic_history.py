"""Bounded H-01 and Ops Watch evidence for the existing snapshot timer.

Only the collector opens private files. Revalidate the reduced wire records on
the web side. Neither raw messages nor outbox payloads are part of the schema.
"""
from collections import Counter
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess

from control_center.diagnostic_data import INVALID, iso, read_fixed, source, timestamp, unique

OPS = Path("/var/lib/hermes-agent/ops-watch")
AGENT = Path("/var/lib/hermes-h01")
LIMIT = 50
RUN_LIMIT = 96
ADVISOR = {"outbox_backlog", "outbox_oldest", "drain_failures", "worker_unhealthy"}
SKIPS = {"load_above_operating_limit", "news_job_active", "insufficient_memory_headroom",
         "insufficient_disk_headroom", "required_service_unavailable", "network_guard_unverified"}
OUTCOMES = {"EVENT_ALREADY_HANDLED": "pass", "EVENT_RESERVED_UNCONFIRMED": "reserved",
            "EVENT_FAILED_NO_RETRY": "failed", "EVENT_SKIPPED_NEWER": "skipped",
            "EVENT_HISTORY_INSUFFICIENT": "unknown"}
STATUSES = {"PASS", "NO_ADVISOR_CANDIDATE", "DAILY_CALL_LIMIT_REACHED",
            "BLOCKED", "SKIPPED_PRECHECK", *OUTCOMES}

# The immutable UI release does not ship ops_watch. Pin the public vocabulary
# here and check parity with the producer in tests.
TITLES: dict[str, str] = {
    "snapshot_stale": "Данные мониторинга устарели",
    "timer_disabled": "Отключён таймер новостей",
    "timer_inactive": "Таймер новостей неактивен",
    "discovery_stalled": "Сбор новых материалов остановился",
    "discovery_failures": "Повторяются ошибки сбора новостей",
    "drain_failures": "Повторяются ошибки обработки очереди",
    "outbox_backlog": "Накопилась очередь новостей",
    "outbox_oldest": "Есть слишком старые задания",
    "provider_rate_limited": "Ограничения на запросы к провайдеру",
    "telegram_polling_down": "Бот не подтверждает получение обновлений",
    "backend_unhealthy": "Недоступен сервер приложения",
    "worker_unhealthy": "Не работает обработчик задач",
    "ci_failed": "Не прошла проверка кода",
    "deploy_failed": "Не выполнено развёртывание",
    "agent_guard_missing": "Отсутствует защита сети Hermes Agent",
    "agent_guard_disabled": "Автозагрузка сетевой защиты отключена",
    "agent_guard_inactive": "Защита сети Hermes Agent неактивна",
    "alert_sender_missing": "Отсутствует таймер доставки Ops Watch",
    "alert_sender_disabled": "Отключена автоматическая доставка Ops Watch",
    "alert_sender_inactive": "Неактивен таймер доставки Ops Watch",
    "alert_sender_failed": "Ошибка службы отправки уведомлений Ops Watch",
    "codex_low": "Codex: осталось не более 20% квоты",
    "codex_exhausted": "Codex: квота ограничена или исчерпана",
    "codex_auth_required": "Codex: требуется повторный вход",
    "codex_stale": "Codex: нет подтверждённых свежих данных о квоте",
    "infra_hermes_unavailable": "VPS Hermes: нет достоверной телеметрии",
    "infra_hermes_cpu_high": "VPS Hermes: длительная высокая загрузка CPU",
    "infra_hermes_ram_high": "VPS Hermes: длительная высокая загрузка RAM",
    "infra_hermes_disk_high": "VPS Hermes: длительное заполнение диска",
    "infra_yfc_unavailable": "VPS YFC: нет достоверной телеметрии",
    "infra_yfc_cpu_high": "VPS YFC: длительная высокая загрузка CPU",
    "infra_yfc_ram_high": "VPS YFC: длительная высокая загрузка RAM",
    "infra_yfc_disk_high": "VPS YFC: длительное заполнение диска",
    "quota_desktop_80": "Desktop Commander: использовано более 80% удалённых вызовов",
    "quota_desktop_95": "Desktop Commander: использовано более 95% удалённых вызовов",
    "quota_desktop_exhausted": "Desktop Commander: удалённые вызовы исчерпаны",
    "quota_desktop_auth": "Desktop Commander: требуется авторизация источника квот",
    "quota_desktop_stale": "Desktop Commander: данные о квоте устарели",
    "quota_github_80": "GitHub API: использовано более 80% квоты одного токен-ресурса",
    "quota_github_95": "GitHub API: использовано более 95% квоты одного токен-ресурса",
    "quota_github_exhausted": "GitHub API: исчерпан один лимит настроенного токена",
    "quota_github_auth": "GitHub API: токен источника квот отклонён",
    "quota_github_stale": "GitHub API: данные о квоте настроенного токена устарели",
    "device_windows_pc_unavailable": "Hermes Device Fabric: Windows PC долго не подключается",
    "device_linux_vps_unavailable": "Hermes Device Fabric: VPS YFC долго не подключается",
    "device_tls_expiring": "Hermes Device Fabric: срок TLS-сертификата скоро истечёт",
    "device_tls_expired": "Hermes Device Fabric: TLS-сертификат истёк",
    "device_ca_batch_renewal_due": "Hermes TLS: запас заранее подписанных сертификатов заканчивается",
    "device_ca_batch_renewal_critical": "Hermes TLS: менее 30 дней до конца запаса сертификатов",
    "device_ca_batch_expired": "Hermes TLS: срок действия предварительно подписанной серии истёк",
}
CRITICAL = frozenset({
    "timer_disabled", "timer_inactive", "discovery_failures", "drain_failures",
    "telegram_polling_down", "backend_unhealthy", "deploy_failed",
    "agent_guard_missing", "agent_guard_inactive",
    "alert_sender_missing", "alert_sender_disabled", "alert_sender_inactive",
    "alert_sender_failed",
    "infra_hermes_unavailable", "infra_hermes_disk_high",
    "infra_yfc_unavailable", "infra_yfc_disk_high",
    "quota_desktop_exhausted", "quota_github_exhausted",
    "device_linux_vps_unavailable", "device_tls_expired",
    "device_ca_batch_renewal_critical", "device_ca_batch_expired",
})


def _event_id(value):
    if type(value) is not int or not 1 <= value < 2**63:
        raise ValueError("opening")
    return value


def _tick(item):
    status = item["status"]
    if status not in STATUSES:
        raise ValueError("status")
    tick = {"observed_at": iso(timestamp(item["observed_at"])), "status": status}
    if status == "SKIPPED_PRECHECK":
        if item["reason"] not in SKIPS:
            raise ValueError("reason")
        tick["reason"] = item["reason"]
    if status == "PASS" or "event_id" in item:
        tick["event_id"] = _event_id(item["event_id"])
    return tick


def journal(now, runner=subprocess.run):
    # journalctl JSON caps long fields by default. Keep that cap, never use -a.
    # Select only structured stdout of the pinned service; no arbitrary unit.
    result = runner(["/usr/bin/journalctl", "--quiet", "--no-pager", "-n", str(RUN_LIMIT + 1),
                     "--output=json", "--output-fields=MESSAGE", "_TRANSPORT=stdout",
                     "_SYSTEMD_UNIT=hermes-h01-ops-agent.service", "_UID=0"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL, timeout=3, check=False)
    if result.returncode or len(result.stdout) > 1024 * 1024:
        raise ValueError("journal unavailable")
    lines = result.stdout.splitlines()
    runs, incomplete = [], False
    for line in lines[-RUN_LIMIT:]:
        try:
            message = json.loads(line, object_pairs_hook=unique)["MESSAGE"]
            if type(message) is not str or len(message) > 4096:
                raise ValueError("message")
            runs.append(_tick(json.loads(message, object_pairs_hook=unique)))
        except INVALID:
            incomplete = True
    if len(lines) > RUN_LIMIT and (not runs or timestamp(runs[0]["observed_at"]) > now - timedelta(days=1)):
        incomplete = True
    return {"observed_at": iso(now), "runs": runs, "incomplete": incomplete}


def reservations(directory):
    state = json.loads(read_fixed(directory / "state.json", 8192), object_pairs_hook=unique)
    if (set(state) != {"utc_date", "calls", "last_event_id", "last_status"}
            or type(state["calls"]) is not int or state["calls"] != 1
            or date.fromisoformat(state["utc_date"]).isoformat() != state["utc_date"]):
        raise ValueError("state")
    last = _event_id(state["last_event_id"])
    status = state["last_status"]
    result = {str(last): "pass" if status == "PASS" else "failed" if status in
              ("agent_process_nonzero", "agent_result_unverified") else "reserved"}
    try:
        extra = json.loads(read_fixed(directory / "episodes.json", 1024), object_pairs_hook=unique)
        if (_event_id(extra["reservation"]) == last and len(extra["older"]) < len(ADVISOR)):
            for key, outcome in extra["older"].items():
                if key.isdecimal() and str(int(key)) == key and 0 < int(key) < last and outcome in OUTCOMES:
                    result[key] = OUTCOMES[outcome]
    except INVALID:
        pass
    return result


def _codes(items):
    if type(items) is not list or len(items) > len(TITLES):
        raise ValueError("current")
    codes = set()
    for item in items:
        code = item["code"]
        if code not in TITLES or code in codes or item["fingerprint"] != "ops:" + code:
            raise ValueError("incident")
        codes.add(code)
    return sorted(codes)


def _ack(row, created, now):
    status, lease, until, attempts, message, at = row
    if (status != "acknowledged" or type(lease) is not str or not re.fullmatch("[0-9a-f]{32}", lease)
            or type(attempts) is not int or not 1 <= attempts <= 5
            or type(message) is not int or message <= 0):
        return None
    timestamp(until)
    received = timestamp(at)
    if not created <= received <= now:
        raise ValueError("receipt time")
    return iso(received)


def incidents(directory, now):
    path = directory / "incidents.sqlite3"
    meta = path.lstat()
    if (any(p.is_symlink() for p in path.parents) or not stat.S_ISREG(meta.st_mode)
            or meta.st_nlink != 1 or (os.name == "posix" and
            (meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600))):
        raise ValueError("unsafe database")
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32768)
        db.set_progress_handler(lambda: 1, 200000)
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('state','events','delivery_receipts')")}
        if not {"state", "events"} <= tables:
            raise ValueError("schema")
        row = db.execute("SELECT findings_json FROM state WHERE id=1").fetchone()
        if not row:
            raise ValueError("no current state")
        active = _codes(json.loads(row[0], object_pairs_hook=unique))
        # persist() can leave SQLite byte-identical across successful quiet
        # ticks. Bind its current set to the collector's atomic heartbeat.
        heartbeat = directory / "findings.json"
        observed = heartbeat.lstat()
        findings = json.loads(read_fixed(heartbeat, 32768), object_pairs_hook=unique)
        if (_codes(findings) != active or not os.path.samestat(observed, heartbeat.lstat())
                or not os.path.samestat(meta, path.lstat())):
            raise ValueError("inconsistent observation")
        rows = db.execute("SELECT id,fingerprint,phase,created_at FROM events ORDER BY id DESC LIMIT ?",
                          (LIMIT + 1,)).fetchall()
        events, seen_acks = [], set()
        for ident, fingerprint, phase, at in reversed(rows[:LIMIT]):
            code = fingerprint.removeprefix("ops:")
            created = timestamp(at)
            if code not in TITLES or fingerprint != "ops:" + code or phase not in ("new", "resolved") or created > now:
                raise ValueError("transition")
            ack = None
            if "delivery_receipts" in tables:
                receipt = db.execute(
                    "SELECT status,lease_token,lease_until,attempts,telegram_message_id,acknowledged_at "
                    "FROM delivery_receipts WHERE event_id=?", (ident,)).fetchone()
                if receipt:
                    ack = _ack(receipt, created, now)
                    if ack is not None:
                        if receipt[4] in seen_acks:
                            ack = None  # One Telegram message cannot acknowledge two transitions.
                        seen_acks.add(receipt[4])
            events.append(dict(id=_event_id(ident), code=code, phase=phase, at=iso(created), ack=ack))
    return dict(observed_at=iso(datetime.fromtimestamp(observed.st_mtime, UTC)),
                active=active, events=events, more=len(rows) > LIMIT and timestamp(rows[LIMIT][3]) >= now - timedelta(days=1))


def collect_history(now):
    result = {}
    for key, reader in (("journal", lambda: journal(now)), ("reservations", lambda: reservations(AGENT)),
                        ("ops", lambda: incidents(OPS, now))):
        try:
            result[key] = reader()
        except INVALID + (sqlite3.Error, subprocess.TimeoutExpired):
            result[key] = None
    return result


def _ops(data, reservations, now):
    active, rows = data["active"], data["events"]
    if (type(active) is not list or len(active) > len(TITLES) or not set(active) <= TITLES.keys()
            or len(active) != len(set(active)) or type(rows) is not list or len(rows) > LIMIT
            or type(data["more"]) is not bool):
        raise ValueError("history")
    opened, episodes = {}, []
    partial = data["more"]
    last = 0
    start = now - timedelta(days=1)
    for row in rows:
        ident = _event_id(row["id"])
        code, phase = row["code"], row["phase"]
        at = timestamp(row["at"])
        ack = timestamp(row["ack"]) if row["ack"] is not None else None
        if (ident <= last or code not in TITLES or phase not in ("new", "resolved")
                or at > now or (ack and not at <= ack <= now)):
            raise ValueError("transition")
        last = ident
        if phase == "new":
            if code in opened:
                partial = True
            outcome = reservations.get(str(ident), "unknown") if code in ADVISOR else "unknown"
            if outcome not in OUTCOMES.values():
                outcome = "unknown"
            opened[code] = dict(opening=ident, code=code, opened_at=iso(at),
                                reserved=outcome in ("pass", "failed", "reserved") or None,
                                analysis=outcome, acknowledged_at=iso(ack) if ack else None,
                                recovered_at=None, recovery_ack_at=None)
        else:
            episode = opened.pop(code, None)
            if not episode or timestamp(episode["opened_at"]) > at:
                partial |= at >= start
                continue
            if at >= start:
                episode.update(recovered_at=iso(at), recovery_ack_at=iso(ack) if ack else None)
                episodes.append(episode)
    if set(opened) != set(active):
        partial = True  # migrated state or a suppressed transition, never infer recovery
    for code in active:
        episodes.append(opened.get(code) or dict(
            opening=None, code=code, opened_at=None, reserved=None, analysis="unknown",
            acknowledged_at=None, recovered_at=None, recovery_ack_at=None))
    result = source(now, data["observed_at"], 900,
                    status="active" if active else "partial" if partial else "ok",
                    complete=not partial, active=len(active), resolved=len(episodes)-len(active),
                    episodes=episodes)
    if result["freshness"] != "fresh":
        result.update(complete=False, active=None, resolved=None, episodes=[])
    return result


def _h01(data, ops, now):
    end = timestamp(data["observed_at"])
    start = end - timedelta(days=1)
    result = source(now, data["observed_at"], window_start=iso(start), window_end=iso(end),
                    expected=40, actual=None, complete=False, useful=None, last_useful_cycle=None)
    if result["freshness"] != "fresh":
        return result
    if type(data["runs"]) is not list or len(data["runs"]) > RUN_LIMIT or type(data["incomplete"]) is not bool:
        raise ValueError("runs")
    openings = {e["opening"]: e for e in ops.get("episodes", []) if e["opening"]}
    ticks, slots, useful = set(), set(), {}
    skips = Counter()
    failed_episodes = set()
    errors = quiet = unconfirmed = 0
    incomplete = data["incomplete"]
    for raw in data["runs"]:
        run = _tick(raw)
        at = timestamp(run["observed_at"])
        if not start <= at < end:
            continue
        if at in ticks:
            incomplete = True
            continue
        ticks.add(at)
        slots.add(int(at.timestamp()) // 2160)
        status = run["status"]
        if status == "PASS":
            ident = run["event_id"]
            episode = openings.get(ident)
            if (not episode or episode["analysis"] != "pass" or ident in useful
                    or at < timestamp(episode["opened_at"]).replace(microsecond=0)):
                unconfirmed += 1
            else:
                useful[ident] = at
        elif status == "NO_ADVISOR_CANDIDATE":
            quiet += 1
        elif status == "BLOCKED":
            errors += 1
        else:
            skips[run.get("reason", status)] += 1
            if status == "EVENT_FAILED_NO_RETRY":
                failed_episodes.add(run.get("event_id"))
            elif status in ("EVENT_HISTORY_INSUFFICIENT", "EVENT_RESERVED_UNCONFIRMED"):
                unconfirmed += 1
    if not ticks:
        result["status"] = "empty"
        return result
    complete = not incomplete and not unconfirmed and len(ticks) == len(slots) == 40
    result.update(status="error" if errors or failed_episodes else "ok" if complete else "partial",
                  failed_episodes=len(failed_episodes),
                  actual=len(ticks), complete=complete, no_event=quiet, skipped=dict(skips),
                  errors=errors, useful=len(useful), unconfirmed=unconfirmed,
                  last_useful_cycle=iso(max(useful.values())) if useful else None)
    return result


def history(data, now):
    try:
        reservations_data = data.get("reservations")
        ops = _ops(data["ops"], reservations_data if type(reservations_data) is dict else {}, now)
    except INVALID:
        ops = source(now, complete=False, active=None, resolved=None, episodes=[])
    try:
        agent = _h01(data["journal"], ops, now)
    except INVALID:
        agent = source(now, window_start=iso(now - timedelta(days=1)), window_end=iso(now),
                       expected=40, actual=None, complete=False, useful=None, last_useful_cycle=None)
    return {"h01": agent, "ops": ops}
