"""HA-6.2 offline coexistence checks. No systemd writer, timers, credentials or activation."""
from dataclasses import dataclass
from datetime import datetime, timezone
import re

from control_center import operator_inbox, snapshot
from scripts.ha1_candidate import COMMIT, IMAGE
from scripts.ha2 import schedule

UNIT = "hermes-original-gateway.service"
BOUNDED = "hermes-h01-ops-agent.service"
ACCOUNT = "hermes-gateway"
PROFILE = "/var/lib/hermes-gateway/profile"
LEDGER = "/var/lib/hermes-gateway/usage.sqlite"
AGE = operator_inbox.MAX_AGE_SECONDS


@dataclass(frozen=True)
class Version:
    release: str
    engine: str
    image: str


@dataclass(frozen=True)
class Grant:
    """Independent host-side decision, never taken from the service or agent input."""
    version: Version
    confirmed: bool
    revoked: bool
    valid_from: int
    expires: int


@dataclass(frozen=True)
class Receipt:
    """Independent measurement of the actual instance, not the current source checkout."""
    version: Version
    observed: int
    account: str
    profile: str
    ledger: str
    isolated: bool
    healthy: bool
    budget_verified: bool


@dataclass(frozen=True)
class Observation:
    observed: int
    gateway: str
    bounded: str
    receipt: Receipt | None


def observe(runner, *, observed, receipt=None):
    """Fixed read-only probes using an explicitly supplied runner in the lab."""
    return Observation(observed, snapshot.unit_state(UNIT, runner),
                       snapshot.unit_state(BOUNDED, runner), receipt)


def _pinned(version):
    return (type(version) is Version and type(version.release) is str
            and re.fullmatch("[a-f0-9]{40}", version.release) is not None
            and version.engine == COMMIT and version.image == IMAGE)


def _authorization(grant, now):
    if grant is None:
        return "off"
    if type(grant) is not Grant or grant.confirmed is not True or not _pinned(grant.version):
        return "invalid"
    if grant.revoked is not False:
        return "revoked"
    if not (type(grant.valid_from) is int and type(grant.expires) is int
            and 0 < grant.valid_from <= now < grant.expires):
        return "expired"
    return "approved"


def _fresh(stamp, now):
    return type(stamp) is int and 0 <= now - stamp <= AGE


def _check(grant, observation, now):
    auth = _authorization(grant, now)
    state = observation.gateway if observation.gateway in ("active", "inactive", "failed") else "unknown"
    receipt = observation.receipt
    fresh = _fresh(observation.observed, now)
    if state == "active":
        fresh = fresh and type(receipt) is Receipt and _fresh(receipt.observed, now)
    if state == "active" and auth != "approved":
        result = "unexpected_active"
    elif not fresh:
        result = "unverified"
    elif state == "inactive":
        if receipt is not None or auth == "invalid":
            result = "unverified"
        else:
            result = "missing" if auth == "approved" else "off"
    elif state != "active":
        result = state
    elif (receipt.version != grant.version or not _pinned(receipt.version)
          or min(receipt.observed, observation.observed) < grant.valid_from):
        result = "version_drift"
    elif (receipt.account != ACCOUNT or receipt.profile != PROFILE or receipt.ledger != LEDGER
          or receipt.isolated is not True or receipt.budget_verified is not True):
        result = "scope_drift"
    else:
        result = "ready" if receipt.healthy is True else "unhealthy"
    return dict(authorization=auth, state=state, fresh=fresh, result=result)


def _conditions(overview, observation, now):
    # A previous panel can still display eight services. Its "blocked" value
    # did not distinguish an absent unit from an unsuccessful probe.
    try:
        stamp = datetime.fromisoformat(overview["generated_at"])
        units = {row["id"]: row["state"] for row in overview["services"]}
        if stamp.tzinfo is None or not 0 <= now - stamp.timestamp() <= AGE:
            return "stale_overview"
        if units["agent"] != "inactive":
            return "legacy_not_inactive"
        if units["agent_bounded"] != "active":
            return "bounded_timer"
        if observation.bounded != "inactive":
            return "bounded_busy" if observation.bounded == "active" else "bounded_unconfirmed"
    except (ValueError, KeyError, TypeError, OverflowError):
        return "invalid_overview"
    return None


def _same_instance(before, after):
    if (type(before) is not Observation or before.gateway != after.gateway
            or type(before.observed) is not int or type(after.observed) is not int
            or after.observed <= before.observed):
        return False
    if after.gateway == "inactive":
        return before.receipt is None and after.receipt is None
    old, new = before.receipt, after.receipt
    return (type(old) is Receipt and type(new) is Receipt and old.version == new.version
            and type(old.observed) is int and type(new.observed) is int and new.observed > old.observed)


def review(overview, observation, *, grant=None, now, previous=None):
    """One offline view for snapshot, inbox and both sides of a source-only rehearsal.

    Pass the first Observation as previous for the post-check. A new source
    revision cannot change, create or renew an approved instance.
    """
    if type(now) is not int or type(observation) is not Observation:
        raise ValueError("missing_observation")
    clock = datetime.fromtimestamp(now, timezone.utc)
    status = _check(grant, observation, now)
    reason = _conditions(overview, observation, now)
    drift = previous is not None and not _same_instance(previous, observation)
    flags = []
    if drift or status["result"] not in ("ready", "off"):
        flags.append("original_gateway")
    if observation.bounded not in ("active", "inactive"):
        flags.append("bounded_worker")
    journal = operator_inbox.assemble(overview, None, now=clock, runtime_flags=tuple(flags))
    if journal["sources"]["systemd"]["status"] != "SUPPORTED":
        reason = reason or "incomplete_overview"
    if status["result"] not in ("ready", "off"):
        reason = reason or status["result"]
    if drift:
        reason = reason or "changed_during_release"
    return dict(schema="hermes-coexistence-v1", gateway=status, inbox=journal,
                check=reason or "compatible",
                next_step=("rollback" if previous is not None else "hold") if reason else "observe",
                actions_enabled=False)


def background_owner(event, job=None, *, channel=None, active=False, human_required=True):
    """Resolve the destination before any queue, budget or model operation."""
    if event == "ops_incident" and job is None:
        return "h01"
    if event == "ops_notification" and job is None:
        return "ops_alerts"
    if event == "personal_summary" and type(job) is dict:
        schedule.authorize_background(job, channel=channel, active=active, human_required=human_required)
        return "native_cron"
    raise schedule.Denied("unassigned_event")
