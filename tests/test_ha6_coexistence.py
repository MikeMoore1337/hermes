"""Source-only HA-6.2 exercises. No remote, host probes, service startup or model."""
from dataclasses import replace
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from control_center import operator_inbox, snapshot
from ops_watch.delivery_contract import claim_one, confirm_one, stats
from ops_watch.state_store import persist
from scripts import h01_ops_agent_service as h01
from scripts import ha6_coexistence as policy
from scripts.ha2.budget import Budget, Denied, MODEL, Snapshot
from tests import test_production_deploy_behavior as rehearsal
from tests.test_ha6_equivalence import summary

NOW = 1_798_500_000
CLOCK = datetime.fromtimestamp(NOW, timezone.utc)
VERSION = policy.Version("b"*40, policy.COMMIT, policy.IMAGE)
GRANT = policy.Grant(VERSION, True, False, NOW-1000, NOW+300)
RECEIPT = policy.Receipt(VERSION, NOW, policy.ACCOUNT, policy.PROFILE, policy.LEDGER, True, True, True)
LEGACY = "hermes-agent-sandbox.service"


def systemd(gateway="inactive", *, legacy="inactive", bounded="inactive", timer="active"):
    states = {policy.UNIT: gateway, LEGACY: legacy, policy.BOUNDED: bounded,
              "hermes-h01-ops-agent.timer": timer}

    def show(argv, **kwargs):
        if argv[:-1] != ["systemctl", "show", "--no-pager", "--property=ActiveState", "--property=LoadState"]:
            raise AssertionError("unexpected operation")
        state = states.get(argv[-1], "active")
        if state == "timeout":
            raise subprocess.TimeoutExpired(argv, 3)
        return subprocess.CompletedProcess(argv, 0, f"LoadState=loaded\nActiveState={state}\n")
    return show


class Coexistence(unittest.TestCase):
    def setUp(self):
        for name in ("read_github_observe_feed", "read_public_projects_feed",
                     "read_engineering_feed", "read_owner_view"):
            self.enterContext(patch.object(snapshot, name, return_value=None))

    def capture(self, state="inactive", receipt=None, *, stamp=NOW, **options):
        fake = systemd(state, **options)
        overview = snapshot.collect(fake, now=datetime.fromtimestamp(stamp, timezone.utc))
        observation = policy.observe(fake, observed=stamp, receipt=receipt)
        return overview, observation

    def test_default_and_allowed_matrix_does_not_change_legacy_view(self):
        for state, grant, receipt, expected in (
            ("inactive", None, None, "off"),
            ("inactive", GRANT, None, "missing"),
            ("inactive", None, RECEIPT, "unverified"),
            ("active", None, RECEIPT, "unexpected_active"),
            ("active", replace(GRANT, confirmed=1), RECEIPT, "unexpected_active"),
            ("active", replace(GRANT, revoked=True), RECEIPT, "unexpected_active"),
            ("active", replace(GRANT, expires=NOW), RECEIPT, "unexpected_active"),
            ("active", GRANT, RECEIPT, "ready"),
            ("active", GRANT, None, "unverified"),
            ("active", GRANT, replace(RECEIPT, healthy=False), "unhealthy"),
            ("failed", GRANT, None, "failed"),
            ("timeout", None, None, "unknown"),
            ("activating", GRANT, None, "unknown"),
        ):
            with self.subTest(state=state, expected=expected):
                snap, obs = self.capture(state, receipt)
                before = json.dumps(snap, sort_keys=True)
                out = policy.review(snap, obs, grant=grant, now=NOW)
                self.assertEqual(out["gateway"]["result"], expected)
                ok = expected in ("off", "ready")
                self.assertEqual(out["check"] == "compatible", ok)
                alerts = [e for e in out["inbox"]["events"] if e["event_id"] == "systemd:original_gateway"]
                self.assertEqual([e["severity"] for e in alerts], [] if ok else ["critical"])
                self.assertIs(out["actions_enabled"], False)
                self.assertIs(snap["agent_runtime"]["full_agent_allowed"], False)
                if ok:
                    self.assertEqual(out["inbox"], operator_inbox.assemble(snap, None, now=CLOCK))
                self.assertEqual(json.dumps(snap, sort_keys=True), before)
                self.assertNotIn(policy.PROFILE, str(out))
                self.assertNotIn(VERSION.release, str(out))

    def test_version_identity_age_and_budget_cannot_be_substituted(self):
        for changes in (dict(version=replace(VERSION, engine="a"*40)),
                        dict(version=replace(VERSION, image="other")),
                        dict(version=replace(VERSION, release="c"*40)),
                        dict(account="hermes-agent"), dict(profile=str(h01.STATE)),
                        dict(ledger=str(h01.STATE / "state.json")), dict(isolated=1),
                        dict(observed=NOW-policy.AGE-1), dict(observed=NOW+1),
                        dict(budget_verified=False)):
            with self.subTest(change=list(changes)):
                args = self.capture("active", replace(RECEIPT, **changes))
                self.assertEqual(policy.review(*args, grant=GRANT, now=NOW)["next_step"], "hold")
        snap, obs = self.capture("active", RECEIPT)
        for grant in (replace(GRANT, valid_from=NOW+1),
                      replace(GRANT, version=replace(VERSION, image="other"))):
            self.assertEqual(policy.review(snap, obs, grant=grant, now=NOW)["next_step"], "hold")
        later = NOW + policy.AGE + 1
        stale = policy.review(snap, obs, grant=GRANT, now=later)
        self.assertEqual(stale["check"], "stale_overview")
        self.assertIs(stale["gateway"]["fresh"], False)
        self.assertEqual(stale["inbox"]["sources"]["systemd"]["status"], "STALE")

    def test_unrestricted_service_always_denied_and_bounded_service_independent(self):
        for override, reason in ((dict(legacy="active"), "legacy_not_inactive"),
                                 (dict(legacy="timeout"), "legacy_not_inactive"),
                                 (dict(timer="failed"), "bounded_timer"),
                                 (dict(bounded="active"), "bounded_busy"),
                                 (dict(bounded="failed"), "bounded_unconfirmed"),
                                 (dict(bounded="timeout"), "bounded_unconfirmed")):
            with self.subTest(override=override):
                snap, obs = self.capture("active", RECEIPT, **override)
                out = policy.review(snap, obs, grant=GRANT, now=NOW)
                self.assertEqual(out["gateway"]["result"], "ready")
                self.assertEqual(out["check"], reason)
                if override.get("legacy") == "active":
                    active = [e for e in out["inbox"]["events"] if e["event_id"] == "systemd:agent"]
                    self.assertEqual([e["severity"] for e in active], ["critical"])
        snap, obs = self.capture()
        snap["services"][-1]["state"] = "blocked"
        self.assertEqual(policy.review(snap, obs, now=NOW)["next_step"], "hold")

    def test_new_source_neither_starts_gateway_nor_renews_a_receipt(self):
        _, old = self.capture()
        ready = self.capture("active", replace(RECEIPT, observed=NOW+1), stamp=NOW+1)
        changed = policy.review(*ready, grant=GRANT, now=NOW+1, previous=old)
        self.assertEqual(changed["next_step"], "rollback")
        _, old = self.capture("active", RECEIPT)
        for args in (self.capture("active", RECEIPT, stamp=NOW+1),
                     self.capture("failed", stamp=NOW+1), self.capture(stamp=NOW+1),
                     self.capture("active", RECEIPT, stamp=NOW+1, legacy="active")):
            decision = policy.review(*args, grant=GRANT, now=NOW+1, previous=old)
            self.assertEqual(decision["next_step"], "rollback")
        self.assertEqual(policy.review(*ready, grant=GRANT, now=NOW+1, previous=old)["check"],
                         "compatible")
        revoked = replace(GRANT, revoked=True)
        self.assertEqual(policy.review(*ready, grant=revoked, now=NOW+1)["next_step"], "hold")
        fallback = self.capture(stamp=NOW+2)
        self.assertEqual(policy.review(*fallback, grant=revoked, now=NOW+2)["check"], "compatible")

    def test_pinned_gateway_survives_source_rehearsal_without_service_changes(self):
        before, first = self.capture("active", RECEIPT)
        self.assertEqual(policy.review(before, first, grant=GRANT, now=NOW)["check"], "compatible")
        host = rehearsal.ProductionDeployBehavior()
        self.addCleanup(host.doCleanups)
        host.setUp()
        result = host.deploy()
        self.assertEqual(result.returncode, 0, result.stderr.decode()[:250])
        receipt = host.base / "releases" / ("main-" + host.sha) / ".deployment-receipt.txt"
        self.assertIn("RESIDENT_ACTIVATED=no", receipt.read_text().splitlines())
        self.assertNotEqual(host.sha, VERSION.release)
        calls = [json.loads(line) for line in (host.dir / "systemctl-calls.jsonl").read_text().splitlines()]
        self.assertEqual([x for x in calls if x[0] != "is-active"],
                         [["restart", "hermes-control-center.service"]])
        after = self.capture("active", replace(RECEIPT, observed=NOW+10), stamp=NOW+10)
        checked = policy.review(*after, grant=GRANT, now=NOW+10, previous=first)
        self.assertEqual(checked["check"], "compatible")
        self.assertIs(checked["actions_enabled"], False)

    def test_legacy_overview_cannot_inject_or_silence_a_runtime_alarm(self):
        snap, obs = self.capture("active", RECEIPT, legacy="active")
        snap["runtime_flags"] = ["PRIVATE"]
        snap["gateway"] = {"approved": True}
        result = policy.review(snap, obs, now=NOW)
        ids = [e["event_id"] for e in result["inbox"]["events"]]
        self.assertEqual(ids.count("systemd:original_gateway"), 1)
        self.assertEqual(ids.count("systemd:agent"), 1)
        self.assertNotIn("PRIVATE", str(result))
        self.assertEqual(result["inbox"]["summary"]["critical"], 2)

    def test_one_synthetic_incident_reservation_and_delivery_across_gateway_revocation(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        ops, state = root / "ops", root / "h01"
        ops.mkdir(mode=0o700)
        gateway = root / "gateway"
        gateway.mkdir(mode=0o700)
        book = Budget(gateway / "usage.sqlite")
        book.provision()
        quota = Snapshot(observed=NOW, attempts=1, available=20, protected=10,
                         per_attempt=5, free_confirmed=True)
        book.preflight("schedule", MODEL, quota, NOW)
        self.enterContext(patch.multiple(h01, STATE=state, OPS_DATA=ops, verify_host=Mock(),
                                         verify_credentials=Mock(), safe_image=Mock(return_value="fixture")))
        self.enterContext(patch.object(h01, "datetime")).now.return_value = CLOCK
        model = self.enterContext(patch.object(h01, "model_once", return_value={
            "status": "PASS", "quality": "PASS", "result": {}}))
        persist(ops, [], lambda: [], observed=CLOCK)
        event = [{"code": "drain_failures", "fingerprint": "ops:drain_failures"}]
        for grant in (GRANT, replace(GRANT, revoked=True), None):
            persist(ops, event, lambda: [], observed=CLOCK)
            if grant is not None and not grant.revoked:
                view = self.capture("active", RECEIPT)
            else:
                book.disable()
                with self.assertRaises(Denied):
                    book.preflight("schedule", MODEL, quota, NOW)
                view = self.capture()
            self.assertEqual(policy.review(*view, grant=grant, now=NOW)["check"], "compatible")
            self.assertEqual(policy.background_owner("ops_incident"), "h01")
            h01.run()
            self.assertEqual(policy.background_owner("ops_notification"), "ops_alerts")
            claim = claim_one(ops, now=CLOCK)
            if claim:
                confirm_one(ops, event_id=claim["event_id"], lease_token=claim["lease_token"],
                            telegram_message_id=74, now=CLOCK + timedelta(seconds=1))
        self.assertEqual(model.call_count, 1)
        self.assertEqual(stats(ops)["acknowledged"], 1)
        self.assertEqual(stats(ops)["total"], 1)
        self.assertEqual(book.report()["local_attempts"], 0)
        access = dict(channel="local", active=True, human_required=False)
        self.assertEqual(policy.background_owner("personal_summary", summary(), **access), "native_cron")
        for name, job in (("personal_summary", event[0]), ("ops_incident", summary()), ("unknown", None)):
            with self.assertRaises(Denied):
                policy.background_owner(name, job, **access)
        with self.assertRaises(Denied):
            policy.background_owner("personal_summary", summary())
