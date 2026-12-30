"""HA-6.1: compare recorded upstream behavior with the project consumers offline."""
from contextlib import closing
from datetime import timedelta
import json
from pathlib import Path
import shlex
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from control_center.codex_scheduler import Approval, Scheduler, ValidationError
from hermes_metadata_fts.core import SyntheticIndex, IndexDenied, sample
from hermes_skill_delta import core as skills
from ops_watch.delivery_contract import claim_one, confirm_one, stats
from ops_watch.state_store import persist
from scripts.ha1_candidate import COMMIT, IMAGE
from scripts.ha2 import schedule, snapshot
from scripts.ha2.budget import Denied
from tests import test_codex_scheduler as codex

ROOT = Path(__file__).resolve().parents[1]
AUDITS = ROOT / "docs" / "audits"
NOW = codex.BASE
INCIDENT = [{"code": "timer_inactive", "fingerprint": "ops:timer_inactive"}]


def recorded(package, scenario=None):
    """Compare only like-for-like archived runs. No new model or Gateway calls."""
    data = json.loads((AUDITS / f"HA-{package}-2026-12-29.json").read_bytes())
    run = data["cases"][scenario] if scenario else data
    probe = run["probe"]
    if (run["engine"] != COMMIT or run["id"] != IMAGE.split("@")[1]
            or run["verified"] is not True or run["containers_remaining"] != 0
            or probe["children_remaining"] != 0):
        raise ValueError("unverified_recording")
    if scenario and (probe["case"] != scenario or probe["budget"]["cost"] != "NOT_MEASURED"
                     or probe["budget"]["provider_neurons"] is not None):
        raise ValueError("incompatible_scenario")
    return probe


def summary():
    return dict(name=schedule.NAME, prompt=schedule.PROMPT, timezone=schedule.ZONE,
                provider=schedule.PROVIDER, model=schedule.MODEL, deliver="local", enabled_toolsets=[])


class Equivalence(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(TemporaryDirectory())).resolve()

    def test_dialogue_and_task_metadata_must_not_share_an_index_or_backup(self):
        one, two = recorded(2, "profile"), recorded(2, "neighbor")
        self.assertNotEqual(one["mount_ns"], two["mount_ns"])
        for run in (one, two):
            self.assertEqual((run["files_restored"], run["memory_after_delete"],
                              run["rejected_backups"]), (4, 0, 2))
        source = self.home / "source"
        for name in snapshot.FILES:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name != "state.db":
                path.write_bytes(b"fixture")
        with closing(sqlite3.connect(source / "state.db")) as db, db:
            db.execute("CREATE TABLE sessions(tag TEXT)")
            db.execute("INSERT INTO sessions VALUES('profile-only')")
        (source / "issue-index").write_bytes(b"excluded")
        blobs, trusted = snapshot.capture(source)
        restored = self.home / "restored"
        snapshot.restore(restored, blobs, trusted)
        self.assertFalse((restored / "issue-index").exists())
        with closing(sqlite3.connect((restored / "state.db").as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT tag FROM sessions").fetchall(), [("profile-only",)])
        now = int(NOW.timestamp())
        item = sample("H-demo-1157", "Матрица поиска", now=now)
        with SyntheticIndex(now=now) as index:
            self.assertEqual(index.upsert(item), "INSERTED")
            self.assertEqual(index.search("Матрица", project_id="hermes")[0]["task_id"], item["task_id"])
            with self.assertRaises(IndexDenied):
                index.upsert(dict(item, dialogue="profile-only"))
            self.assertTrue(index.remove(item["task_id"]))
            with self.assertRaises(IndexDenied):
                index.upsert(dict(item, revision=2))
        with SyntheticIndex(now=now) as restarted:
            self.assertEqual(restarted.count(), 0)

    def test_skill_activation_is_not_permission_to_accept_a_revision(self):
        self.assertEqual(recorded(2, "profile")["skill_versions"], [1, 2, 1, "disabled"])
        self.assertTrue(recorded(4)["cold_disable"])
        checks = skills.run(sha="a" * 40)
        variants = checks["variant_results"]
        self.assertEqual((variants["revised"]["correct"], variants["regressed"]["not_run"]), (12, 12))
        self.assertEqual(variants["regressed"]["verdict"], "BLOCKED")
        self.assertEqual(checks["human_review"], "REQUIRED_BEFORE_ANY_REAL_CHANGE")
        self.assertEqual(checks["model_calls"], 0)

    def test_delegation_has_neither_scheduled_nor_owner_effects(self):
        pair = recorded(2, "pair")
        self.assertEqual((pair["verified_sum"], pair["depth_denials"], pair["quota_denials"]), (30, 2, 1))
        self.assertCountEqual([c["status"] for c in recorded(2, "partial")["children"]],
                              ["failed", "completed"])
        self.assertEqual(recorded(2, "cancel")["children"][0]["status"], "interrupted")
        self.assertEqual(recorded(2, "stall")["children"][0]["status"], "failed")
        self.assertEqual(recorded(2, "forbidden")["forbidden_executions"], 0)
        actions = recorded(3)["actions"]
        self.assertEqual((actions["child_call"], actions["schedule_context"]), ("refused", "refused"))
        self.assertEqual(recorded(4)["denials"]["delegated"], 1)

    def test_delegated_sum_and_cron_cannot_substitute_for_a_codex_lease(self):
        now = NOW

        def reopen():
            return Scheduler(self.home / "queue.sqlite", repositories={codex.REPO},
                             models={"test-codex"}, clock=lambda: now.timestamp())

        queue = reopen()
        queue.initialize()
        request = dict(schema_version=1, initiator="MikeMoore1337", approval_id=codex.APPROVAL_ID,
                       requested_at=codex.at(now), expires_at=codex.at(now + timedelta(days=1)),
                       repository=codex.REPO, allowed_operations=["inspect"], model="test-codex",
                       effort="medium", resource_limits=codex.LIMITS, idempotency_key=codex.KEY)
        with self.assertRaises(ValidationError):
            queue.submit(request)
        queue.register_approval(Approval(codex.APPROVAL_ID, request["initiator"], codex.REPO, ("inspect",),
                                         "test-codex", "medium", codex.LIMITS,
                                         codex.at(now + timedelta(days=2))), verified_owner=request["initiator"])
        job_id = queue.submit(request)["job_id"]
        self.assertEqual(reopen().submit(request)["job_id"], job_id)
        with self.assertRaises(Denied):
            schedule.authorize_background(request, channel="local", active=True, human_required=False)
        lease = queue.claim("synthetic-worker-01")
        self.assertIsNone(reopen().claim("synthetic-worker-02"))
        verdict = queue.assess(job_id, "synthetic-worker-01", lease["fencing_token"], codex.snapshot(now))
        self.assertEqual(verdict["decision"], "ALLOW")
        # No model call. Simulate an interrupted worker after recording a possible start.
        now += timedelta(seconds=61)
        self.assertEqual(reopen().recover()["uncertain_blocked"], 1)
        self.assertEqual(reopen().get(job_id)["status"], "blocked")
        self.assertIsNone(reopen().claim("synthetic-worker-02"))

    def test_same_lost_ack_requires_different_delivery_policies(self):
        cron = recorded(2, "schedule")
        self.assertEqual((cron["local_deliveries"], cron["acknowledged"], cron["unknown_paused"],
                          cron["active_schedules"]), (2, 1, 1, 0))
        schedule.authorize_background(summary(), channel="local", active=True, human_required=False)
        with self.assertRaises(Denied):
            schedule.authorize_background(dict(summary(), deliver="telegram"), channel="local",
                                          active=True, human_required=False)
        sink = self.home / "local"
        sink.mkdir()
        schedule.receive(sink, "2030-01-01T10:00:00+03:00", "Sum 30")
        with self.assertRaises(FileExistsError):
            schedule.receive(sink, "2030-01-01T07:00:00+00:00", "Sum 30")
        # Same failure in an incident outbox. No transport is installed or opened.
        outbox = self.home / "ops"
        outbox.mkdir(mode=0o700)
        persist(outbox, [], lambda: [], observed=NOW)
        for _ in range(2):
            persist(outbox, INCIDENT, lambda: [], observed=NOW)
        first = claim_one(outbox, now=NOW)
        self.assertIsNone(claim_one(outbox, now=NOW + timedelta(seconds=1)))
        later = NOW + timedelta(seconds=91)
        second = claim_one(outbox, now=later)
        self.assertEqual((second["event_id"], second["attempt"]), (first["event_id"], 2))
        self.assertNotEqual(first["lease_token"], second["lease_token"])
        confirm_one(outbox, event_id=second["event_id"], lease_token=second["lease_token"],
                    telegram_message_id=73, now=later)
        self.assertIsNone(claim_one(outbox, now=later + timedelta(hours=1)))
        self.assertEqual((stats(outbox)["total"], stats(outbox)["acknowledged"]), (1, 1))
        self.assertEqual(len(list(sink.iterdir())), 1)

    def test_single_timer_and_single_consumer_per_project_action(self):
        # Count repo declarations, not the live systemd state. Include implicit timer targets.
        deploy = ROOT / "deploy"
        commands = {}
        for path in deploy.rglob("*.service"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.startswith("ExecStart="):
                    commands.setdefault(path.name, []).append(shlex.split(line.split("=", 1)[1]))
        targets = []
        for path in deploy.rglob("*.timer"):
            explicit = [s[5:] for s in path.read_text(encoding="utf-8").splitlines() if s.startswith("Unit=")]
            targets.extend(explicit or [path.with_suffix(".service").name])
        for unit, module in (("hermes-codex-scheduler", "control_center.codex_scheduler_worker"),
                             ("hermes-h01-ops-agent", "scripts.h01_ops_agent_service"),
                             ("hermes-ops-alerts", "ops_watch.telegram_dispatch"),
                             ("hermes-ops-watch", "ops_watch.collector")):
            with self.subTest(module=module):
                consumers = [name for name, entries in commands.items() for args in entries
                             if any(args[i:i+2] == ["-m", module] for i in range(len(args)))]
                self.assertEqual(consumers, [unit + ".service"])
                self.assertEqual(targets.count(consumers[0]), 1)
