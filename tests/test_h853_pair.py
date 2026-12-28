"""#853 synthetic admission, identity, interruption and rollback tests."""
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import sqlite3
import tarfile
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import h853_pair_plan as plan
from scripts import h853_pair_transition as tx
from scripts import h853_recovery_window as window
from scripts.h853_pair_plan import gc, host, legacy, pair, v2

OLD = ("a"*64, "b"*64)
NEW = ("c"*64, "d"*64)
SESSIONS = ("e"*64, "f"*64)
APPROVAL = "1"*64
LOGS = {"Type": "json-file", "Config": {"max-file": "3", "max-size": "10m"}}


class Admission(unittest.TestCase):
    def test_risk_scope_does_not_authorize_deployment(self):
        path = Path(__file__).resolve().parents[1] / "docs/security/h853-625ce2b8-cve-dispositions.json"
        ledger = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(ledger["evidence"]["image_id"], plan.CONFIG)
        self.assertCountEqual([row["id"] for row in ledger["cves"]], tx.RISK)
        self.assertEqual(sum(r["baseline_records"] for r in ledger["cves"]), 30)
        self.assertEqual(ledger["owner_approval"], "NOT_GRANTED")
        self.assertEqual(ledger["scope"], "DISPOSABLE_BRC_RELAY_OCI_ONLY")

    def test_candidate_dispatcher_is_a_single_pinned_regular_file(self):
        data = b"x"*21432
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            entry = tarfile.TarInfo(Path(tx.MODULE).name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
        with patch.object(host, "docker", return_value=buffer.getvalue()) as docker:
            with self.assertRaisesRegex(ValueError, "MODULE_DRIFT"):
                tx.check_module(NEW[0])
            with patch.object(tx, "MODULE_SHA", pair.digest(data)):
                tx.check_module(NEW[0])
            docker.assert_called_with("cp", NEW[0] + ":" + tx.MODULE, "-")

    def test_capacity_checks_all_filesystems_and_sqlite_bound(self):
        with patch.object(legacy, "DB") as db, patch.object(os, "statvfs") as stats:
            db.stat.return_value.st_size = 16 << 20
            sufficient = Mock(f_bavail=plan.RESERVE + (256 << 20), f_frsize=1)
            stats.return_value = sufficient
            self.assertEqual(plan.capacity(), sufficient.f_bavail)
            stats.side_effect = [sufficient]*4 + [Mock(f_bavail=sufficient.f_bavail-1, f_frsize=1)]
            with self.assertRaisesRegex(ValueError, "DISK_RESERVE"):
                plan.capacity()
            db.stat.return_value.st_size += 1
            with self.assertRaisesRegex(ValueError, "DATABASE_SIZE"):
                plan.capacity()

    def test_rollback_headroom_is_separate_and_keeps_full_reserve(self):
        with patch.object(legacy, "DB") as db, patch.object(os, "statvfs") as stats:
            db.stat.return_value.st_size = 16 << 20
            floor = plan.RESERVE + (192 << 20)
            stats.return_value = Mock(f_bavail=floor, f_frsize=1)
            with self.assertRaisesRegex(ValueError, "DISK_RESERVE"):
                plan.capacity()
            self.assertEqual(plan.capacity(recovery=True), floor)
            stats.return_value.f_bavail -= 1
            with self.assertRaisesRegex(ValueError, "DISK_RESERVE"):
                plan.capacity(recovery=True)

    def test_plan_is_read_only_without_approval_or_image(self):
        with (patch.object(plan, "owner_host"), patch.object(gc, "locked") as lock,
              patch.object(plan, "inspect_source", return_value=(OLD, 8)),
              patch.object(plan, "capacity", return_value=8 << 30),
              patch.object(plan, "candidate") as image, patch.object(host, "docker") as docker):
            result = plan.plan()
            self.assertFalse(result["activation"] or result["approved"])
            lock.assert_called_once_with(apply=False)
            image.assert_not_called()
            docker.assert_not_called()

    def test_missing_or_unapproved_candidate(self):
        proof = dict(schema=2, os_package_count=88)
        with (patch.object(gc, "private_dir"), patch.object(plan.bundle, "verify", return_value=proof),
              patch.object(plan.up, "candidate_runtime_image") as resolve,
              patch.object(plan.up, "candidate_gate") as gate):
            for digest in (plan.CONFIG, plan.MANIFEST):
                resolve.return_value = ({}, digest)
                self.assertEqual(plan.candidate(), digest)
                gate.assert_called_with({}, digest)
            resolve.return_value = ({}, host.IMAGE)
            with self.assertRaisesRegex(ValueError, "RUNTIME_DIGEST"):
                plan.candidate()

    def test_history_replays_both_generations_and_rejects_drift(self):
        snap, review, owner = {"items": {}}, {"groups": [{}]}, {"generation": 2}
        chain = (b"", b"first", b'{"inventory":{"relay":1}}')
        final = plan.rotation.commitment(owner, chain[2])
        observed = {"items": {"relay": 1}}
        data = {"committed-2": final, "prepared-2": v2.encode(owner)}
        with (patch.object(plan.rotation, "present", return_value=False),
              patch.object(gc, "private_json", side_effect=[snap, review, owner]*3),
              patch.object(plan.rotation, "proposal", return_value=chain),
              patch.object(plan.rotation, "verify_previous") as replay,
              patch.object(pair, "private_record", side_effect=lambda path: data[path.name]),
              patch.object(plan, "SECOND", pair.digest(final)),
              patch.object(plan, "INVENTORY", v2.fingerprint(observed)),
              patch.object(plan.rotation, "collect", return_value=(observed,))):
            plan.history()
            replay.assert_called_with(owner, review["groups"][0], chain[1])
            observed["items"].clear()
            with self.assertRaisesRegex(ValueError, "INVENTORY_DRIFT"):
                plan.history()
            data["committed-2"] += b" "
            with self.assertRaisesRegex(ValueError, "SECOND_RECEIPT_DRIFT"):
                plan.history()

    def test_scoped_decision_and_recovery_only_after_window(self):
        doc = dict(scope="h853-single-pair-no-enrollment", start_utc=1000, release="5"*40,
                   source=plan.OCI_SOURCE, archive=plan.ARCHIVE, config=plan.CONFIG,
                   runtime=plan.MANIFEST, inventory=plan.INVENTORY, before=plan.PAIR,
                   wss=plan.PROXY_SHA, clients=v2.fingerprint(SESSIONS),
                   trivy="f30be528e1a9a4e45a4acde47e1fabcc0ea433667bacfc3bbe54a5e485febcfb",
                   triage=tx.TRIAGE, accepted_residual_cves=list(tx.RISK), security_qa_approved=True,
                   authorize_switch_and_rollback=True)
        with (patch.object(gc, "private_json", return_value=doc),
              patch.object(plan.rotation, "installed_release", return_value=True),
              patch.object(tx, "RELEASE") as release,
              patch.object(tx.time, "time", return_value=1000) as now):
            release.read_text.return_value = doc["release"]
            self.assertEqual(tx.decision(plan.MANIFEST, SESSIONS), v2.fingerprint(doc))
            for changes in (dict(secure=True), dict(accepted_residual_cves=[]),
                            dict(authorize_switch_and_rollback=1), dict(wss="other")):
                with patch.dict(doc, changes), self.assertRaisesRegex(ValueError, "OWNER_DECISION"):
                    tx.decision(plan.MANIFEST, SESSIONS)
            with self.assertRaisesRegex(ValueError, "OWNER_DECISION"):
                tx.decision(plan.MANIFEST, SESSIONS[:1])
            now.return_value = 4300
            with self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
                tx.decision(plan.MANIFEST, SESSIONS)
            tx.decision(plan.MANIFEST, SESSIONS, recovering=True)

    def test_no_docker_create_without_admission(self):
        with (patch.object(plan, "owner_host"), patch.object(gc, "locked"),
              patch.object(plan, "candidate", return_value=plan.MANIFEST),
              patch.object(plan, "inspect_source", return_value=(OLD, 2)),
              patch.object(tx, "decision", side_effect=ValueError("DENIED")),
              patch.object(tx.owner, "create") as create, patch.object(legacy, "snapshot") as backup):
            reader = Mock()
            reader.online_fingerprints.return_value = SESSIONS
            with self.assertRaisesRegex(ValueError, "DENIED"):
                tx.execute(reader)
            create.assert_not_called()
            backup.assert_not_called()

    def test_proxy_keeps_mixed_mounts_and_joins_new_id(self):
        labels = {"com.hermes.h454.request": "9"*64, "com.hermes.h454.role": "wss-proxy"}
        relay, proxy = tx.args(plan.MANIFEST, NEW[0], labels)
        self.assertEqual(relay[-1], plan.MANIFEST)
        self.assertIn("container:" + NEW[0], proxy)
        for args, name in zip((relay, proxy), pair.NAMES):
            self.assertEqual(args[:4], ["create", "--pull=never", "--name", name + "-h853-staged"])
        for path in (plan.PROXY, plan.ROUTE):
            self.assertIn(f"type=bind,src={path},dst=/run/h454-wss/{path.name},readonly", proxy)

    def test_reconnect_retries_rotation_but_rejects_extra_devices_and_invalid_frames(self):
        reader = Mock()
        reader.healthy.return_value = True
        live = [dict(Id=i, Image=host.IMAGE, HostConfig={'LogConfig': LOGS}, State={"Status": "running"}) for i in OLD]
        with (patch.object(host, "inspect", side_effect=lambda n: live[pair.NAMES.index(n)]),
              patch.object(plan, "check_proxy"), patch.object(plan.up, "current_gate", return_value=host.IMAGE),
              patch.object(legacy, "devices", return_value=2) as count, patch.object(tx.time, "sleep"),
              patch.object(tx.time, "monotonic") as clock):
            clock.side_effect = [0, 1, 1.1, 2, 2.5]
            reader.online_fingerprints.side_effect = [ValueError("INCOMPLETE_LIST"), SESSIONS]
            tx.reconnect(reader, OLD, list(SESSIONS), host.IMAGE)
            self.assertEqual(reader.online_fingerprints.call_count, 2)
            clock.side_effect = [0, 1, 121]
            reader.online_fingerprints.side_effect = [ValueError("STALE_SAMPLE")]
            with self.assertRaisesRegex(ValueError, "STALE_SAMPLE"):
                tx.reconnect(reader, OLD, SESSIONS, host.IMAGE)
            for total in (2, 3):
                clock.side_effect = [0, 1, 121]
                count.return_value = total
                reader.online_fingerprints.side_effect = [SESSIONS + ("a"*64,)]
                with self.assertRaisesRegex(ValueError, "RECONNECT_REQUIRED"):
                    tx.reconnect(reader, OLD, SESSIONS, host.IMAGE)

    def test_matching_device_count_cannot_substitute_another_identity(self):
        reader = Mock()
        reader.healthy.return_value = True
        reader.online_fingerprints.return_value = (SESSIONS[0], "0"*64)
        with (patch.object(host, "inspect", side_effect=[dict(Id=i, Image=host.IMAGE, HostConfig={'LogConfig': LOGS},
                    State={"Status": "running"}) for i in OLD]),
              patch.object(plan, "check_proxy"), patch.object(plan.up, "current_gate", return_value=host.IMAGE),
              patch.object(legacy, "devices", return_value=2), patch.object(tx.time, "sleep"),
              patch.object(tx.time, "monotonic", side_effect=[0, 1, 121])):
            with self.assertRaisesRegex(ValueError, "RECONNECT_REQUIRED"):
                tx.reconnect(reader, OLD, SESSIONS, host.IMAGE)


@unittest.skipUnless(os.name == "posix", "offline POSIX snapshot")
class Backup(unittest.TestCase):
    def test_real_disposable_rehearsal_and_password_drift(self):
        from tests.test_h15_brc_state_rollback_guard import SCHEMA
        with tempfile.TemporaryDirectory() as root:
            db, backups = Path(root) / "fixture.sqlite", Path(root) / "backups"
            backups.mkdir(mode=0o700)
            with sqlite3.connect(db) as connection:
                connection.executescript(SCHEMA)
                connection.execute("INSERT INTO users VALUES ('u', 'owner', 'old')")
            connection.close()
            with (patch.object(legacy, "DB", db), patch.object(legacy, "BACKUPS", backups),
                  patch.object(plan, "capacity")):
                original = Path(legacy.snapshot())
                record = dict(backup=original.name, backup_sha=pair.digest(original.read_bytes()))
                tx.auth_check(record)
                with sqlite3.connect(db) as connection:
                    connection.execute("UPDATE users SET password_hash='changed'")
                connection.close()
                changed = pair.digest(db.read_bytes())
                with self.assertRaisesRegex(tx.guard.CredentialRegressionDenied, "STALE_SECURITY_STATE"):
                    tx.auth_check(record)
                self.assertEqual(pair.digest(db.read_bytes()), changed)
                self.assertEqual(pair.digest(original.read_bytes()), record["backup_sha"])


class Switch(unittest.TestCase):
    def setUp(self):
        self.record = dict(old=OLD, new=NEW, image=plan.MANIFEST, clients=SESSIONS, approval=APPROVAL)
        self.journal = Mock()
        self.objects, self.events = {}, []
        self.failure = None
        keys = ("ReadonlyRootfs Privileged CapAdd CapDrop SecurityOpt PidsLimit Memory NanoCpus "
                "Devices PortBindings Binds RestartPolicy PidMode UsernsMode IpcMode LogConfig").split()
        for ids, suffix, status in [(OLD, "", "running"), (NEW, "-h853-staged", "created")]:
            for i, (name, identity) in enumerate(zip(pair.NAMES, ids)):
                cfg = dict.fromkeys(keys)
                cfg.update(LogConfig=deepcopy(LOGS), NetworkMode="hermes-brc-internal" if not i else "container:" + ids[0],
                           ReadonlyRootfs=True, Privileged=False, CapDrop=["ALL"],
                           SecurityOpt=["no-new-privileges"], RestartPolicy={"Name":"unless-stopped"})
                mounts = []
                if i:
                    for p in (plan.PROXY, plan.ROUTE, *(pair.ROOT.parent / "hermes-h454-wss-tls" / key
                                                      for key in ("relay.key", "relay.crt"))):
                        mounts.append(dict(Destination="/run/h454-wss/" + p.name, Source=str(p),
                                           Type="bind", RW=False))
                image = host.IMAGE if ids == OLD else plan.MANIFEST
                self.objects[identity] = dict(Id=identity, Name="/" + name + suffix,
                        Image=pair.IMAGES[1] if i else image, Mounts=mounts, HostConfig=cfg,
                        Config=dict(User="65534:65534", Entrypoint=[], Cmd=[], WorkingDir="/opt/brc",
                                    Env=[], Labels={tx.LABEL: APPROVAL}),
                        State=dict(Status=status, Paused=False))
        self.start = deepcopy(self.objects)
        def lookup(path):
            return dict(prepared=v2.encode(self.record), relay=NEW[0].encode(),
                        proxy=NEW[1].encode())[path.name]
        self.enterContext(patch.object(pair, "private_record", side_effect=lookup))
        self.enterContext(patch.object(plan.rotation, "present", return_value=False))
        self.enterContext(patch.object(plan, "PAIR", pair.digest(("\n".join(OLD)+"\n").encode())))
        self.enterContext(patch.object(plan, "artifacts"))
        self.enterContext(patch.object(tx, "check_module"))
        self.enterContext(patch.object(gc, "sync_dir"))
        self.enterContext(patch.object(host, "docker", side_effect=self.docker))
        self.enterContext(patch.object(host, "inspect", side_effect=lambda i: self.objects[i]))
        self.enterContext(patch.object(tx, "decision", return_value=APPROVAL))
        self.enterContext(patch.object(plan, "capacity"))
        self.guard = self.enterContext(patch.object(tx, "auth_check"))
        self.probe = self.enterContext(patch.object(tx, "reconnect"))

    def docker(self, verb, *params):
        self.assertIn(verb, ("start", "stop", "rename"))
        identity = params[0] if verb == "rename" else params[-1]
        obj = self.objects[identity]
        if verb == "rename":
            target = "/" + params[1]
            self.assertNotIn("-h371-", target)
            self.assertNotIn(target, [o["Name"] for o in self.objects.values()])
            obj["Name"] = target
        else:
            obj["State"]["Status"] = {"start":"running", "stop":"exited"}[verb]
        self.events.append((verb, identity))
        if len(self.events) == self.failure:
            raise OSError("interrupted")

    def test_each_of_eight_interrupted_docker_steps_restores_existing_pair(self):
        for index in range(1, 9):
            with self.subTest(step=index):
                self.objects = deepcopy(self.start)
                self.events.clear()
                self.failure = index
                with self.assertRaisesRegex(OSError, "interrupted"):
                    tx.switch(None, self.journal, self.record)
                for key in OLD:
                    self.assertEqual(self.objects[key], self.start[key])
                for key in NEW:
                    self.assertNotEqual(self.objects[key]["State"]["Status"], "running")
                    self.assertEqual(self.objects[key]["Name"], self.start[key]["Name"])
                self.assertEqual(self.journal._append.call_args.args[0], "restored")

    def test_rollback_stops_restart_loop_of_each_admitted_candidate(self):
        for identity in NEW:
            with self.subTest(role=NEW.index(identity)):
                self.objects = deepcopy(self.start)
                self.events.clear()
                def fail(reader, ids, sessions, image):
                    if ids == NEW:
                        self.objects[identity]["State"]["Status"] = "restarting"
                        raise ValueError("RUNNING_PAIR")
                self.probe.side_effect = fail
                with self.assertRaisesRegex(ValueError, "RUNNING_PAIR"):
                    tx.switch(None, self.journal, self.record)
                self.assertEqual([i for v, i in self.events if v == "stop"], [*reversed(OLD), *reversed(NEW)])
                self.assertEqual(self.objects[identity]["State"]["Status"], "exited")
                self.assertEqual([self.objects[i] for i in OLD], [self.start[i] for i in OLD])
                self.guard.assert_called_with(self.record, recovery=True)
                self.assertEqual(self.journal._append.call_args.args[0], "restored")

    def test_restarting_is_not_an_initial_or_legacy_or_old_pair_state(self):
        self.objects[NEW[0]]["State"]["Status"] = "restarting"
        with self.assertRaisesRegex(ValueError, "PAIR_STATE"):
            tx.verify_ids(self.record, staged=True)
        self.objects[OLD[0]]["State"]["Status"] = "restarting"
        with self.assertRaisesRegex(ValueError, "PAIR_STATE"):
            tx.verify_ids(self.record)
        self.objects[NEW[0]]["Name"] = "/" + pair.NAMES[0]
        actions = pair.PairContainers(host.docker, host.inspect, OLD, NEW)
        with self.assertRaisesRegex(ValueError, "AMBIGUOUS_CONTAINER"):
            actions.unstage(NEW[0])
        self.assertFalse(self.events)

    def test_no_commit_if_proxy_dies_during_final_rehearsal(self):
        def exit_proxy(record, *, recovery=False):
            if not recovery:
                self.objects[NEW[1]]["State"]["Status"] = "exited"
        def inspect_after_backup(reader, ids, sessions, image):
            if any(self.objects[i]["State"]["Status"] != "running" for i in ids):
                raise ValueError("RUNNING_PAIR")
        self.probe.side_effect = inspect_after_backup
        self.guard.side_effect = exit_proxy
        with self.assertRaisesRegex(ValueError, "RUNNING_PAIR"):
            tx.switch(None, self.journal, self.record)
        self.assertEqual(self.journal._append.call_args.args[0], "restored")
        self.assertEqual(self.probe.call_count, 3)

    def test_commit_and_no_second_switch_on_final_fsync_error(self):
        self.journal._append.side_effect = [None, OSError("fsync")]
        with self.assertRaisesRegex(OSError, "fsync"):
            tx.switch(None, self.journal, self.record)
        self.assertEqual([(v, i) for v, i in self.events if v != "rename"],
                         [("stop", OLD[1]), ("stop", OLD[0]), ("start", NEW[0]), ("start", NEW[1])])
        self.assertEqual(self.journal._append.call_args.args[0], "committed")

    def test_reconnect_timeout_restores_old_pair_and_verifies_original_sessions(self):
        self.probe.side_effect = [ValueError("RECONNECT_REQUIRED"), None]
        with self.assertRaisesRegex(ValueError, "RECONNECT_REQUIRED"):
            tx.switch(None, self.journal, self.record)
        self.probe.assert_called_with(None, OLD, SESSIONS, host.IMAGE)
        self.assertEqual(self.journal._append.call_args.args[0], "restored")

    def test_successful_commit_preserves_both_old_containers(self):
        tx.switch(None, self.journal, self.record)
        self.assertEqual(self.journal._append.call_args.args[0], "committed")
        for i in OLD:
            self.assertTrue(self.objects[i]["Name"].endswith("-h853-rollback"))
            self.assertEqual(self.objects[i]["State"]["Status"], "exited")
        self.probe.assert_called_with(None, NEW, SESSIONS, plan.MANIFEST)

    def test_policy_drift_stops_before_parking(self):
        for key, value in (("Tmpfs", {"/extra":"rw"}), ("Privileged", True)):
            with patch.dict(self.objects[NEW[1]]["HostConfig"], {key:value}):
                with self.assertRaises(ValueError):
                    tx.switch(None, self.journal, self.record)
        with patch.dict(self.objects[NEW[1]]["Config"], {"Env":["extra"]}):
            with self.assertRaisesRegex(ValueError, "CONTAINER_POLICY"):
                tx.switch(None, self.journal, self.record)
        self.assertFalse(self.events)

    def test_auth_failure_and_completed_admission_prevent_replay(self):
        self.guard.side_effect = tx.guard.CredentialRegressionDenied("STALE_SECURITY_STATE")
        with self.assertRaises(tx.guard.CredentialRegressionDenied):
            tx.rollback(None, self.journal, self.record)
        with patch.object(plan.rotation, "present", return_value=True):
            with self.assertRaisesRegex(ValueError, "NO_PENDING_TRANSACTION"):
                tx.rollback(None, self.journal, self.record)
        self.assertFalse(self.events)

    def test_unbounded_logs_even_if_old_and_new_agree_block_staging(self):
        for identity in (*OLD, *NEW):
            self.objects[identity]["HostConfig"]["LogConfig"] = dict(Type="json-file", Config={})
        with self.assertRaisesRegex(ValueError, "LOG_BUDGET"):
            tx.switch(None, self.journal, self.record)
        self.assertFalse(self.events)

    def test_unknown_suffix_rejected(self):
        with self.assertRaisesRegex(ValueError, "UNKNOWN_TRANSACTION"):
            pair.PairContainers(None, None, OLD, NEW, transaction="arbitrary")


class RestoredAdmission(unittest.TestCase):
    def test_strict_later_owner_decision_and_recovery_only(self):
        doc = dict(scope="h853-reuse-restored-pair-no-enrollment", release="3"*40,
                   start_utc=10000, first_receipt=window.FIRST, first_decision=window.FIRST_OWNER,
                   inventory=window.AFTER, baseline=window.RUNTIME, runtime=plan.MANIFEST,
                   wss=plan.PROXY_SHA, reconnect_seconds=900, triage=tx.TRIAGE,
                   accepted_residual_cves=list(tx.RISK), security_qa_approved=True,
                   authorize_reuse_and_rollback=True)
        with (patch.object(gc, "private_json", return_value=doc),
              patch.object(plan.rotation, "installed_release", return_value=True),
              patch.object(tx, "RELEASE") as release,
              patch.object(window.time, "time", return_value=10001) as now):
            release.read_text.return_value = doc["release"]
            self.assertEqual(window.decision(), v2.fingerprint(doc))
            for changes in (dict(first_receipt="9"*64), dict(reconnect_seconds=120),
                            dict(accepted_residual_cves=[]), dict(authorize_reuse_and_rollback=1),
                            dict(allow_enrollment=True), dict(inventory=plan.INVENTORY)):
                with patch.dict(doc, changes), self.assertRaisesRegex(ValueError, "SECOND_DECISION"):
                    window.decision()
            for when in (9999, 11200, 24000):
                now.return_value = when
                with self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
                    window.decision()
            window.decision(recovery=True)
            release.read_text.return_value = "0"*40
            with self.assertRaisesRegex(ValueError, "RELEASE_DRIFT"):
                window.decision(recovery=True)

    def test_both_pinned_inventories_must_match(self):
        original = dict(items={n: dict(finished="before", mounts=["a"]) for n in pair.NAMES},
                        protected=["000"], anchors=["a"])
        restored = deepcopy(original)
        restored["protected"].append(plan.MANIFEST[7:])
        for n in pair.NAMES:
            restored["items"][n]["finished"] = "after"
            restored["items"][n+"-h853-staged"] = dict(id=n)
        with (patch.object(plan, "accepted_history", return_value=original),
              patch.object(plan.rotation, "collect", side_effect=lambda: (deepcopy(restored),)),
              patch.object(plan.rotation, "runtime_pin", return_value=window.RUNTIME) as runtime,
              patch.object(window, "AFTER", v2.fingerprint(restored))):
            window.inventory()
            runtime.return_value = "e"*64
            with self.assertRaisesRegex(ValueError, "RESTORED_INVENTORY"):
                window.inventory()
            runtime.return_value = window.RUNTIME
            restored["items"][pair.NAMES[1]]["mounts"] = ["b"]
            with self.assertRaisesRegex(ValueError, "RESTORED_INVENTORY"):
                window.inventory()
            with (patch.object(window, "AFTER", v2.fingerprint(restored)),
                  self.assertRaisesRegex(ValueError, "HISTORY_CHANGED")):
                window.inventory()

    def test_first_prepared_or_mismatched_restore_is_not_admission(self):
        with (patch.object(gc, "private_dir"), patch.object(window, "FIRST", pair.digest(b"a")),
              patch.object(plan.rotation, "present") as present,
              patch.object(pair, "private_record") as read):
            read.side_effect = [b"a", FileNotFoundError()]
            with self.assertRaises(FileNotFoundError):
                window.first_receipt()
            read.side_effect = [b"a", b"b", b"a", b"a"]
            present.return_value = True
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "FIRST_NOT_RESTORED"):
                    window.first_receipt()

    def test_wait_for_late_client_still_enforces_exact_membership(self):
        reader = Mock()
        reader.healthy.return_value = True
        reader.online_fingerprints.return_value = SESSIONS
        live = [dict(Id=i, Image=host.IMAGE, HostConfig={'LogConfig': LOGS},
                     State={"Status": "running"}) for i in OLD]
        with (patch.object(host, "inspect", side_effect=lambda n: live[pair.NAMES.index(n)]),
              patch.object(plan, "check_proxy"), patch.object(plan.up, "current_gate", return_value=host.IMAGE),
              patch.object(legacy, "devices") as count, patch.object(tx.time, "sleep"),
              patch.object(tx.time, "monotonic") as clock):
            count.side_effect = [1, 2]
            clock.side_effect = [0, 100, 100.1, 370, 376]
            tx.reconnect(reader, OLD, SESSIONS, host.IMAGE, budget=window.SETTLE)
            count.side_effect = [2, 2, 1]
            for finished in (900, 904):
                clock.side_effect = [0, 898, finished]
                with self.assertRaisesRegex(ValueError, "RECONNECT_REQUIRED"):
                    tx.reconnect(reader, OLD, SESSIONS, host.IMAGE, budget=900)
            clock.side_effect = [0, 898, 899.5, 900]
            with self.assertRaisesRegex(ValueError, "RECONNECT_REQUIRED"):
                tx.reconnect(reader, OLD, SESSIONS, host.IMAGE, budget=900)
            tx.time.sleep.assert_called_with(0.5)
            reader.online_fingerprints.return_value = ("f"*64, "9"*64)
            count.side_effect = [2, 2]
            for budget in (120, 900):
                clock.side_effect = [0, 1, budget]
                with self.assertRaisesRegex(ValueError, "RECONNECT_REQUIRED"):
                    tx.reconnect(reader, OLD, SESSIONS, host.IMAGE, budget=budget)
            for budget in (0, 901, 900.0, True):
                with self.assertRaisesRegex(ValueError, "RECONNECT_BUDGET"):
                    tx.reconnect(reader, OLD, SESSIONS, host.IMAGE, budget=budget)


class RestoredWindow(unittest.TestCase):
    docker = Switch.docker

    def setUp(self):
        Switch.setUp(self)
        self.record = dict(self.record, old=list(OLD), new=list(NEW), clients=list(SESSIONS),
                           backup="relay-first.sqlite3", backup_sha="8"*64)
        for identity in NEW:
            self.objects[identity]["State"]["Status"] = "exited"
        self.start = deepcopy(self.objects)
        self.frames = {}
        self.reader = Mock()
        self.reader.online_fingerprints.return_value = SESSIONS

        def inspect(name):
            if name in self.objects:
                return self.objects[name]
            return next(o for o in self.objects.values() if o["Name"] == "/" + name)

        def publish(k, data):
            self.assertNotIn(k, self.frames)
            self.frames[k] = data

        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        backup = folder / "relay-new.sqlite3"
        backup.write_bytes(b"synthetic")
        host.inspect.side_effect = inspect
        pair.private_record.side_effect = lambda p: self.frames[p.name]
        plan.rotation.present.side_effect = lambda p: bool(self.frames) if p == window.STATE else p.name in self.frames
        self.enterContext(patch.object(window, "STATE", folder / "second"))
        self.enterContext(patch.object(window, "first_receipt", return_value=self.record))
        self.enterContext(patch.object(window, "decision", return_value="3"*64))
        self.enterContext(patch.object(window, "inventory"))
        self.enterContext(patch.object(plan, "candidate", return_value=plan.MANIFEST))
        self.enterContext(patch.object(plan, "probe_wss", return_value=True))
        self.enterContext(patch.object(plan.up, "current_gate", return_value=host.IMAGE))
        self.enterContext(patch.object(legacy, "devices", return_value=len(SESSIONS)))
        self.enterContext(patch.object(legacy, "snapshot", return_value=backup))
        self.enterContext(patch.object(gc, "private_dir"))
        self.enterContext(patch.object(gc, "private_json", side_effect=lambda p, **kw: json.loads(self.frames[p.name])))
        self.enterContext(patch.object(pair.PairJournal, "_append", side_effect=publish))

    def test_reuses_two_exact_ids_no_new_container_and_no_replay(self):
        window.apply(self.reader)
        self.assertEqual(self.frames["committed"], self.frames["prepared"])
        self.assertEqual(len(self.events), 8)
        self.assertEqual(self.probe.call_args_list[0].kwargs, {"budget": 900})
        self.assertEqual(self.probe.call_args_list[1].kwargs, {})
        with self.assertRaisesRegex(ValueError, "EXISTING_SECOND_WINDOW"):
            window.apply(self.reader)
        with self.assertRaisesRegex(ValueError, "TERMINAL_RECEIPT"):
            window.recover(self.reader)

    def test_failure_after_each_docker_action_restores_exact_ids(self):
        for i in range(1, 9):
            with self.subTest(step=i):
                self.objects = deepcopy(self.start)
                self.frames.clear()
                self.events.clear()
                self.failure = i
                with self.assertRaisesRegex(OSError, "interrupted"):
                    window.apply(self.reader)
                self.assertEqual(self.objects, self.start)
                self.assertEqual(self.frames["restored"], self.frames["prepared"])
                self.probe.assert_called_with(self.reader, list(OLD), list(SESSIONS), host.IMAGE, budget=900)
                window.STATE.rmdir()

    def test_unrelated_or_active_container_and_changed_client_block_apply(self):
        self.objects[NEW[0]]["State"]["Status"] = "running"
        with self.assertRaisesRegex(ValueError, "REUSE_STATE"):
            window.apply(self.reader)
        self.objects = deepcopy(self.start)
        self.reader.online_fingerprints.side_effect = [SESSIONS, SESSIONS[:1]]
        with self.assertRaisesRegex(ValueError, "PRE_SWITCH_DRIFT"):
            window.apply(self.reader)
        self.assertFalse(self.events)
        self.assertFalse(self.frames)

    def test_recovery_after_client_timeout_requires_untampered_checkpoint(self):
        self.probe.side_effect = [ValueError("RECONNECT_REQUIRED"), ValueError("RECONNECT_REQUIRED")]
        with self.assertRaisesRegex(ValueError, "RECONNECT_REQUIRED"):
            window.apply(self.reader)
        self.assertEqual(set(self.frames), {"prepared"})
        self.assertEqual(self.objects, self.start)
        raw = self.frames["prepared"]
        self.frames["prepared"] = v2.encode(dict(json.loads(raw), clients=[]))
        with self.assertRaisesRegex(ValueError, "SECOND_RECEIPT"):
            window.recover(self.reader)
        self.frames["prepared"] = raw
        self.probe.side_effect = None
        window.recover(self.reader)
        self.assertEqual(self.frames["restored"], raw)
        with self.assertRaisesRegex(ValueError, "TERMINAL_RECEIPT"):
            window.recover(self.reader)
