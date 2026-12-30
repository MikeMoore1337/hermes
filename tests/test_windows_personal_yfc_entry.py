import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from device_fabric.native_brc_enrollment import Paired
from device_fabric import windows_personal_commander_config as config
from scripts import h454_windows_personal_yfc_entry as entry

SID = "S-1-5-21-1-2-3-1001"
DEVICE = "h454-win-personal-" + "a" * 32
TOKEN = "brc_dev_" + "b" * 64
CA = b"-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----\n"
DIGEST = "c" * 64


class EntryFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="h454-entry-")
        self.addCleanup(self.temp.cleanup)
        self.private = Path(self.temp.name).resolve()
        (self.private / "device.json").write_bytes(b"synthetic")

    def test_bounded_fixed_file_read(self):
        self.assertEqual(entry._read_private(self.private, "device.json", 32), b"synthetic")
        with self.assertRaises(ValueError):
            entry._read_private(self.private, "device.json", 4)
        with self.assertRaises(ValueError):
            entry._read_private(self.private, "other.json", 32)

    def test_hardlinked_private_file_is_denied_without_leaking_path(self):
        os.link(self.private / "device.json", self.private / "alias")
        with self.assertRaises(ValueError) as error:
            entry._read_private(self.private, "device.json", 32)
        self.assertEqual(str(error.exception), "yfc_entry_denied")

    def test_invalid_entry_arguments_do_not_start_worker(self):
        with patch.object(entry, "run") as run:
            self.assertEqual(entry.main([]), 2)
            run.assert_not_called()


if os.name == "nt":
    class EntryWorkerTests(unittest.TestCase):
        def setUp(self):
            self.temp = tempfile.TemporaryDirectory(prefix="h454-entry-worker-")
            self.addCleanup(self.temp.cleanup)
            self.base = Path(self.temp.name).resolve()
            self.environment = patch.dict(os.environ, {"LOCALAPPDATA": str(self.base)})
            self.environment.start()
            self.addCleanup(self.environment.stop)
            app = self.base / entry.APP_NAME
            private, release = app / "worker-private", app / "release"
            private.mkdir(parents=True)
            (release / "deps").mkdir(parents=True)
            (release / "deps" / entry.WHEEL).write_bytes(b"synthetic")
            paired = Paired("windows-personal", DEVICE, TOKEN, "wss://hermes.mikemoore.top/ws")
            raw = config.prepare_config(paired, owner_sid=SID, release_sha="d" * 40, ca=CA,
                bundle_sha256=DIGEST, now=1000, profile="yfc-dev", seal=lambda *_a, **_k: b"s" * 64)
            (private / "device.json").write_bytes(raw)
            (private / "release-manifest.json").write_bytes(b"synthetic")

        def test_bad_release_never_attaches_job_or_starts_worker(self):
            with patch.object(entry, "load_ca", return_value=CA), \
                 patch.object(entry.bundle, "verify", side_effect=ValueError()), \
                 patch.object(entry, "attach_current_worker") as attach, patch.object(entry, "run") as run:
                self.assertEqual(entry.main(["--run"]), 2)
                attach.assert_not_called()
                run.assert_not_called()

        def simulate(self, outcomes, *, on_pause=None, sid=SID):
            client = types.ModuleType("websockets.sync.client")
            client.connect = lambda *_a, **_k: None
            replay = types.SimpleNamespace(claim=lambda _id: True, contains=lambda _id: False)
            checkpoints = []
            def note(stage, retry=0):
                checkpoints.append((stage, retry))
            with patch.dict(sys.modules, {"websockets.sync.client": client}), \
                 patch.object(sys, "path", list(sys.path)), patch.object(entry, "load_ca", return_value=CA), \
                 patch.object(entry.bundle, "verify", return_value=DIGEST), \
                 patch.object(entry.private_tls, "private_websocket_connector", return_value=client.connect), \
                 patch.object(entry, "PersonalReplay", return_value=replay), \
                 patch.object(entry, "current_sid", return_value=sid), \
                 patch.object(entry, "attach_current_worker") as attach, \
                 patch.object(entry, "run", side_effect=outcomes) as run, \
                 patch.object(entry.time, "sleep", side_effect=on_pause) as pause:
                code = entry.main(["--run"], checkpoint=note)
            attach.assert_called_once_with()
            for call in run.call_args_list:
                self.assertIs(call.kwargs["claim_call"], replay.claim)
                self.assertIs(call.kwargs["claim_exists"], replay.contains)
            return code, run.call_count, [c.args[0] for c in pause.call_args_list], checkpoints

        def test_early_dispatcher_exit_rebuilds_worker_then_respects_terminal_outcome(self):
            for stop, expected in (("grant_inactive", 0), ("owner_changed", 20),
                                   ("isolation_lost", 21), ("unknown", 2), (ValueError("private"), 2)):
                with self.subTest(stop=stop):
                    code, calls, delays, events = self.simulate(["dispatcher_exited", stop])
                    self.assertEqual((code, calls, delays), (expected, 2, [5]))
                    self.assertIn(("dispatcher_exited", 1), events)

        def test_repeated_early_exit_hits_backoff_limit_and_preserves_code_2(self):
            code, calls, delays, events = self.simulate(["dispatcher_exited"] * 5)
            self.assertEqual((code, calls, delays), (2, 4, [5, 15, 60]))
            self.assertEqual(events[-1], ("dispatcher_exited", 0))

        def test_configuration_replaced_during_backoff_stops_before_new_attempt(self):
            private = self.base / entry.APP_NAME / "worker-private"
            code, calls, delays, events = self.simulate(["dispatcher_exited", "grant_inactive"],
                on_pause=lambda _: (private / "device.json").write_bytes(b"changed"))
            self.assertEqual((code, calls, delays), (2, 1, [5]))
            self.assertEqual(events[-1], ("retry_state", 0))

        def test_changed_sid_during_backoff_is_a_terminal_stop(self):
            code, calls, delays, _ = self.simulate(["dispatcher_exited", "grant_inactive"],
                                                   sid=SID + "1")
            self.assertEqual((code, calls, delays), (20, 1, [5]))

        def test_retry_rechecks_grant_before_starting_any_second_dispatcher(self):
            from unittest.mock import Mock
            from device_fabric import windows_personal_commander_worker as worker
            from device_fabric.windows_personal_appcontainer_pipe import DispatcherExited
            grant = Mock(side_effect=[True, False])
            start = Mock()
            verify = Mock(return_value=DIGEST)
            def serve(raw, **options):
                return worker.serve(raw, ca=options["ca"], current_sid=options["current_sid"],
                    verify_bundle=verify, isolation_verified=lambda: True, attach_job=options["attach_job"],
                    start_dispatcher=start, connector=options["connector"],
                    status_factory=lambda *_: grant, claim_call=options["claim_call"],
                    bridge_factory=Mock(side_effect=DispatcherExited()), decrypt=lambda *_a, **_kw: TOKEN,
                    checkpoint=options["checkpoint"])
            with patch.object(worker, "run_session") as session:
                code, calls, delays, events = self.simulate(serve)
            self.assertEqual((code, calls, delays), (2, 2, [5]))
            self.assertEqual(events[-1], ("grant", 0))
            self.assertEqual((verify.call_count, grant.call_count), (2, 2))
            start.assert_called_once()
            session.assert_not_called()

        def test_outage_retries_and_revocation_stops_without_reattaching_job(self):
            package = types.ModuleType("websockets")
            package.__path__ = []
            sync = types.ModuleType("websockets.sync")
            sync.__path__ = []
            client = types.ModuleType("websockets.sync.client")
            client.connect = lambda *_a, **_k: None
            replay = types.SimpleNamespace(claim=lambda _id: True,contains=lambda _id: False)
            modules = {"websockets": package, "websockets.sync": sync, "websockets.sync.client": client}
            with patch.dict(sys.modules, modules), patch.object(sys, "path", list(sys.path)), \
                 patch.object(entry, "load_ca", return_value=CA), patch.object(entry.bundle, "verify", return_value=DIGEST), \
                 patch.object(entry.private_tls, "private_websocket_connector", return_value=lambda *_a, **_k: None), \
                 patch.object(entry, "PersonalReplay", return_value=replay), \
                 patch.object(entry, "attach_current_worker") as attach, \
                 patch.object(entry, "run", side_effect=("reconnect_exhausted", "grant_inactive")) as run, \
                 patch.object(entry.time, "sleep") as sleep:
                self.assertEqual(entry.main(["--run"]), 0)
                attach.assert_called_once_with()
                self.assertEqual(run.call_count, 2)
                sleep.assert_called_once_with(60)

        def test_failed_dispatcher_starts_fresh_worker_and_revocation_stops(self):
            package = types.ModuleType("websockets")
            package.__path__ = []
            sync = types.ModuleType("websockets.sync")
            sync.__path__ = []
            client = types.ModuleType("websockets.sync.client")
            client.connect = lambda *_a, **_k: None
            replay = types.SimpleNamespace(claim=lambda _id: True,contains=lambda _id: False)
            modules = {"websockets": package, "websockets.sync": sync, "websockets.sync.client": client}
            with patch.dict(sys.modules, modules), patch.object(sys, "path", list(sys.path)), \
                 patch.object(entry, "load_ca", return_value=CA), patch.object(entry.bundle, "verify", return_value=DIGEST), \
                 patch.object(entry.private_tls, "private_websocket_connector", return_value=lambda *_a, **_k: None), \
                 patch.object(entry, "PersonalReplay", return_value=replay), \
                 patch.object(entry, "attach_current_worker") as attach, \
                 patch.object(entry, "run", side_effect=("dispatcher_failed", "grant_inactive")) as run, \
                 patch.object(entry.time, "sleep") as sleep:
                self.assertEqual(entry.main(["--run"]), 0)
                attach.assert_called_once_with()
                self.assertEqual(run.call_count, 2)
                self.assertIs(run.call_args_list[0].kwargs['claim_call'], replay.claim)
                self.assertIs(run.call_args_list[1].kwargs['claim_call'], replay.claim)
                self.assertIs(run.call_args_list[0].kwargs['claim_exists'], replay.contains)
                sleep.assert_called_once_with(60)

        def test_unexpected_stops_remain_visible_to_task_scheduler_without_restarting(self):
            package = types.ModuleType('websockets')
            package.__path__ = []
            sync = types.ModuleType('websockets.sync')
            sync.__path__ = []
            client = types.ModuleType('websockets.sync.client')
            client.connect = lambda *_a, **_k: None
            replay = types.SimpleNamespace(claim=lambda _id: True, contains=lambda _id: False)
            modules = {'websockets': package, 'websockets.sync': sync, 'websockets.sync.client': client}
            for outcome, expected in (('owner_changed', 20), ('isolation_lost', 21), ('unexpected', 2)):
                with self.subTest(outcome=outcome), patch.dict(sys.modules, modules), \
                     patch.object(sys, 'path', list(sys.path)), patch.object(entry, 'load_ca', return_value=CA), \
                     patch.object(entry.bundle, 'verify', return_value=DIGEST), \
                     patch.object(entry, 'PersonalReplay', return_value=replay), \
                     patch.object(entry, 'attach_current_worker'), \
                     patch.object(entry, 'run', return_value=outcome) as run, \
                     patch.object(entry.time, 'sleep') as sleep:
                    self.assertEqual(entry.main(['--run']), expected)
                    run.assert_called_once()
                    sleep.assert_not_called()

        def test_registration_reloads_changed_config_and_restores_on_startup_failure(self):
            package = types.ModuleType('websockets'); package.__path__ = []
            sync = types.ModuleType('websockets.sync'); sync.__path__ = []
            client = types.ModuleType('websockets.sync.client'); client.connect = lambda *_a, **_k: None
            modules = {'websockets': package, 'websockets.sync': sync, 'websockets.sync.client': client}
            private = self.base / entry.APP_NAME / 'worker-private'
            config_path = private / 'device.json'
            old_raw = config_path.read_bytes()
            paired = Paired('windows-personal', DEVICE, TOKEN, 'wss://hermes.mikemoore.top/ws')
            next_raw = config.prepare_config(paired, owner_sid=SID, release_sha='d' * 40, ca=CA,
                bundle_sha256=DIGEST, now=1000, profile='owner-projects',
                roots=(r'D:\Pet-projects\yfc-dev', r'D:\Pet-projects\example'), seal=lambda *_a, **_k: b's' * 64)
            seen = []
            def fake_run(raw, **_kwargs):
                seen.append(raw)
                if len(seen) == 1:
                    config_path.write_bytes(next_raw)
                    return 'reload_requested'
                if len(seen) == 2:
                    raise ValueError('synthetic startup failure')
                return 'grant_inactive'
            def restore(_private, _sid, current, previous):
                self.assertEqual(config_path.read_bytes(), current)
                config_path.write_bytes(previous)
                return 'project-registration-' + 'a' * 32
            with patch.dict(sys.modules, modules), patch.object(sys, 'path', list(sys.path)), \
                 patch.object(entry, 'load_ca', return_value=CA), patch.object(entry.bundle, 'verify', return_value=DIGEST), \
                 patch.object(entry.private_tls, 'private_websocket_connector', return_value=lambda *_a, **_k: None), \
                 patch.object(entry, 'PersonalReplay', return_value=types.SimpleNamespace(claim=lambda _id: True,contains=lambda _id: False)), \
                 patch.object(entry, 'current_sid', return_value=SID), patch.object(entry.config, 'unseal', return_value=TOKEN), \
                 patch.object(entry, 'attach_current_worker'), patch.object(entry, 'commit_config', side_effect=restore) as rollback, \
                 patch.object(entry, 'run', side_effect=fake_run), patch.object(entry.time, 'sleep'):
                self.assertEqual(entry.main(['--run']), 0)
            self.assertEqual(seen, [old_raw, next_raw, old_raw])
            rollback.assert_called_once_with(private, SID, next_raw, old_raw)
            self.assertEqual(config_path.read_bytes(), old_raw)

        def test_registration_transaction_reloads_the_persisted_config(self):
            from device_fabric.windows_personal_project_hot_registration import WindowsProjectRegistration, commit_config
            from scripts.h454_windows_personal_worker import current_sid
            package = types.ModuleType('websockets'); package.__path__ = []
            sync = types.ModuleType('websockets.sync'); sync.__path__ = []
            client = types.ModuleType('websockets.sync.client'); client.connect = lambda *_a, **_k: None
            modules = {'websockets': package, 'websockets.sync': sync, 'websockets.sync.client': client}
            private = self.base / entry.APP_NAME / 'worker-private'
            path = private / 'device.json'
            old_raw = path.read_bytes()
            paired = Paired('windows-personal', DEVICE, TOKEN, 'wss://hermes.mikemoore.top/ws')
            next_raw = config.prepare_config(paired, owner_sid=SID, release_sha='d' * 40, ca=CA,
                bundle_sha256=DIGEST, now=1000, profile='owner-projects',
                roots=(r'D:\Pet-projects\yfc-dev', r'D:\Pet-projects\example'), seal=lambda *_a, **_k: b's' * 64)
            actual_sid, seen, replies = current_sid(), [], []
            project = WindowsProjectRegistration(old_raw, prepare=lambda *_a: next_raw, validate=lambda _v: None,
                commit=lambda old, new: commit_config(private, actual_sid, old, new),
                read_current=path.read_bytes, has_sessions=lambda: False)
            def fake_run(raw, **_kwargs):
                seen.append(raw)
                if len(seen) == 1:
                    replies.append(project.dispatch({'path': r'D:\Pet-projects\example', 'mode': 'execute'}))
                    self.assertTrue(project.reload_pending())
                    return 'reload_requested'
                return 'grant_inactive'
            with patch.dict(sys.modules, modules), patch.object(sys, 'path', list(sys.path)), \
                 patch.object(entry, 'load_ca', return_value=CA), patch.object(entry.bundle, 'verify', return_value=DIGEST), \
                 patch.object(entry.private_tls, 'private_websocket_connector', return_value=lambda *_a, **_k: None), \
                 patch.object(entry, 'PersonalReplay', return_value=types.SimpleNamespace(claim=lambda _id: True,contains=lambda _id: False)), \
                 patch.object(entry, 'current_sid', return_value=SID), patch.object(entry.config, 'unseal', return_value=TOKEN), \
                 patch.object(entry, 'attach_current_worker'), patch.object(entry, 'run', side_effect=fake_run):
                self.assertEqual(entry.main(['--run']), 0)
            self.assertEqual(seen, [old_raw, next_raw])
            self.assertFalse(replies[0]['isError'])
            self.assertEqual(path.read_bytes(), next_raw)
