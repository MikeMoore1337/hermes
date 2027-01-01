import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from device_fabric.native_brc_enrollment import Paired
from device_fabric import windows_personal_commander_config as config
from device_fabric import windows_personal_yfc_runner as runner

SID = "S-1-5-21-1-2-3-1001"
DEVICE = "h454-win-personal-" + "a" * 32
TOKEN = "brc_dev_" + "b" * 64
CA = b"-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----\n"
DIGEST = "c" * 64


class IsolationFailureTests(unittest.TestCase):
    def test_prelaunch_and_live_dispatcher_are_distinguished(self):
        with tempfile.TemporaryDirectory() as temp:
            roots = (str(Path(temp).resolve()),)
            process = SimpleNamespace(_closed=False, _environment=object(), _job=object(), poll=Mock(return_value=None))
            self.assertIsNone(runner._isolation_failure(roots, True, None))
            self.assertIsNone(runner._isolation_failure(roots, True, process))
            process.poll.side_effect = ValueError("private-path")
            self.assertEqual(runner._isolation_failure(roots, True, process), "dispatcher_state")
            process._job = None
            self.assertEqual(runner._isolation_failure(roots, True, process), "dispatcher_confinement")

    def test_second_root_refusal_does_not_poll_or_rescan(self):
        for reason in ("scan_missing", None):
            with self.subTest(reason=reason):
                process = Mock()
                with patch.object(runner, "scan", side_effect=[None, runner.ProjectScanDenied(reason)]) as check:
                    result = runner._isolation_failure(("first", "second", "third"), True, process)
                self.assertEqual(result, reason or "scan_invalid")
                self.assertEqual(check.call_count, 2)
                process.poll.assert_not_called()


if os.name == "nt":
    class YfcRunnerTests(unittest.TestCase):
        def setUp(self):
            self.temp = tempfile.TemporaryDirectory(prefix="h454-yfc-runner-")
            self.addCleanup(self.temp.cleanup)
            self.base = Path(self.temp.name).resolve()
            self.environment = patch.dict(os.environ, {"LOCALAPPDATA": str(self.base)})
            self.environment.start()
            self.addCleanup(self.environment.stop)
            release = self.base / runner.APP_NAME / "release"
            state = self.base / runner.APP_NAME / "adapter-state"
            state.mkdir(parents=True)
            for name in ("runner/node.exe", "runner/h454_windows_personal_adapter_launcher.mjs",
                         "bundle/packages/agent/dist/dispatcher.js",
                         "bundle/packages/agent/dist/core/search-manager.js",
                         "bundle/packages/agent/dist/core/handlers/search-handlers.js",
                         "code/scripts/h15_offline_project_import.py"):
                path = release / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("synthetic", encoding="ascii")
            search_pin = patch.object(runner, "SEARCH_MANAGER_SHA256", hashlib.sha256(b"synthetic").hexdigest())
            search_pin.start()
            self.addCleanup(search_pin.stop)
            handlers_pin = patch.object(runner, "SEARCH_HANDLERS_SHA256", hashlib.sha256(b"synthetic").hexdigest())
            handlers_pin.start()
            self.addCleanup(handlers_pin.stop)
            self.paired = Paired("windows-personal", DEVICE, TOKEN, "wss://hermes.mikemoore.top/ws")
            self.raw = config.prepare_config(self.paired, owner_sid=SID, release_sha="d" * 40,
                ca=CA, bundle_sha256=DIGEST, now=1000, profile="yfc-dev", seal=lambda *_a, **_k: b"s" * 64)
            self.args = {"ca": CA, "expected_manifest": b"synthetic", "current_sid": lambda: SID,
                "connector": lambda *_a, **_k: None, "status_factory": lambda *_a: lambda: True,
                "claim_call": lambda _value: True, "attach_job": lambda: None,
                "decrypt": lambda *_a, **_k: TOKEN}

        def test_wires_verified_yfc_profile_to_owned_terminal_and_broker(self):
            calls = []
            stages = []
            self.args["checkpoint"] = stages.append
            private=self.base / runner.APP_NAME / 'worker-private'
            private.mkdir()
            exists=lambda _id:False
            self.args['claim_exists']=exists
            settings=object()
            class Process:
                def __init__(self, _root, *, command, writable, readonly, protect_originals=False):
                    self.command = command
                    self._closed = False
                    self._environment = self._job = object()
                    calls.append((command, writable, readonly, protect_originals))
                def poll(self): return 0 if self.command == "exit /b 0" else None
                def close(self): self._closed = True
            def serve(_raw, **kwargs):
                self.assertEqual(kwargs["verify_bundle"](), DIGEST)
                self.assertTrue(kwargs["isolation_verified"]())
                child = kwargs["start_dispatcher"]()
                self.assertTrue(kwargs["isolation_verified"]())
                child.close()
                self.assertFalse(kwargs["isolation_verified"]())
                self.assertEqual(stages[-1], "dispatcher_confinement")
                self.assertIsNotNone(kwargs["import_broker"])
                self.assertIsNone(kwargs["vps_broker"])
                self.assertIs(kwargs['session_settings_factory'](),settings)
                session = kwargs["terminal_broker"]._factory(1, str(runner.YFC_DEV), "echo guarded")
                session.close()
                kwargs["import_broker"].close()
                kwargs["terminal_broker"].close()
                return "synthetic"
            with patch.object(runner.bundle, "verify", return_value=DIGEST), \
                 patch.object(runner, "scan"), patch.object(runner, "YfcDevPsecTerminal", Process), \
                 patch.object(runner, "load_vps_registration", side_effect=ValueError('invalid optional config')), \
                 patch.object(runner, 'PersonalSessionSettings', return_value=settings) as make_settings, \
                 patch.object(runner.worker, "serve", side_effect=serve):
                self.assertEqual(runner.run(self.raw, **self.args), "synthetic")
            make_settings.assert_called_once_with(private.resolve(),DEVICE,
                marker_exists=exists,marker_claim=self.args['claim_call'])
            self.assertEqual(len(calls), 3)
            self.assertEqual(calls[0][0], "exit /b 0")
            self.assertIn("--preserve-symlinks", calls[1][0])
            self.assertEqual(calls[2][1], ())
            self.assertTrue(calls[2][3])

        def test_legacy_profile_is_rejected_before_starting_any_process(self):
            raw = config.prepare_config(self.paired, owner_sid=SID, release_sha="d" * 40,
                ca=CA, bundle_sha256=DIGEST, now=1000, seal=lambda *_a, **_k: b"s" * 64)
            with patch.object(runner, "YfcDevPsecTerminal") as process:
                with self.assertRaises(runner.YfcRunnerDenied):
                    runner.run(raw, **self.args)
                process.assert_not_called()

        def test_owner_project_roots_reach_psec_and_are_checked_for_each_session(self):
            roots = (r'D:\Pet-projects\yfc-dev', r'D:\Pet-projects\hermes')
            raw = config.prepare_config(self.paired, owner_sid=SID, release_sha='d' * 40,
                ca=CA, bundle_sha256=DIGEST, now=1000, profile='owner-projects', roots=roots,
                seal=lambda *_a, **_k: b's' * 64)
            calls = []
            class Process:
                def __init__(self, root, *, command, writable, readonly, project_roots):
                    calls.append((root, command, writable, project_roots))
                    self.command, self._closed = command, False
                    self._environment = self._job = object()
                def poll(self): return 0 if self.command == 'exit /b 0' else None
                def close(self): self._closed = True
            def serve(_raw, **kwargs):
                self.assertTrue(kwargs['isolation_verified']())
                kwargs['start_dispatcher']()
                self.assertTrue(kwargs['isolation_verified']())
                kwargs['import_broker'].close()
                kwargs['terminal_broker'].close()
                return 'synthetic'
            with patch.object(runner.bundle, 'verify', return_value=DIGEST), \
                 patch.object(runner, 'scan') as scan, \
                 patch.object(runner, 'YfcDevPsecTerminal', Process), \
                 patch.object(runner.worker, 'serve', side_effect=serve):
                self.assertEqual(runner.run(raw, **self.args), 'synthetic')
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][0], roots[0])
            self.assertEqual(calls[0][2][1:], roots[1:])
            self.assertEqual(calls[0][3], roots)
            self.assertEqual(scan.call_count, 4)

        def test_changed_project_scope_cannot_start_probe_or_scan(self):
            roots = (r'D:\Pet-projects\yfc-dev', r'D:\Pet-projects\hermes')
            raw = config.prepare_config(self.paired, owner_sid=SID, release_sha='d' * 40,
                ca=CA, bundle_sha256=DIGEST, now=1000, profile='owner-projects', roots=roots,
                seal=lambda _token, **scope: bytes.fromhex(scope['manifest_sha256']) + b's' * 32)
            import json
            tampered = json.loads(raw)
            tampered['roots'][1] = r'D:\Pet-projects\another'
            def decrypt(value, **scope):
                if value[:32] != bytes.fromhex(scope['manifest_sha256']):
                    raise ValueError()
                return TOKEN
            self.args['decrypt'] = decrypt
            with patch.object(runner.bundle, 'verify', return_value=DIGEST), \
                 patch.object(runner, 'scan') as scan, \
                 patch.object(runner, 'YfcDevPsecTerminal') as terminal:
                with self.assertRaises(runner.YfcRunnerDenied):
                    runner.run(config._encode(tampered), **self.args)
            scan.assert_not_called()
            terminal.assert_not_called()

        def test_unverified_bundle_never_starts_the_probe_or_unseals(self):
            with patch.object(runner.bundle, "verify", side_effect=ValueError("synthetic")), \
                 patch.object(runner, "YfcDevPsecTerminal") as process, \
                 patch.object(runner.worker, "serve") as serve:
                with self.assertRaises(runner.YfcRunnerDenied):
                    runner.run(self.raw, **self.args)
                process.assert_not_called()
                serve.assert_not_called()

        def test_failed_psec_probe_is_closed_before_worker_starts(self):
            class Process:
                closed = False
                def __init__(self, *_args, **_kwargs): pass
                def poll(self): return 7
                def close(self): self.closed = True
            probe = Process()
            stages = []
            with patch.object(runner.bundle, "verify", return_value=DIGEST), \
                 patch.object(runner, "YfcDevPsecTerminal", return_value=probe), \
                 patch.object(runner.worker, "serve") as serve:
                with self.assertRaises(runner.YfcRunnerDenied):
                    runner.run(self.raw, **self.args, checkpoint=stages.append)
                self.assertEqual(stages[-1], "isolation_probe")
                self.assertTrue(probe.closed)
                serve.assert_not_called()

        def test_unpatched_search_manager_never_starts_the_probe(self):
            with patch.object(runner.bundle, "verify", return_value=DIGEST), \
                 patch.object(runner, "SEARCH_MANAGER_SHA256", "0" * 64), \
                 patch.object(runner, "YfcDevPsecTerminal") as process:
                with self.assertRaises(runner.YfcRunnerDenied):
                    runner.run(self.raw, **self.args)
                process.assert_not_called()

        def test_unpatched_search_handlers_never_start_the_probe(self):
            with patch.object(runner.bundle, "verify", return_value=DIGEST), \
                 patch.object(runner, "SEARCH_HANDLERS_SHA256", "0" * 64), \
                 patch.object(runner, "YfcDevPsecTerminal") as process:
                with self.assertRaises(runner.YfcRunnerDenied):
                    runner.run(self.raw, **self.args)
                process.assert_not_called()

        def test_unsafe_shell_path_is_rejected(self):
            with self.assertRaises(runner.YfcRunnerDenied):
                runner._quote(self.base / "%TEMP%")
