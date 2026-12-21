"""H454 real one-shot owner-paired Windows native READ worker contracts.

Disposable Windows GitHub runner tests actual process-token SID refusal.
Positive WSS protocol tests are fully synthetic: they do NOT read original
projects or contact the owner's Hermes relay.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import sys
import time
import unittest
from unittest.mock import Mock, patch

from device_fabric import windows_native_reenrollment as admission
from device_fabric import windows_native_service_desktop as desktop
from scripts import h454_native_win32_worker as worker
from tests.test_h454_windows_native_reenrollment import (
    BEARER, DEVICE as OWNER_DEVICE, SCM_DEVICE as DEVICE, RELEASE, SEALED, service_manifest as manifest, service_config as config,
)

class FakeReader(worker.read_pipe.mcp.McpSession):
    def close(self):
        pass


class NoHostWorkerSecurity(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.manifest = manifest()
        self.config = config(expiry=self.now + 200)
        self.source = Mock(side_effect=lambda path, limit: (
            self.manifest if path == worker.MANIFEST else self.config
            if path == worker.CONFIG else (_ for _ in ()).throw(
                AssertionError("untrusted file path"))
        ))
        self.sid = Mock(return_value=True)
        self.unseal = Mock(return_value=BEARER)
        self.active = Mock(return_value=True)
        self.status = Mock(return_value=self.active)
        self.transport = Mock()

    def call(self, **override):
        kwargs = {
            "expected_release": RELEASE,
            "sid_gate": self.sid,
            "source_reader": self.source,
            "unseal": self.unseal,
            "owner_status": self.status,
            "connector": self.transport,
        }
        with patch.object(worker.sys, "platform", "win32"):
            return worker.run_trusted_once(**{**kwargs, **override})

    def test_bearer_expiry_refreshes_at_each_test_setup(self):
        # The full owner-host suite takes over five minutes. A fixture
        # constructed at module import would expire before this class runs.
        expiry = json.loads(self.config)["expires_at"]
        self.assertEqual(expiry, self.now + 200)
        self.assertGreater(expiry - int(time.time()), 150)

    def test_binds_live_owner_status_and_dpapi_to_actual_read_session(self):
        with patch.object(worker, "read_session", return_value="idle_timeout") as read:
            outcome = self.call()
        self.assertEqual(outcome, "idle_timeout")
        candidate = read.call_args.args[0]
        self.assertIsInstance(candidate, admission.PrivateWindowsSession)
        self.assertEqual(candidate.device_id, DEVICE)
        self.assertEqual(candidate.sealed_bearer, SEALED)
        self.assertEqual(read.call_args.kwargs["connector"], self.transport)
        self.assertEqual(self.source.call_count, 2)
        self.source.assert_any_call(worker.MANIFEST, worker.MAX_MANIFEST)
        self.source.assert_any_call(worker.CONFIG, worker.MAX_CONFIG)
        self.status.assert_called_once_with(
            target="windows", device_id=DEVICE,
            bearer=BEARER, base_url=worker.PUBLIC)
        self.unseal.assert_called_once_with(
            SEALED, manifest_sha256=hashlib.sha256(self.manifest).hexdigest(),
            device_id=DEVICE)
        self.assertGreaterEqual(self.sid.call_count, 2)
        self.assertTrue(read.call_args.kwargs["service_os_verified"]())
        self.assertTrue(read.call_args.kwargs["owner_pair_verified"]())
        self.assertFalse(read.call_args.kwargs["is_device_revoked"]())

    def test_isolated_session_is_required_for_real_transport_and_passed_through(self):
        factory = Mock()
        with patch.object(worker, "read_session", return_value="idle_timeout") as read:
            self.assertEqual(self.call(local_session_factory=factory), "idle_timeout")
        self.assertIs(read.call_args.kwargs["local_session_factory"], factory)
        self.source.reset_mock()
        with self.assertRaises(worker.Win32WorkerDenied):
            self.call(connector=None, owner_status=None)
        self.source.assert_not_called()

    def test_isolated_session_init_never_falls_back_to_inline_reader(self):
        from scripts import h15_native_windows_outbound as outbound
        session = Mock()
        session.handle.side_effect = ValueError()
        settings = outbound.Settings(admission.RELAY, DEVICE, BEARER)
        with patch.object(outbound, "McpSession", side_effect=AssertionError("inline reader")):
            with self.assertRaises(outbound.NativeTransportDenied):
                outbound.run_session(settings, self.transport, fresh_native=True,
                                     local_session_factory=lambda: session)
        self.transport.assert_not_called()
        session.close.assert_called_once()

    def test_real_transport_denies_missing_replay_or_mismatched_ca_before_dpapi(self):
        factory = Mock()
        with patch.object(worker, "PersonalReplay", side_effect=ValueError()):
            with self.assertRaises(worker.Win32WorkerDenied):
                self.call(connector=None, owner_status=None, local_session_factory=factory)
        self.unseal.assert_not_called()
        self.source.side_effect = lambda path, limit: {
            worker.MANIFEST: self.manifest, worker.CONFIG: self.config,
            worker.CA: b"synthetic ca", worker.CA_PIN: b"0" * 64,
        }[path]
        with patch.object(worker, "PersonalReplay", return_value=Mock()):
            with self.assertRaises(worker.Win32WorkerDenied):
                self.call(connector=None, owner_status=None, local_session_factory=factory)
        self.unseal.assert_not_called()
        factory.assert_not_called()

    def test_missing_real_os_sid_refuses_without_reading_file_or_network(self):
        with patch.object(worker, "read_session") as session:
            with self.assertRaises(worker.Win32WorkerDenied):
                self.call(sid_gate=lambda: False)
            session.assert_not_called()
        self.source.assert_not_called()
        self.unseal.assert_not_called()
        self.status.assert_not_called()

    def test_forged_config_and_manifest_or_expired_bearer_fail_closed(self):
        for changed in (
            b'{}', self.config + b'\n',
            self.config.replace(b'"release_sha":', b'"release_sha":"f","release_sha":', 1),
            config(device=admission.REVOKED_LEGACY_ID, expiry=self.now+200),
            config(expiry=self.now - 1),
            config(expiry=self.now + 4000),
        ):
            with self.subTest(config=changed[:70]):
                self.source.side_effect = lambda path, size: (
                    self.manifest if path == worker.MANIFEST else changed)
                with patch.object(worker, "read_session") as session, \
                     self.assertRaises(worker.Win32WorkerDenied):
                    self.call()
                session.assert_not_called()

    def test_owner_revocation_refuses_before_websocket_connect(self):
        with patch.object(worker, "read_session") as session:
            self.active.return_value = False
            with self.assertRaises(worker.Win32WorkerDenied):
                self.call()
            session.assert_not_called()
        self.transport.assert_not_called()
        self.assertGreaterEqual(self.active.call_count, 1)

    def test_wrong_os_gate_after_read_denied_before_unseal(self):
        self.sid.side_effect = [True, False]
        with patch.object(worker, "read_session") as session, \
             self.assertRaises(worker.Win32WorkerDenied):
            self.call()
        session.assert_not_called()
        self.unseal.assert_not_called()

    def test_dpapi_secret_and_status_provider_exceptions_are_sanitized(self):
        secret = BEARER + " C:\\private"
        for label, override in (
            ("dpapi", {"unseal": Mock(side_effect=OSError(secret))}),
            ("status", {"owner_status": Mock(side_effect=OSError(secret))}),
        ):
            with self.subTest(label=label), self.assertRaises(
                worker.Win32WorkerDenied
            ) as exc:
                self.call(**override)
            self.assertEqual(str(exc.exception), "native_win32_worker_denied")
            self.assertNotIn(BEARER, str(exc.exception))

    def test_actual_brc_wss_hello_is_fresh_and_bounded_under_worker(self):
        now = self.now
        class Socket:
            def __init__(self):
                self.sent = []
                self.reads = 0
                self.closed = False

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.closed = True

            def send(self, data):
                self.sent.append(json.loads(data))

            def recv(self, timeout=None):
                self.reads += 1
                if self.reads == 1:
                    return json.dumps({
                        "type": "welcome", "protocol": 1,
                        "relayVersion": "test", "serverTime": now,
                    })
                raise TimeoutError()

        socket = Socket()
        self.transport.side_effect = lambda *_args, **_kwargs: socket
        outcome = self.call(local_session_factory=FakeReader)
        self.assertEqual(outcome, "idle_timeout")
        self.assertTrue(socket.closed)
        self.assertEqual(len(socket.sent), 1)
        hello = socket.sent[0]
        self.assertEqual(hello["device"]["name"], "H454 Windows SCM read-only")
        self.assertEqual(hello["device"]["deviceId"], DEVICE)
        self.assertEqual([t["name"] for t in hello["tools"]],
            ["native_file_stat", "native_file_read", "native_file_list", "native_file_search"])
        self.assertNotIn("start_process", json.dumps(hello))
        self.assertNotIn("write_file", json.dumps(hello))
        self.assertNotIn(BEARER, json.dumps(socket.sent))

    def test_read_after_brc_revocation_never_reaches_native_file_handler(self):
        now = self.now
        class Socket:
            def __init__(self):
                self.sent = []
                self.closed = False
                self.reads = 0

            def __enter__(self):
                return self

            def __exit__(self, *_):
                self.closed = True

            def send(self, data):
                self.sent.append(json.loads(data))

            def recv(self, timeout=None):
                self.reads += 1
                if self.reads == 1:
                    return json.dumps({"type":"welcome","protocol":1,
                        "relayVersion":"test","serverTime":now})
                return json.dumps({"type":"call","id":"sensitive-read",
                                   "tool":"native_file_read",
                                   "args":{"project":"hermes","relative":"README.md"}})

        socket = Socket()
        self.transport.side_effect = lambda *_a, **_k: socket
        # Several pre-flight active checks occur, then after the first WSS
        # receive returns a native READ request, revoke immediately.
        self.active.side_effect = lambda: socket.reads < 2
        with patch(
            "scripts.h15_native_windows_mcp_stdio.native.handle_native_request"
        ) as original_read:
            with self.assertRaises(worker.Win32WorkerDenied):
                self.call(local_session_factory=FakeReader)
            original_read.assert_not_called()
        self.assertTrue(socket.closed)

    def test_supervised_worker_emits_ready_only_after_verified_brc_welcome(self):
        now = self.now
        class FakeSocket:
            def __init__(self):
                self.received = 0
                self.closed = False
            def __enter__(self): return self
            def __exit__(self, *_args): self.closed = True
            def send(self, _message): pass
            def recv(self, timeout=None):
                self.received += 1
                if self.received == 1:
                    return json.dumps({"type":"welcome","protocol":1,
                        "relayVersion":"synthetic","serverTime":now})
                raise TimeoutError()
        socket = FakeSocket()
        self.transport.side_effect = lambda *_args, **_kwargs: socket
        ready = []
        result = self.call(on_verified_welcome=lambda: ready.append("yes"),
                           local_session_factory=FakeReader)
        self.assertEqual(result, "session_budget_exhausted")
        self.assertEqual(ready, ["yes"])
        self.assertEqual(socket.received, 80)
        self.assertTrue(socket.closed)

    def test_supervised_cli_never_signals_ready_with_wrong_os_sid(self):
        import io
        with patch.object(worker, "service_sid_verified", return_value=False):
            with patch.object(worker.sys, "platform", "win32"):
                with patch.object(worker.sys, "stdout", io.StringIO()) as output:
                    code = worker.main(["--run-once", "--service-supervised",
                                        "--release-sha", RELEASE])
        self.assertEqual(code, 2)
        self.assertNotIn("H454_NATIVE_BRC_SESSION_READY=YES", output.getvalue())

    def test_public_cli_rejects_unapproved_windows_host_launcher(self):
        with patch.object(worker, "service_sid_verified", return_value=False), \
             patch.object(worker.sys, "platform", "win32"), \
             patch.object(worker, "run_trusted_once",
                          wraps=worker.run_trusted_once):
            self.assertEqual(worker.main([
                "--run-once", "--release-sha", RELEASE
            ]), 2)
        import io
        with patch.object(worker.sys, "stderr", io.StringIO()) as err:
            code = worker.main([
                "--run-once", "--release-sha", RELEASE,
                "--token", BEARER,
            ])
            self.assertEqual(code, 2)
            self.assertNotIn(BEARER, err.getvalue())
            self.assertEqual(
                err.getvalue().strip(), "H454_NATIVE_WIN32_WORKER=DENIED")


class Win32KernelIdentityNegative(unittest.TestCase):
    def test_owner_token_cannot_modify_service_window_station(self):
        with patch.object(desktop, "_apis") as apis:
            with self.assertRaises(desktop.DesktopDenied) as error:
                desktop.ServiceReaderDesktop(1)
            self.assertEqual(error.exception.stage, "service_token")
            apis.assert_not_called()

    def test_owner_token_cannot_act_as_isolated_native_reader(self):
        self.assertFalse(worker.read_pipe.verified_read_token())

    def test_pilot_tool_scope_never_admits_the_excluded_adt_root(self):
        read_pipe = worker.read_pipe
        with (patch.dict(read_pipe.native.READ_ROOTS, read_pipe.WINDOWS_ROOTS, clear=True),
              patch.object(read_pipe, "verified_read_token", return_value=True)):
            self.assertTrue(read_pipe.configure_service_pilot_roots())
            self.assertEqual(read_pipe.native.READ_ROOTS, read_pipe.WINDOWS_SERVICE_PILOT_ROOTS)
            with self.assertRaises(read_pipe.native.NativeReadRefused):
                read_pipe.native.build_request("ai-development-toolkit", "README.md", "stat")
            session = read_pipe.mcp.McpSession()
            session.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": read_pipe.mcp.PROTOCOL, "capabilities": {}, "clientInfo": {}}})
            tools = session.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
            for tool in tools:
                self.assertEqual(tool["inputSchema"]["properties"]["project"]["enum"],
                                 sorted(read_pipe.WINDOWS_SERVICE_PILOT_ROOTS))

    def test_reader_pipe_closes_process_before_restoring_station(self):
        calls = Mock()
        calls.process.poll.return_value = 0
        reader = worker.read_pipe.NativeReadPipe(calls.process, calls.desktop)
        reader.close()
        self.assertEqual([call[0] for call in calls.mock_calls],
                         ["process.close_input", "process.poll", "process.poll", "process.close", "desktop.close"])

    def test_frozen_scratch_requires_canonical_child_directory_handles(self):
        root = str(Path.cwd() / "synthetic-scratch")
        child = str(Path(root) / "_MEIfixture")
        read_pipe = worker.read_pipe
        api = Mock()
        def normalize(path):
            return os.path.normcase(os.path.normpath(path))
        with (patch.object(read_pipe.sys, "frozen", True, create=True),
              patch.object(read_pipe.sys, "_MEIPASS", child, create=True),
              patch.object(read_pipe.native, "_winapi", return_value=api),
              patch.object(read_pipe.native, "_opened", side_effect=[11, 12, 21, 22]),
              patch.object(read_pipe.native, "_metadata", return_value=Mock(
                  dwFileAttributes=read_pipe.native.FILE_ATTRIBUTE_DIRECTORY)),
              patch.object(read_pipe.native, "_final_path", side_effect=[normalize(root), normalize(child),
                  normalize(root), normalize(str(Path(root).parent / "outside"))])):
            self.assertTrue(read_pipe.verified_frozen_scratch(root))
            self.assertFalse(read_pipe.verified_frozen_scratch(root))
        self.assertEqual([item.args[0] for item in api.CloseHandle.call_args_list], [11, 12, 21, 22])

    def test_isolated_normalized_volume_mapping_rejects_cross_volume(self):
        native = worker.read_pipe.native
        root = r"C:\fixture"
        api = Mock()
        with (patch.object(native, "_isolated_volume_map", None),
              patch.object(native, "_winapi", return_value=api),
              patch.object(native, "_opened", return_value=11),
              patch.object(native, "_metadata", return_value=Mock(
                  dwFileAttributes=native.FILE_ATTRIBUTE_DIRECTORY)),
              patch.object(native, "_handle_name", side_effect=[r"\\?\C:\fixture",
                  r"\Device\HarddiskVolume4\fixture", r"\Device\HarddiskVolume4\fixture\a.txt",
                  r"\Device\HarddiskVolume5\fixture\a.txt"]) as names):
            raw = native.prepare_isolated_volume_map([root])
            native.configure_isolated_volume_map(raw, [root])
            self.assertEqual(native._final_path(api, 12), r"c:\fixture\a.txt")
            with self.assertRaises(native.NativeReadRefused):
                native._final_path(api, 13)
            self.assertEqual([item.args[2] for item in names.call_args_list], [0, 2, 2, 2])

    def test_disposable_runner_is_not_the_owner_service_identity(self):
        # The actual GitHub-hosted Windows user is NOT the target
        # NT SERVICE\\HermesCommanderNative. No token is provisioned.
        if sys.platform == "win32":
            self.assertFalse(worker.service_sid_verified())
        else:
            self.assertFalse(worker.service_sid_verified())

    def test_owner_token_cannot_use_service_dpapi_entrypoints(self):
        digest = hashlib.sha256(manifest()).hexdigest()
        with patch.object(worker.dpapi, "_crypt") as crypt:
            with self.assertRaises(worker.Win32WorkerDenied):
                worker.seal_service_bearer(BEARER, manifest_sha256=digest, device_id=DEVICE)
            with self.assertRaises(worker.Win32WorkerDenied):
                worker.unseal_service_bearer(SEALED, manifest_sha256=digest, device_id=DEVICE)
            with self.assertRaises(worker.Win32WorkerDenied):
                worker.prepare_service_device_config(
                    manifest(), worker.Paired("windows", DEVICE, BEARER, worker.RELAY),
                    expected_release=RELEASE, expires_at=int(time.time()) + 200)
            crypt.assert_not_called()

    def test_provision_stdio_rejects_bad_frames_before_accessing_manifest(self):
        source_reader = Mock()
        for bad in (b"", struct.pack(">I", 4097), struct.pack(">I", 4) + b"{}",
                    struct.pack(">I", 2) + b"{}"):
            sink = io.BytesIO()
            with patch.object(worker, "service_sid_verified", return_value=True):
                with self.assertRaises(worker.Win32WorkerDenied):
                    worker.provision_stdio(RELEASE, io.BytesIO(bad), sink,
                                           source_reader=source_reader)
            self.assertEqual(sink.getvalue(), b"")
        source_reader.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "Windows DPAPI required")
    def test_service_envelope_is_incompatible_with_owner_envelope(self):
        digest = hashlib.sha256(manifest()).hexdigest()
        scope = {"manifest_sha256": digest, "device_id": DEVICE}
        owner_scope = {"manifest_sha256": digest, "device_id": OWNER_DEVICE}
        with self.assertRaises(worker.dpapi.NativeDpapiDenied):
            worker.dpapi.seal_for_current_user(BEARER, **scope)
        owner_blob = worker.dpapi.seal_for_current_user(BEARER, **owner_scope)
        # Simulate the service identity gate only; the crypto is real DPAPI
        # under the disposable runner's account, not the service account.
        with patch.object(worker, "service_sid_verified", return_value=True):
            with self.assertRaises(worker.Win32WorkerDenied):
                worker.unseal_service_bearer(owner_blob, **scope)
            service_blob = worker.seal_service_bearer(BEARER, **scope)
            self.assertEqual(worker.unseal_service_bearer(service_blob, **scope), BEARER)
            with self.assertRaises(worker.dpapi.NativeDpapiDenied):
                worker.dpapi.unseal_for_current_user(service_blob, **owner_scope)

            expiry = int(time.time()) + 200
            config_bytes = worker.prepare_service_device_config(
                manifest(), worker.Paired("windows", DEVICE, BEARER, worker.RELAY),
                expected_release=RELEASE, expires_at=expiry)
            self.assertNotIn(BEARER.encode("ascii"), config_bytes)
            candidate = worker.parse_local_session(
                manifest(), config_bytes, expected_release=RELEASE,
                expected_manifest_sha256=digest)
            self.assertEqual(candidate.expires_at, expiry)
            self.assertEqual(worker.unseal_service_bearer(candidate.sealed_bearer, **scope), BEARER)
            request = json.dumps({"device_id": DEVICE, "bearer": BEARER,
                                  "expires_at": expiry}).encode("ascii")
            output = io.BytesIO()
            worker.provision_stdio(RELEASE,
                io.BytesIO(struct.pack(">I", len(request)) + request), output,
                source_reader=lambda *_: manifest())
            output_bytes = output.getvalue()
            self.assertEqual(struct.unpack(">I", output_bytes[:4])[0], len(output_bytes) - 4)
            self.assertNotIn(BEARER.encode("ascii"), output_bytes)
            candidate = worker.parse_local_session(
                manifest(), output_bytes[4:], expected_release=RELEASE,
                expected_manifest_sha256=digest)
            self.assertEqual(worker.unseal_service_bearer(candidate.sealed_bearer, **scope), BEARER)
            with patch.object(worker.dpapi, "_crypt") as crypt:
                for bad in (
                    worker.Paired("windows", admission.REVOKED_LEGACY_ID, BEARER, worker.RELAY),
                    worker.Paired("yfc-vps", DEVICE, BEARER, worker.RELAY),
                ):
                    with self.assertRaises(worker.Win32WorkerDenied):
                        worker.prepare_service_device_config(
                            manifest(), bad, expected_release=RELEASE, expires_at=expiry)
                crypt.assert_not_called()


def load_tests(loader, tests, pattern):
    if sys.platform == "win32":
        return tests
    names = [name for name in loader.getTestCaseNames(Win32KernelIdentityNegative)
             if name != "test_service_envelope_is_incompatible_with_owner_envelope"]
    return unittest.TestSuite([
        loader.loadTestsFromTestCase(NoHostWorkerSecurity),
        unittest.TestSuite(Win32KernelIdentityNegative(name) for name in names),
    ])


if __name__ == "__main__":
    unittest.main()
