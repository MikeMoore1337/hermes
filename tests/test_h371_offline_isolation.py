"""The pre-pairing check cannot fall through to a network session."""
import unittest
from unittest.mock import patch

from scripts import h454_native_win32_worker as worker


class OfflineIsolation(unittest.TestCase):
    def setUp(self):
        def replace(obj, name):
            return self.enterContext(patch.object(obj, name))

        self.token = replace(worker, "service_sid_verified")
        self.scratch = replace(worker.read_pipe, "verified_frozen_scratch")
        self.token.return_value = self.scratch.return_value = True
        self.cleanup = replace(worker, "_release_probe_profile")
        self.profile = replace(worker.read_pipe, "prepare_profile")
        self.launch = replace(worker.read_pipe.NativeReadPipe, "launch")
        self.reader = self.launch.return_value
        self.network = replace(worker, "run_trusted_once")
        self.provision = replace(worker, "provision_stdio")

    def tearDown(self):
        self.network.assert_not_called()
        self.provision.assert_not_called()

    def test_handshake(self):
        self.reader.handle.return_value = {"result": {"serverInfo": worker.read_pipe.mcp.SERVER,
                                                     "protocolVersion": worker.read_pipe.mcp.PROTOCOL}}
        self.assertEqual(worker.main(["--offline-isolation"]), 0)
        self.cleanup.assert_called_once_with()
        self.reader.handle.assert_called_once()
        self.assertEqual(self.reader.handle.call_args.args[0]["method"], "initialize")
        self.reader.close.assert_called_once()

    def test_denial(self):
        self.token.return_value = False
        self.assertEqual(worker.main(["--offline-isolation"]), 41)
        self.profile.assert_not_called()
        self.launch.assert_not_called()

    def test_probe_failure(self):
        self.reader.handle.side_effect = TimeoutError()
        self.assertEqual(worker.main(["--offline-isolation"]), 45)
        self.reader.close.assert_called_once()

    def test_error_response(self):
        self.reader.handle.return_value = {"error": {}}
        self.assertEqual(worker.main(["--offline-isolation"]), 45)
        self.reader.close.assert_called_once()

    def test_mixed_mode_rejected(self):
        self.assertEqual(worker.main(["--offline-isolation", "--run-once"]), 2)
        self.launch.assert_not_called()

    def test_scratch(self):
        self.scratch.return_value = False
        self.assertEqual(worker.main(["--offline-isolation"]), 42)
        self.profile.assert_not_called()
        self.cleanup.assert_not_called()

    def test_existing_profile_preserved(self):
        self.profile.side_effect = ValueError()
        self.assertEqual(worker.main(["--offline-isolation"]), 43)
        self.cleanup.assert_not_called()
        self.launch.assert_not_called()

    def test_launch_denied(self):
        self.launch.side_effect = ValueError()
        self.assertEqual(worker.main(["--offline-isolation"]), 44)
        self.cleanup.assert_called_once_with()

    def test_cleanup_failure_overrides_return(self):
        self.reader.handle.return_value = {"error": {}}
        self.cleanup.side_effect = OSError()
        self.assertEqual(worker.main(["--offline-isolation"]), 46)
        self.reader.close.assert_called_once()

    def test_only_reader_gate_codes_propagate(self):
        for raw, expected in [(51, 51), (57, 57), (50, 45), (58, 45), (0, 45),
                              (None, 45), ("51", 45), (True, 45)]:
            with self.subTest(raw=raw):
                self.reader.handle.side_effect = worker.read_pipe.NativeReadPipeDenied(exit_code=raw)
                self.assertEqual(worker.main(["--offline-isolation"]), expected)

    def test_each_gate_stops_before_stdio(self):
        from contextlib import ExitStack
        gates = ("configure_service_pilot_roots", "configure_reader_volumes",
                 "verified_frozen_scratch", "verified_reader_desktop", "verified_read_roots",
                 "verified_scm_descendants", "verified_excluded_pilot_root")
        for index, name in enumerate(gates):
            with self.subTest(name=name), ExitStack() as stack:
                probes = [stack.enter_context(patch.object(worker.read_pipe, n, return_value=True))
                          for n in gates]
                serve = stack.enter_context(patch.object(worker.read_pipe.mcp, "serve"))
                probes[index].return_value = False
                self.assertEqual(worker.main(["--isolated-read-stdio"]), 51 + index)
                probes[index].side_effect = ValueError()
                self.assertEqual(worker.main(["--isolated-read-stdio"]), 51 + index)
                for skipped in probes[index + 1:]:
                    skipped.assert_not_called()
                serve.assert_not_called()
