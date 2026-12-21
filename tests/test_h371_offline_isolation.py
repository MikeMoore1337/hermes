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
        self.reader.handle.assert_called_once()
        self.assertEqual(self.reader.handle.call_args.args[0]["method"], "initialize")
        self.reader.close.assert_called_once()

    def test_denial(self):
        self.token.return_value = False
        self.assertEqual(worker.main(["--offline-isolation"]), 2)
        self.profile.assert_not_called()
        self.launch.assert_not_called()

    def test_probe_failure(self):
        self.reader.handle.side_effect = TimeoutError()
        self.assertEqual(worker.main(["--offline-isolation"]), 2)
        self.reader.close.assert_called_once()

    def test_error_response(self):
        self.reader.handle.return_value = {"error": {}}
        self.assertEqual(worker.main(["--offline-isolation"]), 2)
        self.reader.close.assert_called_once()

    def test_mixed_mode_rejected(self):
        self.assertEqual(worker.main(["--offline-isolation", "--run-once"]), 2)
        self.launch.assert_not_called()
