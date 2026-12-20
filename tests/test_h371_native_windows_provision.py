"""Provisioning client refusal tests; no owner credentials or host access."""
import io
import os
import unittest
from unittest.mock import Mock, patch

from scripts import h371_native_windows_provision as provision


class NativeProvisionClientTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows handle conversion")
    def test_wrong_pipe_server_never_receives_plaintext(self):
        kernel = Mock()
        kernel.CreateFileW.return_value = 123
        with patch.object(provision, "_verified_server", return_value=False), \
             patch("msvcrt.open_osfhandle") as convert:
            with self.assertRaises(provision.ProvisionDenied):
                provision._exchange(kernel, Mock(), b"synthetic-request", "a" * 64)
        convert.assert_not_called()
        kernel.CloseHandle.assert_called_once_with(123)
        # Identification-only protects the elevated client from server impersonation.
        self.assertEqual(kernel.CreateFileW.call_args.args[5], 0x00110000)

    def test_unknown_argument_is_sanitized(self):
        with patch("sys.stderr", new_callable=io.StringIO) as error:
            self.assertEqual(provision.main(["--bearer", "synthetic-private-value"]), 2)
        self.assertEqual(error.getvalue().strip(), "H371_SERVICE_PROVISION_HOLD")

    def test_truncated_reply_is_refused(self):
        with self.assertRaises(provision.ProvisionDenied):
            provision._exact(io.BytesIO(b"abc"), 4)


def load_tests(loader, tests, pattern):
    if os.name == "nt":
        return tests
    names = [name for name in loader.getTestCaseNames(NativeProvisionClientTests)
             if name != "test_wrong_pipe_server_never_receives_plaintext"]
    return unittest.TestSuite(NativeProvisionClientTests(name) for name in names)
