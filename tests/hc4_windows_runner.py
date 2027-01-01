"""GitHub-hosted Windows fixture only. No service changes or original roots."""
import ctypes
from ctypes import wintypes
import os
import subprocess
import time
from unittest import skipUnless
from unittest.mock import patch
import uuid

from device_fabric import windows_host_session as host
from device_fabric import windows_native_read_pipe as pipe
from tests.test_hc4_windows_host_session import HostFixture


@skipUnless(os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REPOSITORY", "").lower() == "mikemoore1337/hermes",
            "temporary AppContainer requires the repository's hosted Windows runner")
class WindowsHostAppContainerTests(HostFixture):
    def setUp(self):
        super().setUp()
        name = "HermesHC4Fixture" + uuid.uuid4().hex
        env = ctypes.WinDLL("userenv", use_last_error=True)
        env.DeleteAppContainerProfile.argtypes = [ctypes.c_wchar_p]
        env.DeleteAppContainerProfile.restype = ctypes.c_long
        # The existing helper uses a fixed local constant. Replace it only
        # inside this fixture so the real read-only package is never selected.
        with patch.object(pipe, "PROFILE", name):
            pipe.prepare_profile()
            self.addCleanup(lambda: self.assertEqual(env.DeleteAppContainerProfile(name), 0))
            self.sid = pipe._profile_sid()
            self.addCleanup(pipe._free_sid, self.sid)
        api = ctypes.WinDLL("advapi32", use_last_error=True)
        api.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        sid = wintypes.LPWSTR()
        self.assertTrue(api.ConvertSidToStringSidW(self.sid, ctypes.byref(sid)))
        try:
            principal = "*" + sid.value
        finally:
            kernel = ctypes.WinDLL("kernel32")
            kernel.LocalFree.argtypes = [ctypes.c_void_p]
            kernel.LocalFree(sid)
        tool = host._system_directory() / "icacls.exe"
        for folder, args in (
            (self.root, ["/grant", principal + ":(OI)(CI)RX"]),
            (self.scratch, ["/grant", principal + ":(OI)(CI)M"]),
            (self.scratch, ["/setintegritylevel", "(OI)(CI)L"]),
        ):
            result = subprocess.run([str(tool), str(folder), *args],
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0)
        self.stage = None

    def start_job(self, shell, command):
        broker = self.broker([(shell, command)], self.sid.value)
        factory = host.AppContainerTerminal

        def observe(*args, **kwargs):
            from device_fabric.windows_appcontainer_terminal import TerminalDenied
            try:
                return factory(*args, **kwargs)
            except TerminalDenied as error:
                self.stage = (error.stage, error.winerror)
                raise

        with patch.object(host, "AppContainerTerminal", observe):
            try:
                self.send(broker, host.START, {"shell": shell, "command": command})
            except host.SessionDenied:
                self.fail(f"AppContainer launch refused at {self.stage!r}")
        return broker

    def collect(self, broker):
        out, err = [], []
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            reply = broker.dispatch(self.channel, broker.session, host.READ, {})
            out.append(reply["stdout"])
            err.append(reply["stderr"])
            if reply["exit_code"] is not None:
                return "".join(out), "".join(err), reply["exit_code"]
            time.sleep(0.05)
        self.fail("job did not exit")

    def test_hc4_real_cmd_streams_cwd_and_exit(self):
        job = self.start_job("cmd", "cd & echo Привет & echo diagnostic 1>&2 & exit /b 7")
        out, err, code = self.collect(job)
        self.assertEqual(code, 7)
        self.assertIn(self.root.name, out)
        self.assertIn("Привет", out)
        self.assertNotIn("diagnostic", out)
        self.assertEqual(err.strip(), "diagnostic")

    def test_hc4_real_powershell_utf8_input_and_streams(self):
        command = ("$line=[Console]::ReadLine();"
                   "[Console]::Out.WriteLine($line);"
                   "[Console]::Error.WriteLine('diagnostic');exit 0")
        job = self.start_job("powershell", command)
        self.send(job, host.INPUT, {"input": "Привет из Hermes"})
        out, err, code = self.collect(job)
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "Привет из Hermes")
        self.assertEqual(err.strip(), "diagnostic")

    def test_hc4_real_job_stop_and_junction_refusal(self):
        import _winapi
        job = self.start_job("cmd", "set /p answer=waiting")
        with self.assertRaises(host.SessionDenied):
            job.dispatch(object(), job.session, host.STOP, {})
        self.assertEqual(job.dispatch(self.channel, job.session, host.STOP, {})["status"],
                         "terminated")
        _winapi.CreateJunction(str(self.scratch), str(self.root / "junction"))
        cmd = "echo never"
        broker = self.broker([("cmd", cmd)], self.sid.value)
        with patch.object(host, "AppContainerTerminal") as launcher:
            with self.assertRaises(host.SessionDenied):
                self.send(broker, host.START, {"shell": "cmd", "command": cmd})
            launcher.assert_not_called()
