"""GitHub-hosted Windows fixture only. No service changes or original roots."""
import ctypes
from ctypes import wintypes
import os
import subprocess
import time
from pathlib import Path
import re
import unittest
from unittest.mock import patch
import uuid

from device_fabric import windows_host_session as host
from device_fabric import windows_native_read_pipe as pipe
from device_fabric.windows_native_service_desktop import ServiceReaderDesktop
from scripts.h454_native_win32_worker import service_sid_verified
from tests.test_hc4_windows_host_session import HostFixture


class WindowsHostAppContainerTests(HostFixture):
    stage = "initial"

    def setUp(self):
        self.assertIsNotNone(self.parent)
        self.assertTrue(service_sid_verified())
        self.assertTrue(host.restricted_service_token())
        super().setUp()
        self.stage = "profile"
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
        self.stage = "acl"
        tool = host._system_directory() / "icacls.exe"
        for folder, args in (
            (self.root, ["/grant", principal + ":(OI)(CI)RX"]),
            (self.scratch, ["/grant", principal + ":(OI)(CI)M"]),
            (self.scratch, ["/setintegritylevel", "(OI)(CI)L"]),
        ):
            result = subprocess.run([str(tool), str(folder), *args],
                                    capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0)
        self.stage = "desktop"
        desktop = ServiceReaderDesktop(self.sid.value)
        self.addCleanup(desktop.close)
        self.desktop = desktop.path
        self.stage = "prepared"

    def start_job(self, shell, command):
        self.stage = "broker_" + shell
        broker = self.broker([(shell, command)], self.sid.value)
        factory = host.AppContainerTerminal

        def observe(*args, **kwargs):
            from device_fabric.windows_appcontainer_terminal import TerminalDenied
            try:
                return factory(*args, **kwargs)
            except TerminalDenied as error:
                self.stage = f"{error.stage}_{error.winerror}"
                raise

        with patch.object(host, "AppContainerTerminal", observe):
            try:
                self.send(broker, host.START, {"shell": shell, "command": command})
            except host.SessionDenied:
                self.fail(f"AppContainer launch refused at {self.stage!r}")
        self.stage = "running_" + shell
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
        self.stage = f"cmd_exit_{code}"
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
        # Only sanitized characteristics may leave the service fixture.
        flags = [label for label in ("handle", "denied", "exception", "language",
                                      "method", "parameter", "access", "syntax", "console")
                 if label in err.lower()]
        self.stage = (f"powershell_exit_{code}_out{len(out)}_err{len(err)}"
                      f"_text{int(out.strip() == 'Привет из Hermes')}"
                      f"_diag{int(err.strip() == 'diagnostic')}_" + "_".join(flags))
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "Привет из Hermes")
        self.assertEqual(err.strip(), "diagnostic")

    def test_hc4_wire_and_real_job(self):
        from tests.host_wire import Socket, wire, result, call, link
        from tests.test_hc4_windows_host_session import grant
        from device_fabric.host_protocol import OwnerPipe
        from device_fabric import host_worker as worker

        class TerminalFrames(Socket):
            def recv(self, *, timeout):
                if not self.frames:
                    response = result(self.sent[-1])
                    if response["status"] == "finished":
                        raise TimeoutError()
                    time.sleep(.15)
                    self.frames.append(call(host.READ, {"pid": response["pid"]}))
                return super().recv(timeout=timeout)

        self.stage = "host_acl"
        state = self.config.state_directory
        worker.PersonalReplay(state, create=True)
        acl = tuple(worker.windows_acl_digest(p) for p in (self.root, self.scratch, state))
        command = "echo HC4WIRE & exit /b 7"
        info = self.root.lstat()
        pin = host.WindowsHostPin(self.root, info.st_dev, info.st_ino, self.sid.value, self.scratch,
                                  self.desktop, frozenset({("cmd", command)}))
        self.stage = "host_wire"
        start = call(host.START, {"shell": "cmd", "command": command, "timeout_ms": 4000})
        with wire([start], socket_type=TerminalFrames) as (ws, connect), patch.object(
                OwnerPipe, "request", side_effect=lambda *a: grant(self.config, a[-1])):
            outcome = worker.run_windows(link(self.config), connect=connect, pin=pin,
                                         acl_pins=acl, service_verified=service_sid_verified)
        self.stage = "host_result"
        self.assertEqual(outcome, "idle_timeout")
        self.assertEqual(result(ws.sent[-1])["exit_code"], 7)
        self.assertIn("HC4WIRE", "".join(result(f)["stdout"] for f in ws.sent[2:]))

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


def check_disposable_service(root: Path) -> str:
    """Executed only by the restricted H371 GitHub SCM fixture, never by SCM code."""
    if (not service_sid_verified() or root.parent != Path(os.environ["ProgramData"])
            or not re.fullmatch(r"HermesH371Fixture-[0-9]+-[0-9]+", root.name)
            or not (root / "receipt" / "synthetic-envelope.bin").is_file()):
        return "unexpected_fixture"
    failures = []
    for name in unittest.defaultTestLoader.getTestCaseNames(WindowsHostAppContainerTests):
        test = WindowsHostAppContainerTests(name)
        test.parent = root / "receipt"
        result = test.run()
        if not result.wasSuccessful() or result.skipped:
            # No process output, paths, raw exceptions or access tokens.
            reason = "unknown"
            for _, trace in result.errors + result.failures:
                tail = trace.strip().splitlines()[-1].split(":")[0]
                if re.fullmatch(r"[a-zA-Z_.]+", tail):
                    reason = tail
            failures.append(f"{name}_{test.stage}_{reason}")
    return " ".join(failures)
