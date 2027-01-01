"""Contract tests with temporary roots, signed requests and a job double."""
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

from device_fabric import windows_host_session as host
from device_fabric.native_effect_admission import LocalAdmissionConfig
from device_fabric.native_effect_grants import SCHEMA, NativeEffect, sign_envelope
from scripts.h15_native_effect_receipts import inspect


def grant(config, payload, *, project="hermes", age=0):
    timestamp = int(time.time()) - age
    effect = NativeEffect(SCHEMA, config.device_id, project, str(uuid.uuid4()),
                          "process_run", "", hashlib.sha256(payload).hexdigest(),
                          timestamp + 120)
    return sign_envelope(effect, issuer_key=config.verifier_key, now=timestamp)


class Job:
    def __init__(self, sid, root, *, application, arguments, private_temp, desktop, host_check):
        if host_check() is not True:
            raise ValueError()
        self.command = (application, arguments)
        self.out, self.err, self.input = [], [], []
        self.closed = threading.Event()
        self.kill_requested = threading.Event()
        self.code = None
        self.confirmed = True

    def write(self, data, *, timeout):
        self.input.append(data)

    def poll(self):
        return self.code

    def read(self):
        return self.out.pop(0) if self.out else b""

    def read_stderr(self):
        return self.err.pop(0) if self.err else b""

    def request_job_stop(self):
        self.kill_requested.set()

    def terminate_confirmed(self):
        return self.confirmed

    def close(self):
        self.closed.set()


class HostFixture(unittest.TestCase):
    desktop = "synthetic"
    parent = None

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="hc4-", dir=self.parent)
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root, self.scratch, state = base / "test directory", base / "temp", base / "state"
        for folder in (self.root, self.scratch, state):
            folder.mkdir(mode=0o700)
        self.config = LocalAdmissionConfig(state, "hc4-win-" + uuid.uuid4().hex,
                                            frozenset({"hermes"}), os.urandom(48))
        self.verified, self.revoked = True, False
        self.channel = object()

    def broker(self, commands, sid=1):
        info = self.root.lstat()
        pin = host.WindowsHostPin(self.root, info.st_dev, info.st_ino, sid,
                                  self.scratch, self.desktop, frozenset(commands))
        session = host.WindowsHostSession(pin, self.config, channel=self.channel,
                                          verified=lambda: self.verified,
                                          revoked=lambda: self.revoked)
        self.addCleanup(session.close)
        return session

    def send(self, broker, tool, args):
        token = grant(self.config, broker.payload(tool, args))
        return broker.dispatch(self.channel, broker.session, tool, args, token)


class WindowsSessionTests(HostFixture):
    def setUp(self):
        super().setUp()
        for name, value in (("AppContainerTerminal", Job), ("_system_directory", lambda: self.scratch),
                            ("restricted_service_token", lambda: True)):
            mock = patch.object(host, name, value)
            mock.start()
            self.addCleanup(mock.stop)
        self.cmd = {"shell": "cmd", "command": "echo hello"}
        self.ps = {"shell": "powershell", "command": "[Console]::ReadLine()"}
        self.allowed = [(a["shell"], a["command"]) for a in (self.cmd, self.ps)]
        self.worker = self.broker(self.allowed)

    def query(self, tool):
        return self.worker.dispatch(self.channel, self.worker.session, tool, {})

    def test_relay_uses_channel_local_alias_and_out_of_band_grants_only(self):
        def call(tool, args, authorization=None):
            return self.worker.relay_call(self.channel, tool, args, local_grant=authorization)

        token = grant(self.config, self.worker.payload(host.START, self.ps))
        start = call(host.START, dict(self.ps, timeout_ms=1000, deviceId=self.config.device_id), token)
        self.assertNotIn("session", start)
        pid = start["pid"]
        for invalid in ({"pid": pid + 1}, {"pid": True}, {"pid": pid, "deviceId": "other"}):
            with self.assertRaises(host.SessionDenied):
                call(host.STOP, invalid)
        line = {"input": "once"}
        send = grant(self.config, self.worker.payload(host.INPUT, line))
        call(host.INPUT, dict(line, pid=pid), send)
        self.assertEqual(call(host.READ, {"pid": pid})["status"], "running")
        self.assertEqual(call(host.STOP, {"pid": pid})["status"], "terminated")
        victim = self.broker(self.allowed)
        injected = grant(self.config, victim.payload(host.START, self.ps))
        with self.assertRaises(host.SessionDenied):
            victim.relay_call(self.channel, host.START, dict(self.ps, grant=injected))
        self.assertIsNone(victim._terminal)

    def test_denies_non_service_broker_even_when_config_reports_verified(self):
        with patch.object(host, "restricted_service_token", return_value=False):
            with self.assertRaises(host.SessionDenied):
                self.send(self.worker, host.START, self.ps)
        self.assertIsNone(self.worker._terminal)

    def test_powershell_utf8_split_pipe_input_and_nonzero_exit(self):
        result = self.send(self.worker, host.START, self.ps)
        self.assertEqual(inspect(self.config.state_directory, result["operation_id"]), "completed")
        job = self.worker._terminal
        self.assertTrue(job.command[0].endswith("powershell.exe"))
        self.assertIn("-NoProfile", job.command[1])
        prefix = job.command[1][-1]
        for stream in ("Input", "Output", "Error"):
            self.assertIn("OpenStandard" + stream + "()", prefix)
        self.assertNotIn("::InputEncoding=", prefix)
        self.assertNotIn("::OutputEncoding=", prefix)
        self.send(self.worker, host.INPUT, {"input": "строка"})
        self.assertEqual(job.input, ["строка\r\n".encode()])
        binary = "тест".encode()
        job.out = [binary[:1]]
        self.assertEqual(self.query(host.READ)["stdout"], "")
        job.out, job.err, job.code = [binary[1:]], [b"diagnostic"], 7
        result = self.query(host.READ)
        self.assertEqual((result["stdout"], result["stderr"], result["exit_code"]),
                         ("тест", "diagnostic", 7))
        self.assertTrue(job.closed.is_set())

    def test_foreign_channel_wrong_session_and_cancel_only_owned_job(self):
        self.send(self.worker, host.START, self.cmd)
        job = self.worker._terminal
        for other, session in ((object(), self.worker.session), (self.channel, uuid.uuid4().hex)):
            for tool in (host.INPUT, host.STOP, host.READ):
                with self.assertRaises(host.SessionDenied):
                    self.worker.dispatch(other, session, tool, {})
        self.assertEqual(job.input, [])
        self.assertFalse(job.closed.is_set())
        self.send(self.worker, host.INPUT, {"input": "hello"})
        job.out = ["ответ".encode("utf-16-le")]
        self.assertEqual(self.query(host.READ)["stdout"], "ответ")
        self.assertEqual(self.query(host.STOP)["status"], "terminated")
        self.assertTrue(job.closed.is_set())

    def test_denies_unsupported_elevation_local_override_and_uncertain_termination(self):
        for args in (dict(self.cmd, elevated=True), dict(self.cmd, shell="runas"),
                     dict(self.cmd, command="other"), dict(self.cmd, cwd="other")):
            with self.assertRaises(host.SessionDenied):
                self.worker.payload(host.START, args)
        self.send(self.worker, host.START, self.cmd)
        self.worker._terminal.confirmed = False
        self.assertEqual(self.query(host.STOP)["status"], "unconfirmed")

    def test_reject_signature_substitution_old_channel_and_expiry(self):
        for change in ({"project": "other"}, {"age": 300}, {}):
            broker = self.broker(self.allowed)
            scope = broker if change else self.worker
            token = grant(self.config, scope.payload(host.START, self.cmd), **change)
            with self.assertRaises(host.SessionDenied):
                broker.dispatch(self.channel, broker.session, host.START, self.cmd, token)
            self.assertIsNone(broker._terminal)
        token = grant(self.config, self.worker.payload(host.START, self.ps))
        with self.assertRaises(host.SessionDenied):
            self.worker.dispatch(self.channel, self.worker.session, host.START, self.cmd, token)

    def test_inactive_boundary_or_revoke_closes_idle_job(self):
        for attribute, state in (("verified", False), ("revoked", True), ("revoked", None)):
            broker = self.broker(self.allowed)
            self.send(broker, host.START, self.ps)
            job = broker._terminal
            setattr(self, attribute, state)
            self.assertTrue(job.closed.wait(2))
            with self.assertRaises(host.SessionDenied):
                broker.dispatch(self.channel, broker.session, host.READ, {})
            self.verified, self.revoked = True, False

    def test_input_replay_never_writes_twice(self):
        self.send(self.worker, host.START, self.cmd)
        job = self.worker._terminal
        data = {"input": "data"}
        token = grant(self.config, self.worker.payload(host.INPUT, data))
        self.worker.dispatch(self.channel, self.worker.session, host.INPUT, data, token)
        with self.assertRaises(host.SessionDenied):
            self.worker.dispatch(self.channel, self.worker.session, host.INPUT, data, token)
        self.assertEqual(job.input, [b"data\r\n"])

    def test_crossed_root_and_link_suppress_launch(self):
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(self.scratch), str(self.root / "link"))
        else:
            (self.root / "link").symlink_to(self.scratch, target_is_directory=True)
        with self.assertRaises(host.SessionDenied):
            self.send(self.worker, host.START, self.ps)
        self.assertIsNone(self.worker._terminal)
        broker = self.broker(self.allowed)
        self.root.rename(self.root.with_name("previous"))
        self.root.mkdir()
        with self.assertRaises(host.SessionDenied):
            self.send(broker, host.START, self.cmd)

    def test_output_budget_is_shared_by_both_streams(self):
        self.send(self.worker, host.START, self.ps)
        job = self.worker._terminal
        job.out, job.err = [b"a" * host.MAX_OUTPUT], [b"b"]
        with self.assertRaises(host.SessionDenied):
            self.query(host.READ)
        self.assertTrue(job.closed.is_set())

    def test_deadline_kills_job_while_foreground_dispatch_holds_broker_lock(self):
        with patch.object(host, "MAX_SECONDS", 0.4):
            self.send(self.worker, host.START, self.ps)
            job = self.worker._terminal
            with self.worker._lock:
                self.assertTrue(job.kill_requested.wait(2))
            self.assertTrue(job.closed.wait(2))

    def test_expired_session_terminates_without_a_client_poll(self):
        with patch.object(host, "MAX_SECONDS", 0.4):
            self.send(self.worker, host.START, self.ps)
            self.assertTrue(self.worker._terminal.closed.wait(2))
