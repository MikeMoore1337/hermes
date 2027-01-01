"""Terminal session behavior with disposable, deterministic process doubles."""
import unittest
import time
import os
import sys
import ctypes
import subprocess
import queue
import threading
from types import SimpleNamespace
from unittest.mock import Mock, patch

from device_fabric import windows_personal_terminal_sessions as sessions
from device_fabric.windows_appcontainer_terminal import AppContainerTerminal


class Terminal:
    next_pid = 100

    def __init__(self, _sid, _root, *, command):
        self.pid = Terminal.next_pid
        Terminal.next_pid += 1
        self.chunks = []
        self.status = None
        self.closed = False
        self.writes = []
        if command == "failed":
            self.chunks = [b"failure\n"]
            self.status = 7
        elif command == "lines":
            self.chunks = [b"first\nsecond\nthird\n"]

    def read(self):
        return self.chunks.pop(0) if self.chunks else b""

    def poll(self):
        return self.status

    def write(self, data):
        self.writes.append(data)
        self.chunks.append(b"response\n")

    def close(self):
        self.closed = True

    def terminate_confirmed(self):
        if self.closed:
            return False
        self.status = 1
        return True


class TerminalSessionsTests(unittest.TestCase):
    def setUp(self):
        self.created = []
        def factory(*args, **kwargs):
            terminal = Terminal(*args, **kwargs)
            self.created.append(terminal)
            return terminal
        self.broker = sessions.PersonalTerminalSessions(1, "synthetic", factory=factory, encoding="utf-8")

    def tearDown(self):
        self.broker.close()

    def start(self, command="interactive"):
        result = self.broker.dispatch("start_process", {"command": command, "timeout_ms": 0})
        self.assertFalse(result["isError"], result)
        return self.created[-1]

    def test_interaction_tracks_only_its_own_session_and_terminates_it(self):
        terminal = self.start()
        result = self.broker.dispatch("interact_with_process", {
            "pid": terminal.pid, "input": "synthetic input", "timeout_ms": 0})
        self.assertEqual(terminal.writes, [b"synthetic input\n"])
        self.assertEqual(result["content"][0]["text"], "response\n")
        self.assertTrue(self.broker.dispatch("force_terminate", {"pid": terminal.pid + 999})["isError"])
        self.assertFalse(terminal.closed)
        self.assertFalse(self.broker.dispatch("force_terminate", {"pid": terminal.pid})["isError"])
        self.assertTrue(terminal.closed)
        self.assertTrue(self.broker.dispatch("read_process_output", {"pid": terminal.pid})["isError"])

    def test_unconfirmed_termination_is_unknown_and_session_is_not_reused(self):
        terminal = self.start()
        attempts = []
        terminal.terminate_confirmed = lambda: attempts.append('request') or False
        result = self.broker.dispatch("force_terminate", {"pid": terminal.pid})
        self.assertTrue(result["isError"])
        self.assertEqual(result["content"][0]["text"], "H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY")
        self.assertEqual(attempts, ['request'])
        self.assertTrue(terminal.closed)
        self.assertTrue(self.broker.dispatch("force_terminate", {"pid": terminal.pid})["isError"])
        self.assertEqual(attempts, ['request'])

    def test_already_exited_session_does_not_send_a_termination_request(self):
        terminal = self.start()
        terminal.status = 0
        terminal.terminate_confirmed = lambda: self.fail('unexpected termination request')
        result = self.broker.dispatch("force_terminate", {"pid": terminal.pid})
        self.assertFalse(result["isError"])
        self.assertIn("already exited", result["content"][0]["text"])

    def test_nonzero_exit_is_error_and_output_is_not_duplicated(self):
        result = self.broker.dispatch("start_process", {"command": "failed", "timeout_ms": 0})
        self.assertTrue(result["isError"])
        self.assertIn("code 7", result["content"][0]["text"])
        self.assertIn("failure", result["content"][0]["text"])
        result = self.broker.dispatch("read_process_output", {"pid": self.created[-1].pid, "timeout_ms": 0})
        self.assertTrue(result["isError"])
        self.assertNotIn("failure", result["content"][0]["text"])

    def test_completed_read_keeps_output_and_reports_exit_separately(self):
        for code in (0, 7):
            with self.subTest(code=code):
                terminal = self.start()
                terminal.chunks = [b"final output\n"]
                terminal.status = code
                result = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
                self.assertEqual(result["isError"], code != 0)
                self.assertEqual(result["content"], [
                    {"type": "text", "text": "final output\n"},
                    {"type": "text", "text": f"Exited with code {code}; buffered output may remain."},
                ])
                again = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
                self.assertEqual(again["content"], [{"type": "text", "text": f"Exited with code {code}"}])

    def test_completed_interaction_keeps_output_and_reports_exit_separately(self):
        terminal = self.start()
        def finish_on_write(data):
            terminal.writes.append(data)
            terminal.chunks.append(b"final response\n")
            terminal.status = 7
        terminal.write = finish_on_write
        result = self.broker.dispatch("interact_with_process", {
            "pid": terminal.pid, "input": "finish", "timeout_ms": 0})
        self.assertTrue(result["isError"])
        self.assertEqual(terminal.writes, [b"finish\n"])
        self.assertEqual(result["content"], [
            {"type": "text", "text": "final response\n"},
            {"type": "text", "text": "Exited with code 7; buffered output may remain."},
        ])

    def test_completed_process_retains_later_output_pages(self):
        terminal = self.start()
        terminal.chunks = [b"x" * 65536, b"y" * 34464]
        terminal.status = 0
        first = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        second = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        self.assertEqual(first["content"][0]["text"] + second["content"][0]["text"], "x" * 65536 + "y" * 34464)
        self.assertEqual(first["content"][1]["text"], "Exited with code 0; buffered output may remain.")
        self.assertEqual(second["content"][1]["text"], "Exited with code 0; buffered output may remain.")

    def test_pagination_and_split_utf8_do_not_lose_bytes(self):
        terminal = self.start("lines")
        page = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "offset": 1, "length": 1})
        self.assertEqual(page["content"][0]["text"], "second\n")
        terminal.chunks = [b"\xd0"]
        self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        terminal.chunks = [b"\xb0\n"]
        result = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        self.assertEqual(result["content"][0]["text"], "а\n")

    def test_session_limit_and_bad_arguments_do_not_start_extra_processes(self):
        for _ in range(sessions.MAX_SESSIONS):
            self.start()
        before = len(self.created)
        self.assertTrue(self.broker.dispatch("start_process", {"command": "x", "timeout_ms": 0})["isError"])
        self.assertTrue(self.broker.dispatch("start_process", {"command": "x", "timeout_ms": True})["isError"])
        self.assertEqual(len(self.created), before)

    def test_local_session_limit_bounds_new_starts_without_stopping_existing_sessions(self):
        self.broker.configure_session_limit(1)
        self.assertEqual(self.broker.session_limit(), 1)
        first = self.start()
        refused=self.broker.dispatch('start_process', {'command':'x','timeout_ms':0})
        self.assertTrue(refused['isError'])
        self.assertEqual(refused['content'][0]['text'],'HERMES_TERMINAL_SESSION_LIMIT_REACHED_BEFORE_START')
        self.assertEqual(len(self.created), 1)
        self.broker.configure_session_limit(2)
        second = self.start()
        self.broker.configure_session_limit(1)
        self.assertFalse(first.closed)
        self.assertFalse(second.closed)
        self.assertTrue(self.broker.dispatch('start_process', {'command':'x','timeout_ms':0})['isError'])
        first.status = 0
        self.assertTrue(self.broker.dispatch('start_process', {'command':'x','timeout_ms':0})['isError'])
        second.status = 0
        self.start()
        self.assertEqual(len(self.created), 3)
        for value in (0, 9, True, 1.5, '1', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.broker.configure_session_limit(value)
        self.assertEqual(self.broker.session_limit(), 1)

    def test_output_overflow_stops_session_and_can_be_cleared(self):
        terminal = self.start()
        terminal.chunks = [b"x" * 65536 for _ in range(9)]
        result = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        if not result["isError"]:
            result = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        self.assertTrue(result["isError"])
        self.assertTrue(terminal.closed)
        cleanup = self.broker.dispatch("force_terminate", {"pid": terminal.pid})
        self.assertTrue(cleanup["isError"])
        self.assertEqual(cleanup["content"][0]["text"], "H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY")

    def test_background_drains_output_without_a_client_read(self):
        terminal = self.start()
        terminal.chunks = [b"x" * 65536]
        session = self.broker._sessions[terminal.pid]
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            with session.lock:
                if session.bytes_seen == 65536:
                    break
            time.sleep(0.01)
        self.assertEqual(session.bytes_seen, 65536)

    def test_exited_process_drains_fragmented_output_before_finalizing(self):
        for background in (True, False):
            with self.subTest(background=background):
                terminal = Terminal(1, "synthetic", command="interactive")
                terminal.status = 0
                terminal.chunks = [b"x"] * 15 + [b"\xd0", b"\xb0"] + [b"y"] * 10
                session = sessions._Session(terminal, "utf-8")
                if background:
                    self.broker._drain(session)
                else:
                    self.assertEqual(self.broker._wait(session, 0), 0)
                self.assertTrue(session.finalized)
                self.assertEqual(session.data, "x" * 15 + "а" + "y" * 10)
                self.assertEqual(terminal.chunks, [])

    def test_finished_processes_do_not_exhaust_active_session_limit(self):
        for _ in range(sessions.MAX_RETAINED + 1):
            result = self.broker.dispatch("start_process", {"command": "failed", "timeout_ms": 0})
            self.assertTrue(result["isError"])
            self.assertIn("code 7", result["content"][0]["text"])
        self.assertEqual(len(self.created), sessions.MAX_RETAINED + 1)
        self.assertTrue(self.created[0].closed)
        self.assertFalse(self.created[-1].closed)

    def test_large_line_is_returned_in_bounded_chunks_without_loss(self):
        terminal = self.start()
        terminal.chunks = [b"x" * 65536, b"y" * 34464]
        first = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        second = self.broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
        one = first["content"][0]["text"]
        two = second["content"][0]["text"]
        self.assertEqual(len(one), sessions.MAX_RESPONSE_CHARS)
        self.assertEqual(one + two, "x" * 65536 + "y" * 34464)

    def test_configured_windows_encoding_applies_to_input_and_output(self):
        terminal = Terminal(1, "synthetic", command="interactive")
        broker = sessions.PersonalTerminalSessions(1, "synthetic", factory=lambda *_a, **_k: terminal,
                                                   encoding="cp866")
        try:
            result = broker.dispatch("start_process", {"command": "interactive", "timeout_ms": 0})
            self.assertFalse(result["isError"])
            terminal.chunks = ["Привет\n".encode("cp866")]
            result = broker.dispatch("read_process_output", {"pid": terminal.pid, "timeout_ms": 0})
            self.assertEqual(result["content"][0]["text"], "Привет\n")
            broker.dispatch("interact_with_process", {"pid": terminal.pid, "input": "Привет", "timeout_ms": 0})
            self.assertEqual(terminal.writes[-1], "Привет\n".encode("cp866"))
        finally:
            broker.close()


class TerminationObservationTests(unittest.TestCase):
    def setUp(self):
        self.terminal = object.__new__(AppContainerTerminal)
        self.request = Mock(return_value=1)
        self.terminal._k = SimpleNamespace(TerminateJobObject=self.request)
        self.terminal._closed = False
        self.terminal._job = 100
        self.terminal._process = 200

    def test_confirmed_requires_job_observation_after_one_request(self):
        self.terminal.poll = Mock(side_effect=[None, 0])
        with patch('device_fabric.windows_appcontainer_terminal.time.sleep'):
            self.assertTrue(self.terminal.terminate_confirmed())
        self.request.assert_called_once_with(100, 1)
        self.assertEqual(self.terminal.poll.call_count, 2)

    def test_request_failure_or_unobserved_exit_stays_unknown(self):
        self.terminal.poll = Mock(return_value=None)
        self.request.return_value = 0
        self.assertFalse(self.terminal.terminate_confirmed())
        self.terminal.poll.assert_not_called()
        self.request.return_value = 1
        with patch('device_fabric.windows_appcontainer_terminal.time.monotonic', side_effect=[0, 6]):
            self.assertFalse(self.terminal.terminate_confirmed())
        self.assertEqual(self.request.call_count, 2)

    def test_observation_failure_stays_unknown(self):
        self.terminal.poll = Mock(side_effect=OSError('synthetic'))
        self.assertFalse(self.terminal.terminate_confirmed())
        self.request.assert_called_once_with(100, 1)


if os.name == 'nt':
    # Exercise the new, separate session on the same disposable Windows
    # workflow that checks legacy broker compatibility and job ownership.
    from tests.hc4_windows_runner import WindowsHostAppContainerTests

    class WindowsJobTerminationTests(unittest.TestCase):
        def test_owned_job_and_child_termination_are_observed(self):
            from ctypes import wintypes
            from device_fabric.windows_appcontainer_terminal import _Accounting, _apis
            from device_fabric.windows_personal_job import _Extended
            kernel, _ = _apis()
            job = kernel.CreateJobObjectW(None, None)
            self.assertTrue(job)
            limits = _Extended()
            limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            terminal = object.__new__(AppContainerTerminal)
            terminal._k = kernel
            terminal._closed = False
            terminal._job = job
            terminal._process = terminal._input = terminal._output = None
            child = None
            try:
                self.assertTrue(kernel.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
                script = ("import subprocess,sys,time;sys.stdin.readline();"
                          "subprocess.Popen([sys.executable,'-c','import time; time.sleep(120)'],"
                          "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
                          "print('ready',flush=True);time.sleep(120)")
                child = subprocess.Popen([sys.executable, '-c', script],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, creationflags=subprocess.CREATE_NO_WINDOW)
                kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                kernel.OpenProcess.restype = wintypes.HANDLE
                terminal._process = kernel.OpenProcess(0x00100501, False, child.pid)
                self.assertTrue(terminal._process)
                self.assertTrue(kernel.AssignProcessToJobObject(job, terminal._process))
                child.stdin.write('start\n')
                child.stdin.flush()
                ready = queue.Queue()
                threading.Thread(target=lambda: ready.put(child.stdout.readline()), daemon=True).start()
                self.assertEqual(ready.get(timeout=10), 'ready\n')
                accounting = _Accounting()
                self.assertTrue(kernel.QueryInformationJobObject(job, 1, ctypes.byref(accounting),
                                                                 ctypes.sizeof(accounting), None))
                self.assertGreaterEqual(accounting.active, 2)
                self.assertTrue(terminal.terminate_confirmed())
                self.assertIsNotNone(child.wait(timeout=10))
            finally:
                terminal.close()
                if child is not None:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=10)
                    child.stdin.close()
                    child.stdout.close()

if __name__ == "__main__":
    unittest.main()
