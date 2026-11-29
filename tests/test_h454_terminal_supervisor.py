"""Real Linux session processes; fixtures use only temporary files."""
import os
import platform
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from scripts import h454_terminal_supervisor as supervisor


SUPERVISOR = Path(__file__).resolve().parents[1] / "scripts/h454_terminal_supervisor.py"
PERL_SUPERVISOR = SUPERVISOR.with_suffix(".pl")


@unittest.skipUnless(sys.platform == "linux", "Linux subreaper required")
class TerminalSupervisorTests(unittest.TestCase):
    supervisor_prefix = [sys.executable, "-I", "-B", str(SUPERVISOR)]

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="h454-session-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.processes = []
        self.pidfds = []
        self.addCleanup(self.cleanup_processes)

    def cleanup_processes(self):
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
        for fd in self.pidfds:
            try:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
            except ProcessLookupError:
                pass
            finally:
                os.close(fd)

    def launch(self, command):
        process = subprocess.Popen(
            [*self.supervisor_prefix, str(os.getpid()), *command],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.processes.append(process)
        return process

    def wait_for_file(self, path):
        deadline = time.monotonic() + 5
        while not path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(path.exists(), "fixture process did not start")
        return int(path.read_text(encoding="ascii"))

    @staticmethod
    def running(pid):
        try:
            return Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1][0] not in ("Z", "X", "x")
        except (FileNotFoundError, ProcessLookupError):
            return False

    def test_disappearing_proc_entry_is_not_running(self):
        for error in (FileNotFoundError, ProcessLookupError):
            with self.subTest(error=error.__name__), \
                 patch.object(Path, "read_text", side_effect=error):
                self.assertFalse(self.running(12345))
        with patch.object(Path, "read_text", side_effect=PermissionError), \
             self.assertRaises(PermissionError):
            self.running(12345)

    def test_dead_proc_states_are_not_running_but_live_states_are(self):
        for state, expected in (('Z', False), ('X', False), ('x', False),
                                ('R', True), ('S', True), ('D', True), ('T', True),
                                ('t', True), ('I', True), ('Q', True)):
            with self.subTest(state=state), \
                 patch.object(Path, 'read_text', return_value=f'123 (fixture ) name) {state} 1 2 3'):
                self.assertEqual(self.running(123), expected)

    def test_detached_descendant_terminates_and_other_session_continues(self):
        marker = self.root / "detached.pid"
        escaped = ("import os,time;from pathlib import Path;os.setsid();"
                   f"Path({str(marker)!r}).write_text(str(os.getpid()));time.sleep(30)")
        worker = ("import subprocess,sys,time;"
                  f"subprocess.Popen([sys.executable,'-c',{escaped!r}]);time.sleep(0.2)")
        first = self.launch([sys.executable, "-c", worker])
        second = self.launch([sys.executable, "-c", "import time;time.sleep(30)"])
        descendant = self.wait_for_file(marker)
        self.pidfds.append(os.pidfd_open(descendant))
        self.assertTrue(self.running(descendant))
        time.sleep(0.4)
        self.assertIsNone(first.poll(), "supervisor must retain an orphaned descendant")
        first.terminate()
        self.assertEqual(first.wait(timeout=5), 128 + signal.SIGTERM)
        self.assertFalse(self.running(descendant))
        self.assertIsNone(second.poll())

    def test_normal_exit_preserves_output_and_status(self):
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid()), sys.executable,
             "-c", "import sys;print('fixture output');sys.exit(7)"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 7)
        self.assertEqual(result.stdout, "fixture output\n")

    def test_interactive_stdin_reaches_command(self):
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid()), sys.executable, "-c",
             "print('reply:' + input())"], input="fixture\n", capture_output=True,
            text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "reply:fixture\n")

    def test_pid1_parent_is_accepted_without_running_as_pid1(self):
        libc = Mock()
        libc.prctl.return_value = 0
        child = Mock(pid=42)
        with patch.object(supervisor.sys, "argv", ["supervisor", "1", "fixture"]), \
             patch.object(supervisor.signal, "signal"), \
             patch.object(supervisor.ctypes, "CDLL", return_value=libc), \
             patch.object(supervisor.Path, "read_text", return_value=""), \
             patch.object(supervisor.os, "getppid", return_value=1), \
             patch.object(supervisor.subprocess, "Popen", return_value=child), \
             patch.object(supervisor.os, "waitpid", side_effect=[(42, 7 << 8), ChildProcessError]):
            self.assertEqual(supervisor.main(), 7)

    def test_inherited_ignored_sigchld_does_not_hide_child_exit(self):
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid()),
             sys.executable, "-c", "raise SystemExit(7)"],
            preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN),
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 7)

    def test_wrong_parent_cannot_start_command(self):
        marker = self.root / "should-not-exist"
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid() + 100000),
             sys.executable, "-c", f"from pathlib import Path;Path({str(marker)!r}).touch()"],
            capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 125)
        self.assertIn("HERMES_TERMINAL_SUPERVISOR_UNAVAILABLE", result.stderr)
        self.assertFalse(marker.exists())

    def test_zero_parent_cannot_start_command(self):
        result = subprocess.run(
            [*self.supervisor_prefix, "0", sys.executable,
             "-c", "raise SystemExit(7)"], capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 125)
        self.assertIn("HERMES_TERMINAL_SUPERVISOR_UNAVAILABLE", result.stderr)

    def test_parent_death_terminates_supervisor_and_descendant(self):
        supervisor_marker = self.root / "supervisor.pid"
        child_marker = self.root / "child.pid"
        child = ("import os,time;from pathlib import Path;"
                 f"Path({str(child_marker)!r}).write_text(str(os.getpid()));time.sleep(30)")
        parent = ("import os,subprocess,sys,time;from pathlib import Path;"
                  f"p=subprocess.Popen({self.supervisor_prefix!r}+["
                  f"str(os.getpid()),sys.executable,'-c',{child!r}],"
                  "stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);"
                  f"Path({str(supervisor_marker)!r}).write_text(str(p.pid));time.sleep(30)")
        owner = subprocess.Popen([sys.executable, "-c", parent])
        self.processes.append(owner)
        supervisor = self.wait_for_file(supervisor_marker)
        descendant = self.wait_for_file(child_marker)
        self.pidfds.extend((os.pidfd_open(supervisor), os.pidfd_open(descendant)))
        owner.kill()
        owner.wait(timeout=3)
        deadline = time.monotonic() + 5
        while (self.running(supervisor) or self.running(descendant)) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(self.running(descendant))
        self.assertFalse(self.running(supervisor))


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64"
                     and Path("/usr/bin/perl").is_file(), "Linux x86-64 system Perl required")
class PerlTerminalSupervisorTests(TerminalSupervisorTests):
    supervisor_prefix = ["/usr/bin/perl", "-T", str(PERL_SUPERVISOR)]

    def test_writable_path_is_restored_for_the_command(self):
        original_path = f"{self.root}:/usr/bin:/bin"
        env = dict(os.environ, PATH=original_path)
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid()), sys.executable, "-c",
             "import os;print(os.environ['PATH'])"],
            env=env, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, original_path + "\n")

    def test_absent_path_remains_absent_for_the_command(self):
        env = dict(os.environ)
        env.pop("PATH", None)
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid()), sys.executable, "-c",
             "import os;print('PATH' in os.environ)"],
            env=env, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "False\n")

    def test_path_with_shell_metacharacters_is_not_executed(self):
        marker = self.root / "injected"
        original_path = f"{self.root}/$(touch {marker}):/usr/bin:/bin"
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid()), sys.executable, "-c",
             "import os;print(os.environ['PATH'])"],
            env=dict(os.environ, PATH=original_path), capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, original_path + "\n")
        self.assertFalse(marker.exists())

    def test_perl_startup_overrides_do_not_execute(self):
        marker = self.root / "perl-override"
        env = dict(os.environ, PERL5OPT=f"-M{marker}")
        result = subprocess.run(
            [*self.supervisor_prefix, str(os.getpid()), sys.executable, "-c", "print('safe')"],
            env=env, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "safe\n")
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
