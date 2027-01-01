"""Exercise task-controller decisions with in-memory PowerShell task doubles."""
import base64
import os
from pathlib import Path
import subprocess
import unittest


class RegistrationTaskTests(unittest.TestCase):
    def _check_stop_start_and_wrong_action(self):
        script = Path(__file__).resolve().parents[1] / 'scripts' / 'h454_windows_personal_registration_task.ps1'
        source = r'''
$ErrorActionPreference = 'Stop'
$global:testState = 'Running'
function global:Get-ScheduledTask {
  [CmdletBinding()] param($TaskName,$TaskPath)
  [pscustomobject]@{ State=$global:testState; Settings=[pscustomobject]@{Enabled=$true};
    Actions=@([pscustomobject]@{Execute='C:\safe\pythonw.exe';Arguments='safe-args'});
    Triggers=@([pscustomobject]@{UserId='S-1-5-21-123'});
    Principal=[pscustomobject]@{UserId='S-1-5-21-123';LogonType='Interactive';RunLevel='Limited'} }
}
function global:Stop-ScheduledTask { [CmdletBinding()] param($TaskName,$TaskPath) $global:testState='Ready' }
function global:Start-ScheduledTask { [CmdletBinding()] param($TaskName,$TaskPath) $global:testState='Running' }
function global:Get-CimInstance { [CmdletBinding()] param([Parameter(Position=0)]$ClassName,$Filter) return @() }
function global:Start-Sleep { [CmdletBinding()] param($Milliseconds) }
try {
  $argsCommon = @{ExpectedExecutable='C:\safe\pythonw.exe';ExpectedArguments='safe-args';
    ExpectedSid='S-1-5-21-123';BootstrapDigest=('a'*64)}
  & $env:H454_TASK_TEST_FILE -Mode Check @argsCommon
  & $env:H454_TASK_TEST_FILE -Mode Stop @argsCommon
  if ($global:testState -ne 'Ready') { throw 'not stopped' }
  & $env:H454_TASK_TEST_FILE -Mode Start @argsCommon
  if ($global:testState -ne 'Running') { throw 'not started' }
  $argsCommon.ExpectedArguments='wrong'
  try { & $env:H454_TASK_TEST_FILE -Mode Stop @argsCommon; throw 'wrong task accepted' }
  catch { if ($_.Exception.Message -eq 'wrong task accepted') { throw } }
  if ($global:testState -ne 'Running') { throw 'wrong task changed' }
  Write-Output 'REGISTRATION_TASK_SYNTHETIC=PASS'
  exit 0
} catch { Write-Error $_; exit 1 }
'''
        env = os.environ.copy()
        env['H454_TASK_TEST_FILE'] = str(script)
        encoded = base64.b64encode(source.encode('utf-16-le')).decode('ascii')
        result = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
            text=True, capture_output=True, env=env, timeout=30,
            creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('REGISTRATION_TASK_SYNTHETIC=PASS', result.stdout)


if os.name == 'nt':
    RegistrationTaskTests.test_check_stop_start_and_wrong_action = (
        RegistrationTaskTests._check_stop_start_and_wrong_action)


class PersonalExitRecoveryTests(unittest.TestCase):
    def setUp(self):
        import hashlib
        import tempfile
        from types import SimpleNamespace
        from unittest.mock import patch
        from scripts import h454_windows_personal_recovery as recovery
        from scripts import h454_windows_personal_worker as worker
        from scripts.h454_windows_personal_yfc_action import GATE
        from device_fabric import windows_personal_commander_bundle as bundle
        from device_fabric import windows_personal_commander_config as config
        from device_fabric import windows_personal_commander_status as status
        from device_fabric import windows_personal_yfc_psec as psec

        self.recovery = recovery
        self.assertEqual(recovery.GATE, GATE)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        release = self.base / "release"
        (release / "code/scripts").mkdir(parents=True)
        verifier = release / "code/device_fabric/windows_personal_commander_bundle.py"
        verifier.parent.mkdir()
        verifier.write_bytes(Path(bundle.__file__).read_bytes())
        self.verifier = verifier
        (self.base / "bootstrap").mkdir()
        (self.base / "bootstrap/h454_windows_personal_yfc_bootstrap.py").write_bytes(b"fixture")
        private = self.base / "worker-private"
        private.mkdir()
        manifest = bundle.manifest(release)
        (private / "release-manifest.json").write_bytes(manifest)
        self.device = private / "device.json"
        self.device.write_bytes(b"config")
        self.root = self.base / "test directory"
        self.root.mkdir()
        candidate = SimpleNamespace(profile="yfc-dev", bundle_sha256=hashlib.sha256(manifest).hexdigest(),
                                    ca_sha256="b" * 64, release_sha="f" * 40, device_id="fixture",
                                    owner_sid="fixture", roots=())
        original = recovery._read

        def read(path, size):
            return b"interpreter" if path.name == "pythonw.exe" else original(path, size)

        def mock(*args, **kwargs):
            item = patch.object(*args, **kwargs)
            self.addCleanup(item.stop)
            return item.start()

        mock(recovery, "_read", side_effect=read)
        mock(config, "parse_config", return_value=candidate)
        mock(config, "unseal", return_value="fixture")
        mock(config, "roots_for", return_value=(str(self.root),))
        mock(worker, "current_sid", return_value="fixture")
        mock(worker, "load_ca", return_value=b"fixture")
        self.live = mock(status, "bearer_state", return_value=True)
        self.task = mock(recovery, "_task", return_value="1234")
        self.probe = mock(psec, "YfcDevPsecTerminal")
        self.probe.return_value.poll.return_value = 0
        self.stages = []

    def check(self, start=True):
        return self.recovery._preflight(self.base, self.stages.append, start=start)

    def test_check_only_and_authorized_single_start(self):
        self.assertEqual(self.check(False), "PREFLIGHT_ONLY")
        self.assertEqual(self.task.call_count, 1)
        self.probe.assert_not_called()
        self.task.reset_mock()
        self.assertEqual(self.check(), "TASK_RUNNING_RELAY_UNVERIFIED")
        self.assertEqual(self.task.call_count, 2)
        self.assertEqual(self.task.call_args.args[-1], "1234")
        self.assertEqual(self.task.call_args.kwargs, {"start": True})
        self.assertEqual(self.probe.call_args.kwargs["command"], "exit /b 0")
        self.probe.return_value.close.assert_called_once()

    def test_status_loss_and_metadata_refusal_never_start(self):
        self.live.side_effect = [True, None]
        with self.assertRaises(ValueError):
            self.check()
        self.assertEqual(self.task.call_count, 1)
        self.live.side_effect = None
        os.link(self.device, self.root / "bad")
        # An aliased private file must also fail before any probe.
        with self.assertRaises(ValueError):
            self.check()
        (self.root / "bad").unlink()
        (self.root / "one").write_bytes(b"test")
        os.link(self.root / "one", self.root / "two")
        with self.assertRaises(ValueError):
            self.check()
        self.assertEqual(self.stages[-1], "metadata_root_1")
        self.assertFalse(any(c.kwargs for c in self.task.call_args_list))

    def test_probe_failure_or_state_drift_cannot_launch(self):
        self.probe.return_value.poll.return_value = 1
        with self.assertRaises(ValueError):
            self.check()
        self.probe.return_value.close.assert_called_once()
        self.probe.return_value.poll.return_value = 0
        self.probe.return_value.close.side_effect = lambda: self.device.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.check()
        self.assertEqual(self.stages[-1], "recheck")
        self.assertFalse(any(c.kwargs for c in self.task.call_args_list))

    def test_wrong_verifier_never_imported(self):
        self.verifier.write_text("raise RuntimeError('not verified')")
        with self.assertRaises(ValueError):
            self.check()
        self.task.assert_not_called()

    if os.name == "nt":
        def test_windows_scheduler_control_with_local_doubles(self):
            import json
            # Use only synthetic in-memory tasks. The CI runner is elevated.
            source = self.recovery.CONTROL
            a = source.index("if ([Security.Principal.WindowsPrincipal]")
            b = source.index("function Sid", a)
            fixture = r'''
$global:state='Ready'
function Get-ScheduledTask {
    param($TaskName,$TaskPath)
    [pscustomobject]@{
        State=$global:state
        Triggers=@([pscustomobject]@{CimClass=@{CimClassName='MSFT_TaskLogonTrigger'};UserId=$owner.User.Value})
        Actions=@([pscustomobject]@{CimClass=@{CimClassName='MSFT_TaskExecAction'};Execute='pythonw.exe';Arguments='pinned'})
        Principal=@{UserId=$owner.User.Value;LogonType='Interactive';RunLevel='Limited'}
        Settings=@{Enabled=$true;MultipleInstances='IgnoreNew'}
    }
}
function Get-ScheduledTaskInfo {param($TaskName,$TaskPath)
    [pscustomobject]@{LastRunTime=[DateTime]::FromFileTimeUtc(1234); LastTaskResult=$expected.code}
}
function Start-ScheduledTask {param($InputObject) $global:state='Running'}
function Start-Sleep {param($Seconds)}
'''
            ps = str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")
            for code, stamp, args, allowed in ((21, "1234", "pinned", True),
                    (20, "1234", "pinned", False), (21, "1235", "pinned", False),
                    (21, "1234", "other", False)):
                data = json.dumps(dict(exe="pythonw.exe", args=args, stamp=stamp, start=True, code=code))
                result = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command",
                                        source[:a] + fixture + source[b:]], capture_output=True,
                                        input=data.encode("ascii"), timeout=15)
                self.assertEqual(result.returncode == 0, allowed, result.stderr)


if __name__ == '__main__':
    unittest.main()
