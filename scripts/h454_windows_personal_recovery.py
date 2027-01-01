"""Owner-local recovery of the installed limited Personal task after exit 21 only.

Use an ordinary owner console outside projects. Run with python -I -B -S.
By default inspect only. --start-once also runs the existing PSEC exit probe
and requests one start of the SAME verified task. No installer, registration,
stop, automatic retry, policy changes or output of private exception details.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

# Standalone operator file. Keep synchronized with the reviewed verifier and
# original action builder. Never import an unverified local checkout.
VERIFIER = "ff7a4b1c472d91fe223fa6ea10307377946f9147e2c6b6cea7c3ff9a581baa72"
GATE = (
    "import hashlib,pathlib,sys\n"
    "p=pathlib.Path(sys.argv[1]); b=p.read_bytes()\n"
    "if hashlib.sha256(b).hexdigest()!=sys.argv[2]: raise SystemExit(2)\n"
    "sys.argv=[str(p),*sys.argv[3:]]\n"
    "exec(compile(b,str(p),'exec'),{'__name__':'__main__','__file__':str(p)})\n"
)
CONTROL = r"""
$ErrorActionPreference='Stop'
$env:PSModulePath=$PSHOME+'\Modules'
$expected=[Console]::In.ReadToEnd() | ConvertFrom-Json
$owner=[Security.Principal.WindowsIdentity]::GetCurrent()
if ([Security.Principal.WindowsPrincipal]::new($owner).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'limited owner required'}
function Sid([string]$s) {
    if ($s -match '^S-1-[0-9-]+$') {return $s}
    return ([Security.Principal.NTAccount]::new($s)).Translate([Security.Principal.SecurityIdentifier]).Value
}
$name='HermesCommanderYfcPersonal'
function Checked {
    $t=Get-ScheduledTask -TaskPath '\' -TaskName $name
    if (@($t).Count -ne 1 -or @($t.Actions).Count -ne 1 -or @($t.Triggers).Count -ne 1 -or
        $t.Triggers[0].CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger' -or
        $t.Actions[0].CimClass.CimClassName -ne 'MSFT_TaskExecAction' -or
        $t.Actions[0].Execute -ine $expected.exe -or $t.Actions[0].Arguments -cne $expected.args -or
        (Sid $t.Principal.UserId) -cne $owner.User.Value -or (Sid $t.Triggers[0].UserId) -cne $owner.User.Value -or
        $t.Principal.LogonType -ne 'Interactive' -or $t.Principal.RunLevel -ne 'Limited' -or
        $t.Settings.Enabled -ne $true -or $t.Settings.MultipleInstances -ne 'IgnoreNew') {throw 'identity'}
    return $t
}
$t=Checked
$i=Get-ScheduledTaskInfo -TaskPath '\' -TaskName $name
$stamp=$i.LastRunTime.ToFileTimeUtc().ToString()
if ($t.State -ne 'Ready' -or $i.LastTaskResult -ne 21 -or
    ($expected.stamp -and $stamp -cne $expected.stamp)) {throw 'state'}
if ($expected.start -eq $true) {
    if (!$expected.stamp) {throw 'missing preflight'}
    Start-ScheduledTask -InputObject $t
    Start-Sleep -Seconds 5
    if ((Checked).State -ne 'Running') {throw 'not running'}
    Start-Sleep -Seconds 20
    if ((Checked).State -ne 'Running') {throw 'not stable'}
}
[Console]::WriteLine($stamp)
"""


def _directory(path):
    if (not path.is_absolute() or path.resolve(strict=True) != path
            or any(not stat.S_ISDIR(p.lstat().st_mode)
                   or getattr(p.lstat(), "st_file_attributes", 0) & 0x400
                   for p in (path, *path.parents))):
        raise ValueError()


def _read(path, limit):
    _directory(path.parent)
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or getattr(before, "st_file_attributes", 0) & 0x400
            or not 0 < before.st_size <= limit):
        raise ValueError()
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(limit + 1)
        if (len(raw) != before.st_size or any(not os.path.samestat(before, info)
                or info.st_nlink != 1 or info.st_size != before.st_size
                or info.st_mtime_ns != before.st_mtime_ns
                for info in (opened, os.fstat(stream.fileno()), path.lstat()))):
            raise ValueError()
    return raw


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _task(exe, arguments, stamp=None, *, start=False):
    if start and not stamp:
        raise ValueError()
    system = Path(os.environ["SystemRoot"]) / "System32"
    ps = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    _directory(ps.parent)
    data = json.dumps({"exe": str(exe), "args": arguments, "stamp": stamp, "start": start})
    result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", CONTROL],
                            cwd=system, input=data.encode("ascii"), stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, check=True, timeout=60)
    current = result.stdout.decode("ascii").strip()
    if not current.isdigit() or (stamp is not None and current != stamp):
        raise ValueError()
    return current


def _preflight(base, stage, *, start):
    release = base / "release"
    private = base / "worker-private"
    bootstrap = base / "bootstrap" / "h454_windows_personal_yfc_bootstrap.py"
    verifier = release / "code" / "device_fabric" / "windows_personal_commander_bundle.py"
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    stage("layout")
    _read(pythonw, 16 * 1024 * 1024)
    source = _read(verifier, 128 * 1024)
    if _sha(source.replace(b"\r\n", b"\n")) != VERIFIER:
        raise ValueError()
    manifest = _read(private / "release-manifest.json", 32 * 1024 * 1024)
    digest = _sha(manifest)
    boot = _sha(_read(bootstrap, 128 * 1024))
    arguments = subprocess.list2cmdline(["-I", "-B", "-c", GATE, str(bootstrap),
                                        boot, digest, _sha(source)])
    stage("task_identity_or_result")
    stamp = _task(pythonw, arguments)
    stage("bundle")
    ns = {"__name__": "_verified_bundle", "__file__": str(verifier)}
    exec(compile(source, str(verifier), "exec"), ns)
    ns["verify"](release, manifest, digest)
    _directory(release / "code" / "scripts")
    sys.path.insert(0, str(release / "code"))
    try:
        from device_fabric import native_private_tls as tls
        from device_fabric import windows_personal_commander_config as config
        from device_fabric import windows_personal_commander_status as status
        from device_fabric.windows_personal_project_scan import scan
        from device_fabric.windows_personal_yfc_psec import GIT_ROOT, YfcDevPsecTerminal
        from scripts.h454_windows_personal_worker import current_sid, load_ca
        stage("owner_or_config")
        raw = _read(private / "device.json", config.MAX_CONFIG_BYTES)
        candidate = config.parse_config(raw)
        if candidate.profile not in ("owner-projects", "yfc-dev") or candidate.bundle_sha256 != digest:
            raise ValueError()
        ca = load_ca(candidate.ca_sha256)
        bearer = config.unseal(candidate, owner_sid=current_sid(), ca=ca, bundle_sha256=digest)
        relay = tls.PrivateRelay("windows", candidate.release_sha, tls.WINDOWS_LOOPBACK, ca)

        def active():
            stage("grant_or_private_tunnel")
            if status.bearer_state(relay, device_id=candidate.device_id, bearer=bearer) is not True:
                raise ValueError()

        active()
        roots = config.roots_for(candidate.profile, roots=candidate.roots)
        projects = candidate.profile == "owner-projects"
        for index, value in enumerate(roots, 1):
            stage("metadata_root_" + str(index))
            path = Path(value)
            _directory(path)
            scan(path, excluded=(path / ".artifacts",) if projects else ())
        if not start:
            return "PREFLIGHT_ONLY"
        stage("isolation_probe")
        options = {"project_roots": roots} if projects else {}
        probe = YfcDevPsecTerminal(roots[0], command="exit /b 0",
            writable=(str(base / "adapter-state"), *roots[1:]),
            readonly=(str(release), str(GIT_ROOT)), **options)
        try:
            until = time.monotonic() + 10
            while probe.poll() is None and time.monotonic() < until:
                time.sleep(.05)
            if probe.poll() != 0:
                raise ValueError()
        finally:
            probe.close()
        stage("recheck")
        ns["verify"](release, manifest, digest)
        if (_read(private / "device.json", config.MAX_CONFIG_BYTES) != raw
                or _sha(_read(bootstrap, 128 * 1024)) != boot or current_sid() != candidate.owner_sid
                or _read(private / "release-manifest.json", 32 * 1024 * 1024) != manifest):
            raise ValueError()
        active()
        stage("start_or_observation")
        _task(pythonw, arguments, stamp, start=True)
        return "TASK_RUNNING_RELAY_UNVERIFIED"
    finally:
        sys.path.remove(str(release / "code"))


def main():
    current = ["environment"]
    try:
        if (os.name != "nt" or not sys.flags.isolated or not sys.flags.no_site
                or not sys.dont_write_bytecode or sys.argv[1:] not in ([], ["--start-once"])):
            raise ValueError()
        base = Path(os.environ["LOCALAPPDATA"]) / "HermesCommanderPersonalPsec"
        _directory(base)
        outcome = _preflight(base, current.append, start=bool(sys.argv[1:]))
        print("WINDOWS_PERSONAL=" + outcome)
        return 0
    except Exception:
        print("WINDOWS_PERSONAL=HOLD stage=" + current[-1])
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
