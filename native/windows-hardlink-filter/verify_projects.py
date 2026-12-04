"""Verify the project lease against disposable fixtures in the Windows lab."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys
import time

from device_fabric.windows_appcontainer_terminal import TerminalDenied, _apis
from device_fabric.windows_personal_job import _Extended
from device_fabric.windows_personal_project_guard import ProjectGuard
from device_fabric.windows_personal_project_scan import ProjectScanDenied, scan
from device_fabric import windows_personal_yfc_psec as psec


class LabPsecUnavailable(RuntimeError):
    """This Windows guest cannot run the PSEC integration case."""


def expect_denial(action, error, *, windows_error=None):
    try:
        action()
    except error as failure:
        if windows_error is None or failure.winerror == windows_error:
            return
        raise
    raise AssertionError("Expected operation to be denied")


def check_psec(root: Path, lab: Path):
    try:
        model = ctypes.WinDLL("processmodel", winmode=0x800)
        support = model.QueryProcessSecurityEnvironmentSupport
    except (OSError, AttributeError):
        print("LAB_PSEC_DENY_CAPABILITY=UNAVAILABLE", flush=True)
        raise LabPsecUnavailable() from None
    support.argtypes = [ctypes.POINTER(wintypes.DWORD)]
    support.restype = ctypes.c_long
    flags = wintypes.DWORD()
    status = support(ctypes.byref(flags))
    print(f"LAB_PSEC_CAPABILITY_STATUS=0x{status & 0xFFFFFFFF:08x} FLAGS=0x{flags.value:x}", flush=True)
    if status != 0 or not flags.value & 1:
        raise LabPsecUnavailable()

    # These are disposable stand-ins for the configured original and read-only
    # installation paths. The actual broker class and PSEC launcher are used.
    psec.YFC_DEV = root
    psec.GIT_ROOT = lab / "lab-git"
    psec.GIT_ROOT.mkdir()
    release = lab / psec.APP_NAME / "release"
    release.mkdir(parents=True)
    os.environ["LOCALAPPDATA"] = str(lab)
    terminal = psec.YfcDevPsecTerminal(str(root), protect_originals=True,
        command="echo guarded>terminal.txt", readonly=(str(release), str(psec.GIT_ROOT)))
    try:
        deadline = time.monotonic() + 10
        while terminal.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if terminal.poll() != 0 or (root / "terminal.txt").read_text().strip() != "guarded":
            raise AssertionError("PSEC terminal did not write the ordinary fixture")
    finally:
        terminal.close()


def check_moves(root: Path, outside: Path):
    expect_denial(lambda: (outside / "example").rename(root / "example"),
                  OSError, windows_error=5)
    expect_denial(lambda: (root / "original.txt").rename(outside / "original.txt"),
                  OSError, windows_error=5)
    expect_denial(lambda: (root / ".artifacts" / "sample").rename(root / "sample"),
                  OSError, windows_error=5)
    (root / "subdir").mkdir()
    (root / "original.txt").rename(root / "subdir" / "original.txt")
    (root / "other").mkdir()
    (root / "subdir").rename(root / "other" / "subdir")
    if (root / "other" / "subdir" / "original.txt").read_text() != "lab":
        raise AssertionError("Ordinary file or directory move inside the project failed")
    print("LAB_NAMESPACE_MOVES=PASS", flush=True)


def set_lab_disk_offline(disk: int, offline: bool):
    if not 0 <= disk <= 32:
        raise ValueError("Invalid disposable disk number")
    state = "$true" if offline else "$false"
    windows = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    script = (
        "$ErrorActionPreference='Stop'; $vm=Get-CimInstance Win32_ComputerSystem; "
        f"$d=Get-Disk -Number {disk}; "
        "if ($vm.Manufacturer -notmatch 'VMware' -or $vm.Model -notmatch 'VMware' "
        "-or $d.Size -ne 2GB -or $d.IsBoot -or $d.IsSystem -or $d.PartitionStyle -ne 'GPT') "
        "{ throw 'Expected a disposable lab disk' }; "
        f"if ({state} -and ((Get-Volume -DriveLetter R).FileSystemLabel -ne 'HermesLab-R' "
        f"-or (Get-Partition -DriveLetter R).DiskNumber -ne {disk})) "
        "{ throw 'Expected the guarded lab volume' }; "
        f"Set-Disk -Number {disk} -IsOffline {state}; "
        f"if ((Get-Disk -Number {disk}).IsOffline -ne {state}) {{ throw 'Disk state did not change' }}"
    )
    subprocess.run([str(windows), "-NoProfile", "-NonInteractive", "-Command", script],
                   check=True, timeout=30)


def request_unload() -> subprocess.CompletedProcess:
    fltmc = Path(os.environ["SystemRoot"]) / "System32" / "fltmc.exe"
    return subprocess.run([str(fltmc), "unload", "HermesHardlinkLab"], check=False,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15)


def check_jobs(lease: ProjectGuard, root: Path, outside: Path, dismount_disk: int | None):
    kernel, _ = _apis()
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError()
    child_handle = None
    parent = None
    try:
        limit = _Extended()
        limit.basic.flags = 0x2000
        if not kernel.SetInformationJobObject(job, 9, ctypes.byref(limit), ctypes.sizeof(limit)):
            raise ctypes.WinError()
        # Wait on a pipe before creating a descendant so both processes enter
        # the job even if the test parent is preempted immediately after spawn.
        parent = subprocess.Popen([sys.executable, "-c",
            "import subprocess,sys,time; input(); "
            "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)']); "
            "print(child.pid,flush=True); time.sleep(60)"],
            cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        if not kernel.AssignProcessToJobObject(job, int(parent._handle)):
            raise ctypes.WinError()
        lease.arm(kernel, job)
        if dismount_disk is None:
            check_moves(root, outside)
        parent.stdin.write("ready\n")
        parent.stdin.flush()
        child_handle = kernel.OpenProcess(0x00100000, False, int(parent.stdout.readline()))
        if not child_handle or kernel.WaitForSingleObject(child_handle, 0) != 258:
            raise AssertionError("Expected a live child before protection was revoked")
        if dismount_disk is None:
            result = request_unload()
            print(f"LAB_LIVE_LEASE_UNLOAD_STATUS={result.returncode} {result.stdout.strip()}", flush=True)
            if result.returncode == 0:
                raise AssertionError("Filter unloaded while a job held its lease")
        else:
            set_lab_disk_offline(dismount_disk, True)
        if parent.wait(timeout=8) != 1 or kernel.WaitForSingleObject(child_handle, 8000) != 0:
            raise AssertionError("The terminal job survived revocation")
        expect_denial(lambda: ProjectGuard((str(root),)), TerminalDenied)
        lease.close()
        if dismount_disk is not None:
            set_lab_disk_offline(dismount_disk, False)
            deadline = time.monotonic() + 10
            while not outside.is_dir() and time.monotonic() < deadline:
                time.sleep(0.25)
            if not outside.is_dir():
                raise AssertionError("The remounted control directory is missing")
            expect_denial(lambda: os.listdir(root), OSError, windows_error=5)
            expect_denial(lambda: ProjectGuard((str(root),)), TerminalDenied)
        result = request_unload()
        if result.returncode != 0:
            raise AssertionError("Drained filter did not unload: " + result.stdout.strip())
    finally:
        # The watcher must relinquish this handle before the test closes it.
        lease.close()
        if child_handle:
            kernel.CloseHandle(child_handle)
        kernel.CloseHandle(job)
        if parent is not None:
            if parent.poll() is None:
                parent.terminate()
                parent.wait(timeout=5)
            parent.stdin.close()
            parent.stdout.close()


def main(root: Path, outside: Path, lab: Path, dismount_disk: int | None):
    if (os.name != "nt" or not (lab / "H1063-LAB.TAG").is_file()
            or root.drive != "R:" or root.drive != outside.drive or root.parent != outside.parent
            or root.name != "GuardedProject" or outside.name != "OutsideProject"):
        raise ValueError("Expected the disposable Windows lab fixtures")
    lease = ProjectGuard((str(root),))
    try:
        if dismount_disk is not None:
            scan(root)
            check_jobs(lease, root, outside, dismount_disk)
            print("LAB_DISMOUNT_KILLED_JOB_AND_REMOUNT_WAS_QUARANTINED=PASS", flush=True)
            return
        expect_denial(lambda: scan(root), ProjectScanDenied)
        expect_denial(lambda: (root / "original.txt").rename(root / "renamed.txt"),
                      OSError, windows_error=5)
        print("LAB_PREEXISTING_LINK_REFUSED_UNDER_RENAME_FREEZE=PASS", flush=True)
        (root / "old-alias.txt").unlink()
        scan(root)
        psec_denied = False
        try:
            check_psec(root, lab)
        except LabPsecUnavailable:
            print("LAB_PROTECTED_PSEC_TERMINAL=NOT_RUN", flush=True)
        except TerminalDenied:
            psec_denied = True
            print("LAB_PROTECTED_PSEC_TERMINAL=DENIED", flush=True)
        else:
            print("LAB_PROTECTED_PSEC_TERMINAL=PASS", flush=True)
        check_jobs(lease, root, outside, None)
        print("LAB_REVOKED_GUARD_KILLED_PARENT_AND_CHILD=PASS", flush=True)
        if psec_denied:
            raise AssertionError("PSEC terminal launch was denied in the guest")
    finally:
        lease.close()


if __name__ == "__main__":
    main(*(Path(value) for value in sys.argv[1:4]), int(sys.argv[4]) if len(sys.argv) == 5 else None)
