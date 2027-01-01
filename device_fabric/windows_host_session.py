"""HC-4: one authenticated channel, one pinned project and one Windows job.

This is the host side of an opt-in profile. The protected service adapter owns
the channel identity, package SID lifetime, ACL checks, keys, desktop and job.
Never construct any of those from a remote request. No SCM or relay changes.
"""
from __future__ import annotations

import codecs
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import stat
import threading
import time
from typing import Callable

from device_fabric.native_effect_admission import LocalAdmissionConfig, NativeEffectAdmission
from device_fabric.windows_appcontainer_terminal import AppContainerTerminal, MAX_WRITE, _apis
from device_fabric.windows_personal_project_scan import REPARSE, scan
from device_fabric.windows_personal_terminal_sessions import MAX_OUTPUT

PROFILE = "hermes-windows-host-v1"
START = "start_process"
INPUT = "interact_with_process"
READ = "read_process_output"
STOP = "force_terminate"
MAX_SECONDS = 60


class SessionDenied(ValueError):
    def __init__(self):
        super().__init__("windows_host_denied")


@dataclass(frozen=True, repr=False, slots=True)
class WindowsHostPin:
    root: Path
    device: int
    inode: int
    package_sid: int
    private_temp: Path
    desktop: str | None
    commands: frozenset[tuple[str, str]]


def restricted_service_token() -> bool:
    """Check the broker independently of configured service identity and ACLs."""
    if os.name != "nt":
        return False
    token = wintypes.HANDLE()
    kernel = None
    try:
        kernel, api = _apis()
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        api.IsTokenRestricted.argtypes = [wintypes.HANDLE]
        if (not api.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token))
                or not api.IsTokenRestricted(token)):
            return False
        # Session zero, not elevated, not an AppContainer itself.
        for kind in (12, 20, 29):
            value, size = wintypes.DWORD(), wintypes.DWORD()
            if (not api.GetTokenInformation(token, kind, ctypes.byref(value),
                                             ctypes.sizeof(value), ctypes.byref(size))
                    or size.value != ctypes.sizeof(value) or value.value != 0):
                return False
        return True
    except Exception:
        return False
    finally:
        if token and kernel:
            kernel.CloseHandle(token)


def _system_directory() -> Path:
    if os.name != "nt":
        raise SessionDenied()
    buf = ctypes.create_unicode_buffer(32768)
    length = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemDirectoryW(buf, len(buf))
    system = Path(buf.value)
    if (not 0 < length < len(buf) or not system.is_absolute()
            or system != Path(os.environ["SYSTEMROOT"]) / "System32"):
        raise SessionDenied()
    return system


def _invocation(shell: str, command: str) -> tuple[str, tuple[str, ...], str]:
    system = _system_directory()
    if shell == "cmd":
        # The launcher uses /d /q /u /s /c with cmd's native quoting rules.
        return str(system / "cmd.exe"), (command,), "utf-16-le"
    if shell == "powershell":
        # SCM jobs have redirected handles but no console code page to set.
        # Bind the actual pipes, without a BOM or delayed writes.
        prefix = (
            "$ErrorActionPreference='Stop';"
            "$OutputEncoding=[System.Text.UTF8Encoding]::new($false,$true);"
            "[Console]::SetIn([System.IO.StreamReader]::new("
            "[Console]::OpenStandardInput(),$OutputEncoding,$false));"
            "$hcOut=[System.IO.StreamWriter]::new([Console]::OpenStandardOutput(),$OutputEncoding);"
            "$hcErr=[System.IO.StreamWriter]::new([Console]::OpenStandardError(),$OutputEncoding);"
            "$hcOut.AutoFlush=$true;$hcErr.AutoFlush=$true;"
            "[Console]::SetOut($hcOut);[Console]::SetError($hcErr);"
        )
        return (str(system / "WindowsPowerShell" / "v1.0" / "powershell.exe"),
                ("-NoLogo", "-NoProfile", "-NonInteractive", "-Command", prefix + command),
                "utf-8")
    raise SessionDenied()


class WindowsHostSession:
    """One-use broker. Only the authenticated worker retains the channel object."""

    def __init__(self, pin: WindowsHostPin, config: LocalAdmissionConfig, *,
                 channel: object, verified: Callable[[], bool], revoked: Callable[[], bool]):
        if (type(pin) is not WindowsHostPin or type(config) is not LocalAdmissionConfig
                or config.projects != frozenset({"hermes"})
                or not re.fullmatch(r"hc4-win-[0-9a-f]{32}", config.device_id)
                or type(channel) is not object or not callable(verified) or not callable(revoked)
                or type(pin.package_sid) is not int or pin.package_sid <= 0
                or type(pin.desktop) is not str or not pin.desktop
                or type(pin.commands) is not frozenset or not 1 <= len(pin.commands) <= 16
                or pin.root == pin.root.parent):
            raise SessionDenied()
        for path in (pin.private_temp, config.state_directory):
            if (not path.is_dir() or path.resolve(strict=True) != path
                    or path.is_relative_to(pin.root) or pin.root.is_relative_to(path)):
                raise SessionDenied()
        if (pin.private_temp.is_relative_to(config.state_directory)
                or config.state_directory.is_relative_to(pin.private_temp)):
            raise SessionDenied()
        self._pin = pin
        self._channel = channel
        self._device = config.device_id
        self._alias = secrets.randbelow(2_147_483_647) + 1
        self._verified = verified
        self._revoked = revoked
        self.session = secrets.token_hex(16)
        self._admission = NativeEffectAdmission(config, is_revoked=self._inactive)
        self._terminal = None
        self._stop = threading.Event()
        self._lock = threading.RLock()
        self._sequence = 0
        self._bytes = 0
        self._expires = self._deadline = float("inf")
        self._admission.check_active()

    def _active(self) -> bool:
        return (not self._stop.is_set() and time.time() < self._expires
                and time.monotonic() < self._deadline)

    def _inactive(self) -> bool:
        try:
            if (not restricted_service_token() or self._revoked() is not False
                    or self._verified() is not True):
                return True
            root = self._pin.root
            info = root.lstat()
            return (not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & REPARSE != 0
                    or root.resolve(strict=True) != root
                    or (info.st_dev, info.st_ino) != (self._pin.device, self._pin.inode)
                    or not self._active())
        except Exception:
            return True

    def _before_resume(self) -> bool:
        # Metadata inspection complements, but cannot replace, the live OS guard.
        observed = scan(self._pin.root)
        return ((observed.device, observed.root_id) == (self._pin.device, self._pin.inode)
                and not self._inactive())

    def payload(self, tool: str, args: dict) -> bytes:
        """Canonical bytes for a separate owner decision. This does not sign."""
        if type(tool) is not str or type(args) is not dict:
            raise SessionDenied()
        if tool == START and set(args) == {"command", "shell"}:
            cmd, shell = args["command"], args["shell"]
            if (type(cmd) is not str or not 0 < len(cmd) <= 4096 or "\0" in cmd
                    or type(shell) is not str or shell not in ("cmd", "powershell")
                    or (shell, cmd) not in self._pin.commands):
                raise SessionDenied()
        elif tool == INPUT and set(args) == {"input"}:
            line = args["input"]
            if (type(line) is not str or any(c in line for c in "\0\r\n")
                    or len(line.encode("utf-8")) + 2 > MAX_WRITE):
                raise SessionDenied()
        else:
            raise SessionDenied()
        return json.dumps([PROFILE, self._pin.device, self._pin.inode, self.session,
                           self._sequence, tool, args], ensure_ascii=True,
                          sort_keys=True, separators=(",", ":")).encode("ascii")

    def _expire(self) -> None:
        # A caller may still hold _lock inside a blocked OS verification
        # or SQLite call. Stop the job first, then serialize final cleanup.
        self._stop.set()
        terminal = self._terminal
        try:
            if terminal is not None:
                terminal.request_job_stop()
        finally:
            self.close()

    def _watch(self) -> None:
        while not self._stop.wait(0.1):
            if self._inactive():
                self._expire()
                return

    def _start(self, args: dict, expires: int) -> None:
        self._expires = expires
        duration = min(MAX_SECONDS, expires - time.time())
        self._deadline = time.monotonic() + duration
        if duration <= 0 or not self._before_resume():
            raise SessionDenied()
        self._shell = args["shell"]
        executable, argv, encoding = _invocation(self._shell, args["command"])
        self._decoders = [codecs.getincrementaldecoder(encoding)("strict") for _ in range(2)]
        self._terminal = AppContainerTerminal(
            self._pin.package_sid, str(self._pin.root), application=executable, arguments=argv,
            private_temp=str(self._pin.private_temp), desktop=self._pin.desktop,
            host_check=self._before_resume)
        # Keep a time-only stop separate from the revocation callback.
        self._timer = threading.Timer(max(0, self._deadline - time.monotonic()), self._expire)
        self._timer.daemon = True
        self._timer.start()
        threading.Thread(target=self._watch, daemon=True).start()

    def _effect(self, tool: str, args: dict, grant: bytes) -> dict:
        if (tool == START) != (self._terminal is None):
            raise SessionDenied()
        payload = self.payload(tool, args)
        identity, effect = self._admission.reserve_effect(grant, payload)
        try:
            if (effect.action != "process_run" or effect.relative
                    or time.time() >= effect.expires_at):
                raise SessionDenied()
            if tool == START:
                self._start(args, effect.expires_at)
            else:
                if self._terminal.poll() is not None:
                    raise SessionDenied()
                # cmd /U controls redirected output, not the console input code
                # page. Refuse lossy translation. PowerShell accepts UTF-8.
                encoding = "ascii" if self._shell == "cmd" else "utf-8"
                data = (args["input"] + "\r\n").encode(encoding)
                self._admission.check_active()
                remaining = min(effect.expires_at - time.time(), self._deadline - time.monotonic())
                if remaining <= 0:
                    raise SessionDenied()
                self._terminal.write(data, timeout=min(1.0, remaining))
            self._admission.check_active()
            self._sequence += 1
        except Exception:
            self.close()
            self._admission.complete(identity, success=False)
            raise
        if self._admission.complete(identity, success=True) != "RECORDED":
            raise SessionDenied()
        return {"status": "accepted", "operation_id": effect.operation_id}

    def _output(self) -> dict:
        # Observe exit before draining. An empty job has no remaining writers.
        status = self._terminal.poll()
        parts = ["", ""]
        for index, read in enumerate((self._terminal.read, self._terminal.read_stderr)):
            while chunk := read():
                self._bytes += len(chunk)
                if self._bytes > MAX_OUTPUT:
                    raise SessionDenied()
                parts[index] += self._decoders[index].decode(chunk)
            if status is not None:
                parts[index] += self._decoders[index].decode(b"", final=True)
        self._admission.check_active()
        if status is not None:
            self.close()
        return {"status": "running" if status is None else "finished", "exit_code": status,
                "stdout": parts[0], "stderr": parts[1]}

    def relay_call(self, channel: object, tool: str, args: dict, *,
                   local_grant: bytes | None = None,
                   request_grant: Callable[[bytes], bytes] | None = None) -> dict:
        """Map the four BRC actions to this channel only, never to an OS PID.

        The trusted worker obtains local_grant separately for the exact payload.
        Polling is nonblocking. A client timeout cannot extend a grant.
        """
        if (type(args) is not dict or type(tool) is not str
                or channel is not self._channel):
            raise SessionDenied()
        clean = args.copy()
        if clean.pop("deviceId", self._device) != self._device:
            raise SessionDenied()
        if tool != STOP:
            timeout = clean.pop("timeout_ms", 0)
            if type(timeout) is not int or not 0 <= timeout <= 30_000:
                raise SessionDenied()
        if tool != START:
            pid = clean.pop("pid", None)
            if type(pid) is not int or pid != self._alias:
                raise SessionDenied()
        if request_grant is not None:
            if local_grant is not None or not callable(request_grant):
                raise SessionDenied()
            if tool in (START, INPUT):
                # Validate the channel, PID alias, state and exact command
                # before contacting the separate owner decision service.
                if (tool == START) != (self._terminal is None) or self._inactive():
                    raise SessionDenied()
                local_grant = request_grant(self.payload(tool, clean))
        result = self.dispatch(channel, self.session, tool, clean, local_grant)
        result.pop("session")
        return {"pid": self._alias, **result}

    def dispatch(self, channel: object, session: str, tool: str, args: dict,
                 grant: bytes | None = None) -> dict:
        if (channel is not self._channel or type(session) is not str or session != self.session
                or type(tool) is not str or type(args) is not dict):
            raise SessionDenied()
        with self._lock:
            try:
                self._admission.check_active()
                if tool in (START, INPUT):
                    result = self._effect(tool, args.copy(), grant)
                elif args or grant is not None or self._terminal is None:
                    raise SessionDenied()
                elif tool == READ:
                    result = self._output()
                elif tool == STOP:
                    try:
                        confirmed = self._terminal.terminate_confirmed() is True
                    finally:
                        self.close()
                    result = {"status": "terminated" if confirmed else "unconfirmed"}
                else:
                    raise SessionDenied()
                return {"profile": PROFILE, "session": self.session, **result}
            except Exception:
                self.close()
                raise SessionDenied() from None

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            if hasattr(self, "_timer"):
                self._timer.cancel()
            if self._terminal is not None:
                terminal, self._terminal = self._terminal, None
                terminal.close()
