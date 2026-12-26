"""Experimental local UNIX socket pathname fence and crash recovery.

No CLI or production admission is provided. Existing connections survive
pathname removal. Callers must independently identify and exclude unsafe
connected clients and alternate API listeners, coordinate all dependent
services, validate host/source/backup, and hold the appropriate locks. This
module does not establish those conditions or authorize use on a live daemon.
"""
from __future__ import annotations

import fcntl
import os
import select
import signal
import stat
import time
from contextlib import suppress
from dataclasses import dataclass

from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold

PUBLIC = "docker.sock"
HELD = "h33-docker-held.sock"
WATCHDOG_OK = "h33-socket-watchdog.ok"
WATCHDOG_HOLD = "h33-socket-watchdog.hold"


@dataclass(frozen=True)
class SocketIdentity:
    device: int
    inode: int
    uid: int
    gid: int
    mode: int


def _directories(public: int, private: int) -> None:
    a, b = os.fstat(public), os.fstat(private)
    if (not stat.S_ISDIR(a.st_mode) or not stat.S_ISDIR(b.st_mode)
            or a.st_uid != 0 or a.st_gid != 0 or a.st_mode & 0o022
            or b.st_uid != 0 or b.st_gid != 0 or stat.S_IMODE(b.st_mode) != 0o700
            or a.st_dev != b.st_dev or (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)):
        raise Hold("SOCKET_DIRECTORY_UNSAFE")


def _identity(value: SocketIdentity) -> None:
    if (not isinstance(value, SocketIdentity)
            or any(type(v) is not int or v < 0 for v in
                   (value.device, value.inode, value.uid, value.gid, value.mode))
            or value.uid != 0 or value.mode != 0o660):
        raise Hold("SOCKET_IDENTITY_INVALID")


def _stat(directory: int, name: str, expected: SocketIdentity) -> os.stat_result | None:
    try:
        info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != expected.uid or info.st_gid != expected.gid
            or stat.S_IMODE(info.st_mode) != expected.mode
            or (info.st_dev, info.st_ino) != (expected.device, expected.inode)
            or info.st_nlink not in (1, 2)):
        raise Hold("SOCKET_IDENTITY_DRIFT")
    return info


def restore(public: int, private: int, expected: SocketIdentity) -> None:
    """Restore the exact original path; never replace a foreign object."""
    _directories(public, private)
    _identity(expected)
    original = _stat(public, PUBLIC, expected)
    held = _stat(private, HELD, expected)
    if original is None and held is None:
        raise Hold("SOCKET_BOTH_NAMES_MISSING")
    if original is None:
        if held.st_nlink != 1:
            raise Hold("SOCKET_LINK_UNSAFE")
        os.link(HELD, PUBLIC, src_dir_fd=private, dst_dir_fd=public, follow_symlinks=False)
        os.fsync(public)
        original = _stat(public, PUBLIC, expected)
        held = _stat(private, HELD, expected)
    if held is None:
        if original.st_nlink != 1:
            raise Hold("SOCKET_LINK_UNSAFE")
        return
    if (original is None or original.st_nlink != 2 or held.st_nlink != 2
            or (original.st_dev, original.st_ino) != (held.st_dev, held.st_ino)):
        raise Hold("SOCKET_LINK_UNSAFE")
    os.unlink(HELD, dir_fd=private)
    os.fsync(private)
    final = _stat(public, PUBLIC, expected)
    if final is None or final.st_nlink != 1 or _stat(private, HELD, expected) is not None:
        raise Hold("SOCKET_RESTORE_DRIFT")


@dataclass
class Watchdog:
    pid: int
    control_fd: int
    parent_pid: int
    public_fd: int
    private_fd: int
    expected: SocketIdentity
    pipe_device: int
    pipe_inode: int


def _poll_ready(descriptors: tuple[int, ...], timeout_ms: int) -> set[int]:
    poller = select.poll()
    for fd in descriptors:
        poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
    return {fd for fd, _ in poller.poll(timeout_ms)}


def _watch_parent(read_fd: int, pid_fd: int, public: int, private: int,
                  expected: SocketIdentity, max_seconds: int) -> None:
    """Restore only after the owner exited, or verify its explicit completion."""
    deadline = time.monotonic() + max_seconds
    complete = False
    while True:
        remaining = max(0.0, deadline - time.monotonic())
        ready = _poll_ready((read_fd, pid_fd), int(remaining * 1000))
        if read_fd in ready:
            message = os.read(read_fd, 1)
            if message == b"D":
                complete = True
                break
            if message:
                break
            # EOF without completion is only safe after the owner has exited.
            break
        if pid_fd in ready or not ready:
            break
    if complete:
        original = _stat(public, PUBLIC, expected)
        if original is None or original.st_nlink != 1 or _stat(private, HELD, expected) is not None:
            raise Hold("SOCKET_COMPLETION_DRIFT")
        return
    if not _poll_ready((pid_fd,), 0):
        with suppress(ProcessLookupError):
            signal.pidfd_send_signal(pid_fd, signal.SIGKILL)
        if not _poll_ready((pid_fd,), 5000):
            raise Hold("SOCKET_OWNER_STILL_ALIVE")
    restore(public, private, expected)


def start_watchdog(public: int, private: int, expected: SocketIdentity, *, max_seconds: int = 20) -> Watchdog:
    """Start a bounded local child that restores only after owner termination."""
    _directories(public, private)
    _identity(expected)
    if type(max_seconds) is not int or not 1 <= max_seconds <= 30:
        raise Hold("SOCKET_DEADLINE_INVALID")
    original = _stat(public, PUBLIC, expected)
    if original is None or original.st_nlink != 1 or _stat(private, HELD, expected) is not None:
        raise Hold("SOCKET_INITIAL_STATE")
    for name in (WATCHDOG_OK, WATCHDOG_HOLD):
        try:
            os.stat(name, dir_fd=private, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise Hold("SOCKET_WATCHDOG_COLLISION")
    parent = os.getpid()
    try:
        pid_fd = os.pidfd_open(parent, 0)
    except (AttributeError, OSError):
        raise Hold("SOCKET_PIDFD_UNAVAILABLE") from None
    try:
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            ready_read, ready_write = os.pipe2(os.O_CLOEXEC)
        except BaseException:
            os.close(read_fd)
            os.close(write_fd)
            raise
    except BaseException:
        os.close(pid_fd)
        raise
    try:
        pid = os.fork()
    except BaseException:
        for fd in (pid_fd, read_fd, write_fd, ready_read, ready_write):
            os.close(fd)
        raise
    if pid == 0:
        try:
            # Keep the recovery child outside the owner's terminal process
            # group; process-group termination must not strand the socket.
            os.setsid()
            keep = {public, private, read_fd, pid_fd, ready_write}
            for name in os.listdir("/proc/self/fd"):
                if name.isdecimal() and int(name) not in keep:
                    with suppress(OSError):
                        os.close(int(name))
            os.write(ready_write, b"1")
            os.close(ready_write)
            try:
                _watch_parent(read_fd, pid_fd, public, private, expected, max_seconds)
            except BaseException:  # noqa: BLE001 - a forked recovery child must fail closed
                try:
                    files.create(private, WATCHDOG_HOLD, b"HOLD\n")
                finally:
                    os._exit(2)
            files.create(private, WATCHDOG_OK, b"RESTORED\n")
            os._exit(0)
        except BaseException:  # noqa: BLE001 - never return into the owner after fork
            os._exit(3)
    os.close(pid_fd)
    os.close(read_fd)
    os.close(ready_write)
    try:
        if not _poll_ready((ready_read,), 5000) or os.read(ready_read, 1) != b"1":
            raise Hold("SOCKET_WATCHDOG_NOT_READY")
    except BaseException:
        # No pathname has changed yet. Tell a live child to verify the original
        # path instead of treating this startup failure as an owner crash.
        with suppress(OSError):
            os.write(write_fd, b"D")
        os.close(write_fd)
        raise
    finally:
        os.close(ready_read)
    pipe = os.fstat(write_fd)
    return Watchdog(pid, write_fd, parent, public, private, expected, pipe.st_dev, pipe.st_ino)


def _alive(watchdog: Watchdog) -> None:
    if not isinstance(watchdog, Watchdog) or watchdog.parent_pid != os.getpid():
        raise Hold("SOCKET_WATCHDOG_NOT_ALIVE")
    try:
        if os.waitpid(watchdog.pid, os.WNOHANG)[0] != 0:
            raise Hold("SOCKET_WATCHDOG_NOT_ALIVE")
        fcntl.fcntl(watchdog.control_fd, fcntl.F_GETFD)
        pipe = os.fstat(watchdog.control_fd)
        if not stat.S_ISFIFO(pipe.st_mode) or (pipe.st_dev, pipe.st_ino) != (watchdog.pipe_device, watchdog.pipe_inode):
            raise Hold("SOCKET_WATCHDOG_NOT_ALIVE")
    except (OSError, ChildProcessError):
        raise Hold("SOCKET_WATCHDOG_NOT_ALIVE") from None


def _close_control(watchdog: Watchdog) -> None:
    try:
        pipe = os.fstat(watchdog.control_fd)
        if not stat.S_ISFIFO(pipe.st_mode) or (pipe.st_dev, pipe.st_ino) != (watchdog.pipe_device, watchdog.pipe_inode):
            raise Hold("SOCKET_WATCHDOG_PIPE_DRIFT")
        os.close(watchdog.control_fd)
        watchdog.control_fd = -1
    except OSError:
        raise Hold("SOCKET_WATCHDOG_PIPE_DRIFT") from None


def fence(watchdog: Watchdog) -> None:
    """Remove only the verified public pathname while the watchdog is alive."""
    _alive(watchdog)
    public, private, expected = watchdog.public_fd, watchdog.private_fd, watchdog.expected
    _directories(public, private)
    original = _stat(public, PUBLIC, expected)
    if original is None or original.st_nlink != 1 or _stat(private, HELD, expected) is not None:
        raise Hold("SOCKET_INITIAL_STATE")
    os.link(PUBLIC, HELD, src_dir_fd=public, dst_dir_fd=private, follow_symlinks=False)
    os.fsync(private)
    _alive(watchdog)
    original = _stat(public, PUBLIC, expected)
    held = _stat(private, HELD, expected)
    if original is None or held is None or original.st_nlink != 2 or held.st_nlink != 2:
        raise Hold("SOCKET_LINK_UNSAFE")
    os.unlink(PUBLIC, dir_fd=public)
    os.fsync(public)
    _alive(watchdog)
    held = _stat(private, HELD, expected)
    if _stat(public, PUBLIC, expected) is not None or held is None or held.st_nlink != 1:
        raise Hold("SOCKET_FENCE_DRIFT")


def finish_watchdog(watchdog: Watchdog) -> None:
    """Restore first, then close the control pipe and verify child completion."""
    if not isinstance(watchdog, Watchdog) or watchdog.parent_pid != os.getpid():
        raise Hold("SOCKET_WATCHDOG_NOT_ALIVE")
    restore(watchdog.public_fd, watchdog.private_fd, watchdog.expected)
    try:
        _alive(watchdog)
    except Hold:
        with suppress(Hold):
            _close_control(watchdog)
        raise
    try:
        if os.write(watchdog.control_fd, b"D") != 1:
            raise Hold("SOCKET_WATCHDOG_SIGNAL_FAILED")
    except OSError:
        raise Hold("SOCKET_WATCHDOG_SIGNAL_FAILED") from None
    finally:
        _close_control(watchdog)
    deadline = time.monotonic() + 5
    while True:
        pid, status = os.waitpid(watchdog.pid, os.WNOHANG)
        if pid:
            break
        if time.monotonic() >= deadline:
            raise Hold("SOCKET_WATCHDOG_TIMEOUT")
        time.sleep(0.01)
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise Hold("SOCKET_WATCHDOG_FAILED")
    if files.read(watchdog.private_fd, WATCHDOG_OK, mode=0o600) != b"RESTORED\n":
        raise Hold("SOCKET_WATCHDOG_FAILED")
    final = _stat(watchdog.public_fd, PUBLIC, watchdog.expected)
    if final is None or final.st_nlink != 1:
        raise Hold("SOCKET_RESTORE_DRIFT")
