"""One fixed HC-2 marker check. Only the trusted bootstrap runs before confinement."""
from __future__ import annotations

import ctypes as c
import errno
import hashlib
import os
import socket
import stat
import sys


class _Comparison(c.Structure):
    _fields_ = [("arg", c.c_uint), ("op", c.c_int),
                ("datum_a", c.c_uint64), ("datum_b", c.c_uint64)]


def _seal(fd):
    """Irreversible per-process allowlist, never applied to the parent worker."""
    if fd < 3 or sys.platform != "linux" or os.geteuid() == 0:
        raise ValueError()
    libc = c.CDLL(None)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise ValueError()
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [c.c_uint32]
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [c.c_void_p, c.c_uint32, c.c_int,
                                            c.c_uint, c.POINTER(_Comparison)]
    lib.seccomp_load.argtypes = [c.c_void_p]
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
    if not ctx:
        raise ValueError()
    only_marker = _Comparison(0, 4, fd, 0)  # SCMP_CMP_EQ
    for name in (b"exit", b"exit_group", b"read"):
        number = lib.seccomp_syscall_resolve_name(name)
        arg = c.byref(only_marker) if name == b"read" else None
        if number < 0 or lib.seccomp_rule_add_array(ctx, 0x7fff0000, number,
                                                    int(arg is not None), arg) != 0:
            raise ValueError()
    if lib.seccomp_load(ctx) != 0:
        raise ValueError()
    # Do not release/reuse the FD or perform normal interpreter teardown.
    # The kernel reclaims the descriptors and filter when this probe exits.


def _run():
    uid, dev, ino = map(int, sys.argv[1:4])
    with open(__file__, "rb") as source:
        if hashlib.sha256(source.read()).hexdigest() != sys.argv[4]:
            raise ValueError()
    root = os.stat(".")
    if os.geteuid() != uid or uid <= 0 or (root.st_dev, root.st_ino) != (dev, ino):
        raise ValueError()
    fd = os.open("hc2-probe.txt", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != uid or info.st_mode & 0o077):
        raise ValueError()
    _seal(fd)
    # Verify denials against harmless targets before consuming any marker data.
    for fn, args in ((os.open, ("/dev/null", os.O_RDONLY)),
                     (os.read, (0, 1)), (os.write, (1, b"")),
                     (socket.socket, (socket.AF_UNIX, socket.SOCK_STREAM))):
        try:
            fn(*args)
        except OSError as exc:
            if exc.errno == errno.EPERM:
                continue
        os._exit(125)
    value = os.read(fd, 32)
    os._exit(7 if value == b"before" else 0 if value == b"after" else 125)


if __name__ == "__main__":
    try:
        _run()
    except BaseException:
        os._exit(125)
