"""Explicit one-operation entry point for a dedicated pinned HA-5 Linux container."""

import logging
import os
from pathlib import Path
import signal
import sys

if __name__ == "__main__":
    if not (sys.flags.isolated and sys.dont_write_bytecode and sys.platform == "linux"):
        raise SystemExit(2)
    sys.path[:0] = [str(Path(__file__).resolve().parents[1]), "/opt/hermes"]

from scripts.ha1_probe import COMMIT
from scripts.ha5 import owner
from scripts.ha5.journal import Journal
from scripts.ha5_auth import interrupt

RESULT = {
    "--poll": "Личный чат подтверждён. Опрос остановлен. Отправка выключена.",
    "--summary": "Одна сводка подтверждена сервером. Проверьте получение. Доступ отозван.",
    "--revoke": "Доступ отозван.",
}


def disk_mount():
    """Reject volatile, unknown and stacked mounts. The operator must also verify volume reuse."""
    if not os.path.ismount("/var/tmp"):
        return False
    filesystems = []
    for row in Path("/proc/self/mountinfo").read_bytes().splitlines():
        mount, details = row.split(b" - ", 1)
        path = mount.split()[4]
        if path.startswith(b"/var/tmp/"):
            # A child mount could shadow the journal, its directory or a SQLite sidecar.
            return False
        if path == b"/var/tmp":
            filesystems.append(details.split()[0])
    return len(filesystems) == 1 and filesystems[0] in {b"ext4", b"xfs", b"btrfs"}


def main(args):
    if len(args) != 1 or args[0] not in RESULT or sys.platform != "linux":
        return 2
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGTSTP):
            signal.signal(sig, interrupt)
        with owner.operator_terminal() as console:
            # From here on only the private, non-inheritable descriptor may display prompts.
            logging.disable(logging.CRITICAL)
            with open(os.devnull, "r+b") as null:
                for fd in (0, 1, 2):
                    os.dup2(null.fileno(), fd)
            try:
                from hermes_cli.version_info import get_version_info
                from scripts.ha5.operator import run

                info = get_version_info()
                if (info.commit != COMMIT or info.derived_version != "1.1.2" or info.dirty
                        or info.distribution != "docker" or os.getuid() != 10000 or os.getgid() != 10000
                        or not os.statvfs("/").f_flag & os.ST_RDONLY or not disk_mount()
                        or Path("/var/run/docker.sock").exists() or Path("/tmp/owner").exists()
                        or "NoNewPrivs:\t1" not in Path("/proc/self/status").read_text()):
                    raise RuntimeError
                run(args[0], console, Journal("/var/tmp/ha5-telegram-1156"))
                os.write(console.fd, (RESULT[args[0]] + "\n").encode())
                return 0
            except (Exception, KeyboardInterrupt):
                os.write(console.fd, "Остановлено. Проверьте журнал и получение. Не повторяйте отправку.\n".encode())
                return 1
    except (Exception, KeyboardInterrupt):
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
