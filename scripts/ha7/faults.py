"""Interrupt disposable copies only, before publishing a profile or committing a migration."""

from contextlib import closing
import os
from pathlib import Path
import sqlite3
from unittest.mock import patch

from scripts.ha1_probe import check
from scripts.ha7 import storage


def interrupted(operation):
    # No worker threads exist in this probe. Never signal an external PID.
    pid = os.fork()
    if pid == 0:
        try:
            operation()
        finally:
            os._exit(1)
    _, status = os.waitpid(pid, 0)
    check(os.waitstatus_to_exitcode(status) == 72, "interruption_not_observed")


def exercise(packet, manifest, source):
    target = Path("/tmp/fault")
    restore = storage.restore

    def abort_copy():
        # Leave a partially populated staging directory behind. It must not be live.
        original = Path.open

        def write(path, *args, **kwargs):
            if path.name == "state.db" and args == ("xb",):
                check((path.parent / "config.yaml").exists(), "no_partial_copy")
                os._exit(72)
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", write):
            restore(target, packet, manifest, source)

    interrupted(abort_copy)
    check(not target.exists(), "partial_install_visible")
    for damaged, engine, expected in (
        (packet | {"state.db": "YQ=="}, source, "damaged_checkpoint"),
        (packet, "unknown", "wrong_checkpoint"),
    ):
        try:
            restore(target, damaged, manifest, engine)
        except ValueError as exc:
            check(str(exc) == expected and not target.exists(), "unexpected_refusal")
        else:
            raise ValueError("invalid_restore")
    with patch.object(storage.shutil, "disk_usage") as usage:
        usage.return_value.free = 0
        try:
            restore(target, packet, manifest, source)
        except ValueError as exc:
            check(str(exc) == "insufficient_space" and not target.exists(), "space_guard")
        else:
            raise ValueError("space_not_enforced")
    restore(target, packet, manifest, source)

    def abort_schema_change():
        db = sqlite3.connect(target / "state.db")
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE ha7_uncommitted (id INTEGER)")
        db.execute("DELETE FROM messages")
        os._exit(72)

    interrupted(abort_schema_change)
    with closing(sqlite3.connect(target / "state.db")) as db:
        check(db.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 2, "lost_history")
    check(storage.schema(target) == manifest["schema"], "partial_migration_visible")
    return {"copy_exit": 72, "transaction_exit": 72, "unpublished_partial": True,
            "damaged_refused": True, "unknown_refused": True, "low_space_simulated": True}
