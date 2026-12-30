"""Cold checkpoints for the generated HA-7 fixture. No archive or host profile input."""

import base64
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory

from scripts.ha1_probe import check
from scripts.ha2.snapshot import FILES, digest, read_cold

JOB_FILE = "cron/jobs.json"
PROFILE = (*FILES, JOB_FILE)
LIMIT = 8 * 1024 * 1024


def schema(home):
    path = (home / "state.db").as_uri()
    with closing(sqlite3.connect(path + "?mode=ro", uri=True)) as db:
        check(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "bad_database")
        rows = db.execute("SELECT type, name, sql FROM sqlite_master ORDER BY type, name").fetchall()
        check({"sessions", "messages"} <= {row[1] for row in rows if row[0] == "table"}, "bad_schema")
        return digest(repr(rows).encode())


def capture(home, engine):
    blobs = {name: read_cold(home / name) for name in PROFILE}
    check(sum(map(len, blobs.values())) <= LIMIT, "oversize_backup")
    manifest = {"engine": engine, "schema": schema(home),
                "files": {k: digest(v) for k, v in blobs.items()}}
    return {k: base64.b64encode(v).decode("ascii") for k, v in blobs.items()}, manifest


def restore(target: Path, packet, trusted, engine):
    # The controller retains the first receipt outside subsequent engine processes.
    check(trusted["engine"] == engine and set(packet) == set(PROFILE), "wrong_checkpoint")
    check(all(type(v) is str and len(v) <= 2 * LIMIT for v in packet.values()), "invalid_packet")
    blobs = {k: base64.b64decode(v, validate=True) for k, v in packet.items()}
    size = sum(map(len, blobs.values()))
    check(size <= LIMIT and {k: digest(v) for k, v in blobs.items()} == trusted["files"],
          "damaged_checkpoint")
    root = target.parent
    check(root.resolve(strict=True) == root and not target.is_symlink() and not target.exists(),
          "target_in_use")
    check(shutil.disk_usage(root).free >= size + 1024**2, "insufficient_space")
    with TemporaryDirectory(dir=root) as staging:
        staged = Path(staging) / "profile"
        for name in PROFILE:
            path = staged / name
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open("xb") as file:
                file.write(blobs[name])
        check(schema(staged) == trusted["schema"], "schema_changed")
        staged.rename(target)
