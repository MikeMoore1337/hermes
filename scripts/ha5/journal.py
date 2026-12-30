"""Private, explicitly commissioned SQLite state for one bot, binding and pilot."""

from contextlib import contextmanager
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat

from scripts.ha2.budget import Denied

RECEIPTS = Path("ha5-pilot.db")


def owner_journal():
    directory = os.environ.get("HA5_STATE_DIRECTORY")
    if not directory or not Path(directory).is_absolute():
        raise Denied("state_directory_required")
    state = Path(directory).resolve()
    home = os.environ.get("HERMES_HOME")
    if (home and state.is_relative_to(Path(home).resolve())
            or state.is_relative_to(Path(__file__).resolve().parents[2])):
        raise Denied("unsafe_storage")
    return Journal(directory)


def _private(path, *, folder=False):
    mode = stat.S_IFDIR | 0o700 if folder else stat.S_IFREG | 0o600
    info = path.lstat()
    if (info.st_uid != os.geteuid() or info.st_mode != mode or not folder and info.st_nlink != 1):
        raise Denied("unsafe_storage")


class Journal:
    """Supply a dedicated, persistent POSIX directory outside the Hermes profile."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / RECEIPTS

    def _check(self):
        if (os.name != "posix" or not self.directory.is_absolute()
                or self.directory.resolve(strict=True) != self.directory):
            raise Denied("unsafe_storage")
        _private(self.directory, folder=True)
        for parent in self.directory.parents:
            info = parent.stat()
            if (info.st_uid not in (0, os.geteuid())
                    or info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                raise Denied("unsafe_storage")

    def bind(self, bot, recipient):
        self._check()
        if not all(isinstance(v, str) and re.fullmatch("[1-9][0-9]{0,18}", v) for v in (bot, recipient)):
            raise Denied("invalid_identity")
        # Never overwrite an old, empty, corrupt or previously revoked journal.
        self.path.touch(mode=0o600, exist_ok=False)
        with self.transaction() as db:
            db.execute("""CREATE TABLE binding(
                bot TEXT NOT NULL, recipient TEXT NOT NULL, revision TEXT NOT NULL,
                active INTEGER NOT NULL CHECK(active IN (0,1)))""")
            db.execute("INSERT INTO binding VALUES(?,?,?,1)", (bot, recipient, secrets.token_hex(16)))

    @contextmanager
    def transaction(self, *, read=False):
        self._check()
        _private(self.path)
        for suffix in ("-journal", "-wal", "-shm"):
            side = self.path.with_name(self.path.name + suffix)
            try:
                _private(side)
            except FileNotFoundError:
                pass
        mode = "ro" if read else "rw"
        db = sqlite3.connect(self.path.as_uri() + "?mode=" + mode, uri=True, timeout=5)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
                raise Denied("unsafe_journal_mode")
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("BEGIN" if read else "BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def binding(self, bot, recipient):
        with self.transaction(read=True) as db:
            rows = db.execute("SELECT bot,recipient,revision,active FROM binding").fetchall()
        if (len(rows) != 1 or rows[0][:2] != (bot, recipient) or rows[0][3] != 1
                or not re.fullmatch("[0-9a-f]{32}", rows[0][2])):
            raise Denied("unbound")
        return rows[0][2]

    def active(self, bot):
        with self.transaction(read=True) as db:
            rows = db.execute("SELECT recipient FROM binding WHERE active=1").fetchall()
        if len(rows) != 1 or not re.fullmatch("[1-9][0-9]{0,18}", rows[0][0]):
            raise Denied("unbound")
        recipient = rows[0][0]
        return recipient, self.binding(bot, recipient)

    def revoke(self, revision):
        with self.transaction() as db:
            if db.execute("UPDATE binding SET active=0 WHERE active=1 AND revision=?",
                          (revision,)).rowcount != 1:
                raise Denied("unbound")
