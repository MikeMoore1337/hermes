"""Bounded, versioned personal worker settings in an owner-protected directory.

The trusted caller selects the directory and device identity; neither is
accepted from a remote call. This store does not change filesystem roots,
device grants, OS permissions, credentials, or network configuration.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from typing import Callable

from device_fabric.windows_personal_commander_transport import IDLE_RECEIVE_SECONDS, MAX_CALLS, MAX_FRAME

APPLICATION_ID = 0x48324346
MAX_BYTES = 1024 * 1024
MAX_HISTORY = 128
MIN_IDLE_SECONDS = 5
MIN_RESULT_BYTES = 8192
MIN_REQUEST_BYTES = 8192
MAX_TERMINAL_SESSIONS = 8
MAX_REVISION = 2**53 - 1
REPARSE = 0x400
IDENTIFIER = re.compile(r'[A-Za-z0-9_-]{1,128}\Z')
PROVISION_MARKER = 'H1063_PERSONAL_SESSION_SETTINGS_PROVISION_V1'


class SettingsDenied(ValueError):
    """Constant denial without a local path or request identifier."""


class SettingsConflict(SettingsDenied):
    """The expected revision is no longer current; no setting was changed."""


class PersonalSessionSettings:
    """Durable, compare-and-set session limit with bounded local audit."""

    def __init__(self, directory: Path, device_id: str, *,
                 marker_exists: Callable[[str], bool], marker_claim: Callable[[str], bool]):
        try:
            if (not isinstance(directory, Path) or not directory.is_absolute() or
                    type(device_id) is not str or IDENTIFIER.fullmatch(device_id) is None or
                    not callable(marker_exists) or not callable(marker_claim)):
                raise ValueError()
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & REPARSE or
                    directory.resolve(strict=True) != directory):
                raise ValueError()
            if os.name != 'nt' and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700):
                raise ValueError()
            self.path = directory / 'worker-session-settings.sqlite3'
            self._device_hash = hashlib.sha256(device_id.encode('ascii')).digest()
            created = False
            marker = marker_exists(PROVISION_MARKER)
            if type(marker) is not bool:
                raise ValueError()
            try:
                self.path.lstat()
                exists = True
            except FileNotFoundError:
                exists = False
            if marker and not exists:
                raise ValueError()
            if not marker:
                if exists or marker_claim(PROVISION_MARKER) is not True:
                    raise ValueError()
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                             getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0), 0o600)
                os.close(fd)
                created = True
            self._check_file(empty_ok=created)
            with closing(self._connect()) as db:
                db.execute('PRAGMA journal_mode=DELETE')
                db.execute('PRAGMA synchronous=FULL')
                if created:
                    db.execute('BEGIN IMMEDIATE')
                    db.execute(f'PRAGMA application_id={APPLICATION_ID}')
                    db.execute('PRAGMA user_version=1')
                    db.execute('CREATE TABLE settings (id INTEGER PRIMARY KEY CHECK(id=1), '
                               'device_hash BLOB NOT NULL, revision INTEGER NOT NULL, max_calls INTEGER NOT NULL)')
                    db.execute('CREATE TABLE changes (revision INTEGER PRIMARY KEY, old_value INTEGER NOT NULL, '
                               'new_value INTEGER NOT NULL, request_hash BLOB NOT NULL, ts INTEGER NOT NULL)')
                    db.execute('INSERT INTO settings VALUES (1,?,?,?)', (self._device_hash, 0, MAX_CALLS))
                    db.execute('COMMIT')
                # The v1 schema was only an unreleased candidate. Validate it
                # before an atomic, fail-closed transition; older workers refuse
                # the v2 schema rather than ignoring a narrowed setting.
                db.execute('BEGIN IMMEDIATE')
                version = db.execute('PRAGMA user_version').fetchone()
                if version == (1,):
                    self._validate(db, version=1)
                    page_size = db.execute('PRAGMA page_size').fetchone()[0]
                    if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                            page_size & (page_size - 1)):
                        raise ValueError()
                    pages = MAX_BYTES // page_size
                    if db.execute(f'PRAGMA max_page_count={pages}').fetchone() != (pages,):
                        raise ValueError()
                    db.execute('CREATE TABLE idle_settings (id INTEGER PRIMARY KEY CHECK(id=1), '
                               'revision INTEGER NOT NULL, idle_seconds INTEGER NOT NULL)')
                    db.execute('CREATE TABLE idle_changes (revision INTEGER PRIMARY KEY, old_value INTEGER NOT NULL, '
                               'new_value INTEGER NOT NULL, request_hash BLOB NOT NULL, ts INTEGER NOT NULL)')
                    db.execute('INSERT INTO idle_settings VALUES (1,0,?)', (IDLE_RECEIVE_SECONDS,))
                    db.execute('PRAGMA user_version=2')
                    version = (2,)
                if version == (2,):
                    self._validate(db, version=2)
                    page_size = db.execute('PRAGMA page_size').fetchone()[0]
                    if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                            page_size & (page_size - 1) or
                            db.execute(f'PRAGMA max_page_count={MAX_BYTES // page_size}').fetchone() != (MAX_BYTES // page_size,)):
                        raise ValueError()
                    db.execute('CREATE TABLE result_settings (id INTEGER PRIMARY KEY CHECK(id=1), '
                               'revision INTEGER NOT NULL, result_bytes INTEGER NOT NULL)')
                    db.execute('CREATE TABLE result_changes (revision INTEGER PRIMARY KEY, old_value INTEGER NOT NULL, '
                               'new_value INTEGER NOT NULL, request_hash BLOB NOT NULL, ts INTEGER NOT NULL)')
                    db.execute('INSERT INTO result_settings VALUES (1,0,?)', (MAX_FRAME,))
                    db.execute('PRAGMA user_version=3')
                    version = (3,)
                if version == (3,):
                    self._validate(db, version=3)
                    page_size = db.execute('PRAGMA page_size').fetchone()[0]
                    if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                            page_size & (page_size - 1) or
                            db.execute(f'PRAGMA max_page_count={MAX_BYTES // page_size}').fetchone() != (MAX_BYTES // page_size,)):
                        raise ValueError()
                    db.execute('CREATE TABLE request_settings (id INTEGER PRIMARY KEY CHECK(id=1), '
                               'revision INTEGER NOT NULL, request_bytes INTEGER NOT NULL)')
                    db.execute('CREATE TABLE request_changes (revision INTEGER PRIMARY KEY, old_value INTEGER NOT NULL, '
                               'new_value INTEGER NOT NULL, request_hash BLOB NOT NULL, ts INTEGER NOT NULL)')
                    db.execute('INSERT INTO request_settings VALUES (1,0,?)', (MAX_FRAME,))
                    db.execute('PRAGMA user_version=4')
                    version = (4,)
                if version == (4,):
                    self._validate(db, version=4)
                    page_size = db.execute('PRAGMA page_size').fetchone()[0]
                    if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                            page_size & (page_size - 1) or
                            db.execute(f'PRAGMA max_page_count={MAX_BYTES // page_size}').fetchone() != (MAX_BYTES // page_size,)):
                        raise ValueError()
                    db.execute('CREATE TABLE terminal_settings (id INTEGER PRIMARY KEY CHECK(id=1), '
                               'revision INTEGER NOT NULL, max_sessions INTEGER NOT NULL)')
                    db.execute('CREATE TABLE terminal_changes (revision INTEGER PRIMARY KEY, old_value INTEGER NOT NULL, '
                               'new_value INTEGER NOT NULL, request_hash BLOB NOT NULL, ts INTEGER NOT NULL)')
                    db.execute('INSERT INTO terminal_settings VALUES (1,0,?)', (MAX_TERMINAL_SESSIONS,))
                    db.execute('PRAGMA user_version=5')
                self._validate(db)
                db.execute('COMMIT')
            self._check_file()
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, timeout=2, isolation_level=None)

    def _check_file(self, *, empty_ok: bool = False) -> None:
        info = self.path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                getattr(info, 'st_file_attributes', 0) & REPARSE or
                info.st_size > MAX_BYTES or (not empty_ok and info.st_size == 0)):
            raise ValueError()
        if os.name != 'nt' and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError()

    def _validate(self, db: sqlite3.Connection, *, version: int = 5) -> None:
        self._validate_snapshot(db, device_hash=self._device_hash, version=version)

    @classmethod
    def _validate_snapshot(cls, db: sqlite3.Connection, *, device_hash: bytes, version: int) -> None:
        if (db.execute('PRAGMA application_id').fetchone() != (APPLICATION_ID,) or
                db.execute('PRAGMA user_version').fetchone() != (version,) or
                db.execute('PRAGMA quick_check(1)').fetchone() != ('ok',) or
                db.execute("SELECT name,type FROM sqlite_master ORDER BY name").fetchall() !=
                ([('changes', 'table'), ('settings', 'table')] if version == 1 else
                 [('changes', 'table'), ('idle_changes', 'table'), ('idle_settings', 'table'), ('settings', 'table')]
                 if version == 2 else
                 [('changes', 'table'), ('idle_changes', 'table'), ('idle_settings', 'table'),
                  ('result_changes', 'table'), ('result_settings', 'table'), ('settings', 'table')] if version == 3 else
                 [('changes', 'table'), ('idle_changes', 'table'), ('idle_settings', 'table'),
                  ('request_changes', 'table'), ('request_settings', 'table'),
                  ('result_changes', 'table'), ('result_settings', 'table'), ('settings', 'table')] if version == 4 else
                 [('changes', 'table'), ('idle_changes', 'table'), ('idle_settings', 'table'),
                  ('request_changes', 'table'), ('request_settings', 'table'),
                  ('result_changes', 'table'), ('result_settings', 'table'), ('settings', 'table'),
                  ('terminal_changes', 'table'), ('terminal_settings', 'table')]) or
                db.execute('PRAGMA table_info(settings)').fetchall() != [
                    (0, 'id', 'INTEGER', 0, None, 1), (1, 'device_hash', 'BLOB', 1, None, 0),
                    (2, 'revision', 'INTEGER', 1, None, 0), (3, 'max_calls', 'INTEGER', 1, None, 0)] or
                db.execute('PRAGMA table_info(changes)').fetchall() != [
                    (0, 'revision', 'INTEGER', 0, None, 1), (1, 'old_value', 'INTEGER', 1, None, 0),
                    (2, 'new_value', 'INTEGER', 1, None, 0), (3, 'request_hash', 'BLOB', 1, None, 0),
                    (4, 'ts', 'INTEGER', 1, None, 0)]):
            raise ValueError()
        row = db.execute('SELECT id,device_hash,revision,max_calls FROM settings').fetchall()
        if (len(row) != 1 or row[0][0] != 1 or row[0][1] != device_hash or
                type(row[0][2]) is not int or not 0 <= row[0][2] <= MAX_REVISION or
                type(row[0][3]) is not int or not 1 <= row[0][3] <= MAX_CALLS):
            raise ValueError()
        revision, current = row[0][2], row[0][3]
        if revision == 0 and current != MAX_CALLS:
            raise ValueError()
        if db.execute('SELECT count(*) FROM changes').fetchone()[0] > MAX_HISTORY:
            raise ValueError()
        history = db.execute('SELECT revision,old_value,new_value,request_hash,ts FROM changes ORDER BY revision').fetchall()
        if len(history) != min(revision, MAX_HISTORY):
            raise ValueError()
        seen = set()
        previous = None
        for index, (history_revision, old, new, request_hash, timestamp) in enumerate(history):
            if (type(history_revision) is not int or history_revision != revision - len(history) + index + 1 or
                    type(old) is not int or not 1 <= old <= MAX_CALLS or
                    type(new) is not int or not 1 <= new <= MAX_CALLS or
                    type(request_hash) is not bytes or len(request_hash) != 32 or request_hash in seen or
                    type(timestamp) is not int or not 0 <= timestamp <= MAX_REVISION or
                    (previous is not None and previous != old)):
                raise ValueError()
            seen.add(request_hash)
            previous = new
        if ((history and len(history) == revision and history[0][1] != MAX_CALLS) or
                (previous is not None and previous != current)):
            raise ValueError()
        if version in (2, 3, 4, 5):
            seen = cls._validate_idle(db, seen)
            if version in (3, 4, 5):
                seen = cls._validate_result(db, seen)
            if version in (4, 5):
                seen = cls._validate_request(db, seen)
            if version == 5:
                cls._validate_terminal(db, seen)
        elif version != 1:
            raise ValueError()

    @staticmethod
    def _validate_idle(db: sqlite3.Connection, existing_requests: set[bytes]) -> set[bytes]:
        if (db.execute('PRAGMA table_info(idle_settings)').fetchall() != [
                (0, 'id', 'INTEGER', 0, None, 1), (1, 'revision', 'INTEGER', 1, None, 0),
                (2, 'idle_seconds', 'INTEGER', 1, None, 0)] or
                db.execute('PRAGMA table_info(idle_changes)').fetchall() != [
                (0, 'revision', 'INTEGER', 0, None, 1), (1, 'old_value', 'INTEGER', 1, None, 0),
                (2, 'new_value', 'INTEGER', 1, None, 0), (3, 'request_hash', 'BLOB', 1, None, 0),
                (4, 'ts', 'INTEGER', 1, None, 0)]):
            raise ValueError()
        rows = db.execute('SELECT id,revision,idle_seconds FROM idle_settings').fetchall()
        if (len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not int or
                not 0 <= rows[0][1] <= MAX_REVISION or type(rows[0][2]) is not int or
                not MIN_IDLE_SECONDS <= rows[0][2] <= IDLE_RECEIVE_SECONDS):
            raise ValueError()
        revision, current = rows[0][1:]
        if revision == 0 and current != IDLE_RECEIVE_SECONDS:
            raise ValueError()
        if db.execute('SELECT count(*) FROM idle_changes').fetchone()[0] > MAX_HISTORY:
            raise ValueError()
        history = db.execute('SELECT revision,old_value,new_value,request_hash,ts FROM idle_changes ORDER BY revision').fetchall()
        if len(history) != min(revision, MAX_HISTORY):
            raise ValueError()
        previous = None
        seen = set(existing_requests)
        for index, (history_revision, old, new, request_hash, timestamp) in enumerate(history):
            if (type(history_revision) is not int or history_revision != revision - len(history) + index + 1 or
                    type(old) is not int or not MIN_IDLE_SECONDS <= old <= IDLE_RECEIVE_SECONDS or
                    type(new) is not int or not MIN_IDLE_SECONDS <= new <= IDLE_RECEIVE_SECONDS or
                    type(request_hash) is not bytes or len(request_hash) != 32 or request_hash in seen or
                    type(timestamp) is not int or not 0 <= timestamp <= MAX_REVISION or
                    (previous is not None and previous != old)):
                raise ValueError()
            seen.add(request_hash)
            previous = new
        if ((history and len(history) == revision and history[0][1] != IDLE_RECEIVE_SECONDS) or
                (previous is not None and previous != current)):
            raise ValueError()
        return seen

    @staticmethod
    def _validate_result(db: sqlite3.Connection, existing_requests: set[bytes]) -> set[bytes]:
        if (db.execute('PRAGMA table_info(result_settings)').fetchall() != [
                (0, 'id', 'INTEGER', 0, None, 1), (1, 'revision', 'INTEGER', 1, None, 0),
                (2, 'result_bytes', 'INTEGER', 1, None, 0)] or
                db.execute('PRAGMA table_info(result_changes)').fetchall() != [
                (0, 'revision', 'INTEGER', 0, None, 1), (1, 'old_value', 'INTEGER', 1, None, 0),
                (2, 'new_value', 'INTEGER', 1, None, 0), (3, 'request_hash', 'BLOB', 1, None, 0),
                (4, 'ts', 'INTEGER', 1, None, 0)]):
            raise ValueError()
        rows = db.execute('SELECT id,revision,result_bytes FROM result_settings').fetchall()
        if (len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not int or
                not 0 <= rows[0][1] <= MAX_REVISION or type(rows[0][2]) is not int or
                not MIN_RESULT_BYTES <= rows[0][2] <= MAX_FRAME):
            raise ValueError()
        revision, current = rows[0][1:]
        if revision == 0 and current != MAX_FRAME:
            raise ValueError()
        if db.execute('SELECT count(*) FROM result_changes').fetchone()[0] > MAX_HISTORY:
            raise ValueError()
        history = db.execute('SELECT revision,old_value,new_value,request_hash,ts FROM result_changes ORDER BY revision').fetchall()
        if len(history) != min(revision, MAX_HISTORY):
            raise ValueError()
        previous = None
        seen = set(existing_requests)
        for index, (history_revision, old, new, request_hash, timestamp) in enumerate(history):
            if (type(history_revision) is not int or history_revision != revision - len(history) + index + 1 or
                    type(old) is not int or not MIN_RESULT_BYTES <= old <= MAX_FRAME or
                    type(new) is not int or not MIN_RESULT_BYTES <= new <= MAX_FRAME or
                    type(request_hash) is not bytes or len(request_hash) != 32 or request_hash in seen or
                    type(timestamp) is not int or not 0 <= timestamp <= MAX_REVISION or
                    (previous is not None and previous != old)):
                raise ValueError()
            seen.add(request_hash)
            previous = new
        if ((history and len(history) == revision and history[0][1] != MAX_FRAME) or
                (previous is not None and previous != current)):
            raise ValueError()
        return seen

    @staticmethod
    def _validate_request(db: sqlite3.Connection, existing_requests: set[bytes]) -> set[bytes]:
        if (db.execute('PRAGMA table_info(request_settings)').fetchall() != [
                (0, 'id', 'INTEGER', 0, None, 1), (1, 'revision', 'INTEGER', 1, None, 0),
                (2, 'request_bytes', 'INTEGER', 1, None, 0)] or
                db.execute('PRAGMA table_info(request_changes)').fetchall() != [
                (0, 'revision', 'INTEGER', 0, None, 1), (1, 'old_value', 'INTEGER', 1, None, 0),
                (2, 'new_value', 'INTEGER', 1, None, 0), (3, 'request_hash', 'BLOB', 1, None, 0),
                (4, 'ts', 'INTEGER', 1, None, 0)]):
            raise ValueError()
        rows = db.execute('SELECT id,revision,request_bytes FROM request_settings').fetchall()
        if (len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not int or
                not 0 <= rows[0][1] <= MAX_REVISION or type(rows[0][2]) is not int or
                not MIN_REQUEST_BYTES <= rows[0][2] <= MAX_FRAME):
            raise ValueError()
        revision, current = rows[0][1:]
        if revision == 0 and current != MAX_FRAME:
            raise ValueError()
        if db.execute('SELECT count(*) FROM request_changes').fetchone()[0] > MAX_HISTORY:
            raise ValueError()
        history = db.execute('SELECT revision,old_value,new_value,request_hash,ts FROM request_changes ORDER BY revision').fetchall()
        if len(history) != min(revision, MAX_HISTORY):
            raise ValueError()
        previous = None
        seen = set(existing_requests)
        for index, (history_revision, old, new, request_hash, timestamp) in enumerate(history):
            if (type(history_revision) is not int or history_revision != revision - len(history) + index + 1 or
                    type(old) is not int or not MIN_REQUEST_BYTES <= old <= MAX_FRAME or
                    type(new) is not int or not MIN_REQUEST_BYTES <= new <= MAX_FRAME or
                    type(request_hash) is not bytes or len(request_hash) != 32 or request_hash in seen or
                    type(timestamp) is not int or not 0 <= timestamp <= MAX_REVISION or
                    (previous is not None and previous != old)):
                raise ValueError()
            seen.add(request_hash)
            previous = new
        if ((history and len(history) == revision and history[0][1] != MAX_FRAME) or
                (previous is not None and previous != current)):
            raise ValueError()
        return seen

    @staticmethod
    def _validate_terminal(db: sqlite3.Connection, existing_requests: set[bytes]) -> None:
        if (db.execute('PRAGMA table_info(terminal_settings)').fetchall() != [
                (0, 'id', 'INTEGER', 0, None, 1), (1, 'revision', 'INTEGER', 1, None, 0),
                (2, 'max_sessions', 'INTEGER', 1, None, 0)] or
                db.execute('PRAGMA table_info(terminal_changes)').fetchall() != [
                (0, 'revision', 'INTEGER', 0, None, 1), (1, 'old_value', 'INTEGER', 1, None, 0),
                (2, 'new_value', 'INTEGER', 1, None, 0), (3, 'request_hash', 'BLOB', 1, None, 0),
                (4, 'ts', 'INTEGER', 1, None, 0)]):
            raise ValueError()
        rows = db.execute('SELECT id,revision,max_sessions FROM terminal_settings').fetchall()
        if (len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not int or
                not 0 <= rows[0][1] <= MAX_REVISION or type(rows[0][2]) is not int or
                not 1 <= rows[0][2] <= MAX_TERMINAL_SESSIONS):
            raise ValueError()
        revision, current = rows[0][1:]
        if revision == 0 and current != MAX_TERMINAL_SESSIONS:
            raise ValueError()
        if db.execute('SELECT count(*) FROM terminal_changes').fetchone()[0] > MAX_HISTORY:
            raise ValueError()
        history = db.execute('SELECT revision,old_value,new_value,request_hash,ts FROM terminal_changes ORDER BY revision').fetchall()
        if len(history) != min(revision, MAX_HISTORY):
            raise ValueError()
        previous = None
        seen = set(existing_requests)
        for index, (history_revision, old, new, request_hash, timestamp) in enumerate(history):
            if (type(history_revision) is not int or history_revision != revision - len(history) + index + 1 or
                    type(old) is not int or not 1 <= old <= MAX_TERMINAL_SESSIONS or
                    type(new) is not int or not 1 <= new <= MAX_TERMINAL_SESSIONS or
                    type(request_hash) is not bytes or len(request_hash) != 32 or request_hash in seen or
                    type(timestamp) is not int or not 0 <= timestamp <= MAX_REVISION or
                    (previous is not None and previous != old)):
                raise ValueError()
            seen.add(request_hash)
            previous = new
        if ((history and len(history) == revision and history[0][1] != MAX_TERMINAL_SESSIONS) or
                (previous is not None and previous != current)):
            raise ValueError()

    def read_terminal(self) -> dict:
        try:
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('BEGIN')
                self._validate(db)
                revision, value = db.execute('SELECT revision,max_sessions FROM terminal_settings WHERE id=1').fetchone()
                previous = db.execute('SELECT old_value FROM terminal_changes WHERE revision=?', (revision,)).fetchone()
                db.execute('COMMIT')
            self._check_file()
            return {'revision':revision, 'max_terminal_sessions':value,
                    'previous_max_terminal_sessions':previous[0] if previous is not None else None}
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def set_terminal(self, *, expected_revision: int, value: int, request_id: str) -> dict:
        try:
            if (type(expected_revision) is not int or not 0 <= expected_revision < MAX_REVISION or
                    type(value) is not int or not 1 <= value <= MAX_TERMINAL_SESSIONS or
                    type(request_id) is not str or IDENTIFIER.fullmatch(request_id) is None):
                raise ValueError()
            request_hash = hashlib.sha256(request_id.encode('ascii')).digest()
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                self._validate(db)
                revision, old = db.execute('SELECT revision,max_sessions FROM terminal_settings WHERE id=1').fetchone()
                if revision != expected_revision:
                    db.execute('ROLLBACK')
                    raise SettingsConflict('personal_settings_conflict')
                if any(db.execute(f'SELECT 1 FROM {table} WHERE request_hash=?', (request_hash,)).fetchone()
                       for table in ('changes', 'idle_changes', 'result_changes', 'request_changes', 'terminal_changes')):
                    raise ValueError()
                page_size = db.execute('PRAGMA page_size').fetchone()[0]
                if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                        page_size & (page_size - 1) or
                        db.execute(f'PRAGMA max_page_count={MAX_BYTES // page_size}').fetchone() != (MAX_BYTES // page_size,)):
                    raise ValueError()
                new_revision, timestamp = revision + 1, int(time.time())
                if not 0 <= timestamp <= MAX_REVISION:
                    raise ValueError()
                db.execute('UPDATE terminal_settings SET revision=?,max_sessions=? WHERE id=1', (new_revision, value))
                db.execute('INSERT INTO terminal_changes VALUES (?,?,?,?,?)', (new_revision, old, value, request_hash, timestamp))
                db.execute('DELETE FROM terminal_changes WHERE revision<=?', (new_revision - MAX_HISTORY,))
                db.execute('COMMIT')
            self._check_file()
            return {'revision':new_revision,'max_terminal_sessions':value,'previous_max_terminal_sessions':old}
        except SettingsConflict:
            raise
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def read_request(self) -> dict:
        try:
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('BEGIN')
                self._validate(db)
                revision, value = db.execute('SELECT revision,request_bytes FROM request_settings WHERE id=1').fetchone()
                previous = db.execute('SELECT old_value FROM request_changes WHERE revision=?', (revision,)).fetchone()
                db.execute('COMMIT')
            self._check_file()
            return {'revision':revision, 'max_tool_request_bytes':value,
                    'previous_max_tool_request_bytes':previous[0] if previous is not None else None}
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def set_request(self, *, expected_revision: int, value: int, request_id: str) -> dict:
        try:
            if (type(expected_revision) is not int or not 0 <= expected_revision < MAX_REVISION or
                    type(value) is not int or not MIN_REQUEST_BYTES <= value <= MAX_FRAME or
                    type(request_id) is not str or IDENTIFIER.fullmatch(request_id) is None):
                raise ValueError()
            request_hash = hashlib.sha256(request_id.encode('ascii')).digest()
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                self._validate(db)
                revision, old = db.execute('SELECT revision,request_bytes FROM request_settings WHERE id=1').fetchone()
                if revision != expected_revision:
                    db.execute('ROLLBACK')
                    raise SettingsConflict('personal_settings_conflict')
                if any(db.execute(f'SELECT 1 FROM {table} WHERE request_hash=?', (request_hash,)).fetchone()
                       for table in ('changes', 'idle_changes', 'result_changes', 'request_changes', 'terminal_changes')):
                    raise ValueError()
                page_size = db.execute('PRAGMA page_size').fetchone()[0]
                if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                        page_size & (page_size - 1) or
                        db.execute(f'PRAGMA max_page_count={MAX_BYTES // page_size}').fetchone() != (MAX_BYTES // page_size,)):
                    raise ValueError()
                new_revision, timestamp = revision + 1, int(time.time())
                if not 0 <= timestamp <= MAX_REVISION:
                    raise ValueError()
                db.execute('UPDATE request_settings SET revision=?,request_bytes=? WHERE id=1', (new_revision, value))
                db.execute('INSERT INTO request_changes VALUES (?,?,?,?,?)', (new_revision, old, value, request_hash, timestamp))
                db.execute('DELETE FROM request_changes WHERE revision<=?', (new_revision - MAX_HISTORY,))
                db.execute('COMMIT')
            self._check_file()
            return {'revision':new_revision,'max_tool_request_bytes':value,'previous_max_tool_request_bytes':old}
        except SettingsConflict:
            raise
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def read_result(self) -> dict:
        try:
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('BEGIN')
                self._validate(db)
                revision, value = db.execute('SELECT revision,result_bytes FROM result_settings WHERE id=1').fetchone()
                previous = db.execute('SELECT old_value FROM result_changes WHERE revision=?', (revision,)).fetchone()
                db.execute('COMMIT')
            self._check_file()
            return {'revision': revision, 'max_tool_result_bytes': value,
                    'previous_max_tool_result_bytes': previous[0] if previous is not None else None}
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def set_result(self, *, expected_revision: int, value: int, request_id: str) -> dict:
        try:
            if (type(expected_revision) is not int or not 0 <= expected_revision < MAX_REVISION or
                    type(value) is not int or not MIN_RESULT_BYTES <= value <= MAX_FRAME or
                    type(request_id) is not str or IDENTIFIER.fullmatch(request_id) is None):
                raise ValueError()
            request_hash = hashlib.sha256(request_id.encode('ascii')).digest()
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                self._validate(db)
                revision, old = db.execute('SELECT revision,result_bytes FROM result_settings WHERE id=1').fetchone()
                if revision != expected_revision:
                    db.execute('ROLLBACK')
                    raise SettingsConflict('personal_settings_conflict')
                if any(db.execute(f'SELECT 1 FROM {table} WHERE request_hash=?', (request_hash,)).fetchone()
                       for table in ('changes', 'idle_changes', 'result_changes', 'request_changes', 'terminal_changes')):
                    raise ValueError()
                page_size = db.execute('PRAGMA page_size').fetchone()[0]
                if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                        page_size & (page_size - 1) or
                        db.execute(f'PRAGMA max_page_count={MAX_BYTES // page_size}').fetchone() != (MAX_BYTES // page_size,)):
                    raise ValueError()
                new_revision, timestamp = revision + 1, int(time.time())
                if not 0 <= timestamp <= MAX_REVISION:
                    raise ValueError()
                db.execute('UPDATE result_settings SET revision=?,result_bytes=? WHERE id=1', (new_revision, value))
                db.execute('INSERT INTO result_changes VALUES (?,?,?,?,?)', (new_revision, old, value, request_hash, timestamp))
                db.execute('DELETE FROM result_changes WHERE revision<=?', (new_revision - MAX_HISTORY,))
                db.execute('COMMIT')
            self._check_file()
            return {'revision':new_revision,'max_tool_result_bytes':value,'previous_max_tool_result_bytes':old}
        except SettingsConflict:
            raise
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def read_idle(self) -> dict:
        try:
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('BEGIN')
                self._validate(db)
                revision, value = db.execute('SELECT revision,idle_seconds FROM idle_settings WHERE id=1').fetchone()
                previous = db.execute('SELECT old_value FROM idle_changes WHERE revision=?', (revision,)).fetchone()
                db.execute('COMMIT')
            self._check_file()
            return {'revision': revision, 'idle_receive_timeout_seconds': value,
                    'previous_idle_receive_timeout_seconds': previous[0] if previous is not None else None}
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def set_idle(self, *, expected_revision: int, value: int, request_id: str) -> dict:
        try:
            if (type(expected_revision) is not int or not 0 <= expected_revision < MAX_REVISION or
                    type(value) is not int or not MIN_IDLE_SECONDS <= value <= IDLE_RECEIVE_SECONDS or
                    type(request_id) is not str or IDENTIFIER.fullmatch(request_id) is None):
                raise ValueError()
            request_hash = hashlib.sha256(request_id.encode('ascii')).digest()
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                self._validate(db)
                revision, old = db.execute('SELECT revision,idle_seconds FROM idle_settings WHERE id=1').fetchone()
                if revision != expected_revision:
                    db.execute('ROLLBACK')
                    raise SettingsConflict('personal_settings_conflict')
                if any(db.execute(f'SELECT 1 FROM {table} WHERE request_hash=?', (request_hash,)).fetchone()
                       for table in ('changes', 'idle_changes', 'result_changes', 'request_changes', 'terminal_changes')):
                    raise ValueError()
                page_size = db.execute('PRAGMA page_size').fetchone()[0]
                if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                        page_size & (page_size - 1)):
                    raise ValueError()
                pages = MAX_BYTES // page_size
                if db.execute(f'PRAGMA max_page_count={pages}').fetchone() != (pages,):
                    raise ValueError()
                new_revision = revision + 1
                timestamp = int(time.time())
                if not 0 <= timestamp <= MAX_REVISION:
                    raise ValueError()
                db.execute('UPDATE idle_settings SET revision=?,idle_seconds=? WHERE id=1', (new_revision, value))
                db.execute('INSERT INTO idle_changes VALUES (?,?,?,?,?)', (new_revision, old, value, request_hash, timestamp))
                db.execute('DELETE FROM idle_changes WHERE revision<=?', (new_revision - MAX_HISTORY,))
                db.execute('COMMIT')
            self._check_file()
            return {'revision':new_revision,'idle_receive_timeout_seconds':value,
                    'previous_idle_receive_timeout_seconds':old}
        except SettingsConflict:
            raise
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def read(self) -> dict:
        try:
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('BEGIN')
                self._validate(db)
                revision, value = db.execute('SELECT revision,max_calls FROM settings WHERE id=1').fetchone()
                previous = db.execute('SELECT old_value FROM changes WHERE revision=?', (revision,)).fetchone()
                db.execute('COMMIT')
            self._check_file()
            return {'revision': revision, 'max_calls_per_connection': value,
                    'previous_max_calls_per_connection': previous[0] if previous is not None else None}
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None

    def set_max_calls(self, *, expected_revision: int, value: int, request_id: str) -> dict:
        try:
            if (type(expected_revision) is not int or not 0 <= expected_revision < MAX_REVISION or
                    type(value) is not int or not 1 <= value <= MAX_CALLS or
                    type(request_id) is not str or IDENTIFIER.fullmatch(request_id) is None):
                raise ValueError()
            request_hash = hashlib.sha256(request_id.encode('ascii')).digest()
            self._check_file()
            with closing(self._connect()) as db:
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
                self._validate(db)
                revision, old = db.execute('SELECT revision,max_calls FROM settings WHERE id=1').fetchone()
                if revision != expected_revision:
                    db.execute('ROLLBACK')
                    raise SettingsConflict('personal_settings_conflict')
                if any(db.execute(f'SELECT 1 FROM {table} WHERE request_hash=?', (request_hash,)).fetchone()
                       for table in ('changes', 'idle_changes', 'result_changes', 'request_changes', 'terminal_changes')):
                    raise ValueError()
                page_size = db.execute('PRAGMA page_size').fetchone()[0]
                if (type(page_size) is not int or page_size < 512 or page_size > 65536 or
                        page_size & (page_size - 1)):
                    raise ValueError()
                pages = MAX_BYTES // page_size
                if db.execute(f'PRAGMA max_page_count={pages}').fetchone() != (pages,):
                    raise ValueError()
                new_revision = revision + 1
                timestamp = int(time.time())
                if not 0 <= timestamp <= MAX_REVISION:
                    raise ValueError()
                db.execute('UPDATE settings SET revision=?,max_calls=? WHERE id=1', (new_revision, value))
                db.execute('INSERT INTO changes VALUES (?,?,?,?,?)',
                           (new_revision, old, value, request_hash, timestamp))
                db.execute('DELETE FROM changes WHERE revision<=?', (new_revision - MAX_HISTORY,))
                db.execute('COMMIT')
            self._check_file()
            return {'revision': new_revision, 'max_calls_per_connection': value,
                    'previous_max_calls_per_connection': old}
        except SettingsConflict:
            raise
        except Exception:
            raise SettingsDenied('personal_settings_denied') from None
