"""Rehearse the Windows personal worker's v5 to v4 downgrade in memory.

Pass settings and replay backups taken together after the worker stopped.
This command reads the copies in an owner-protected directory and reports if
the copied pair permits the projection. It creates no replacement files.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import stat

from device_fabric import personal_replay as replay
from device_fabric import personal_session_settings as settings


class RollbackDenied(ValueError):
    """Constant diagnostic without request IDs or paths."""


def _read_copy(path: Path, limit: int) -> bytes:
    def fingerprint(info: os.stat_result) -> tuple[int, ...]:
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                getattr(info, 'st_file_attributes', 0) & settings.REPARSE or
                not 512 <= info.st_size <= limit or
                (os.name != 'nt' and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
            raise RollbackDenied('copy_file_invalid')
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    for suffix in ('-wal', '-shm', '-journal'):
        try:
            path.with_name(path.name + suffix).lstat()
        except FileNotFoundError:
            continue
        raise RollbackDenied('copy_has_sqlite_sidecar')
    expected = fingerprint(path.lstat())
    with path.open('rb') as stream:
        opened = fingerprint(os.fstat(stream.fileno()))
        # Windows stat and fstat can attach different meanings to st_ctime.
        if opened[:-1] != expected[:-1]:
            raise RollbackDenied('copy_changed')
        data = stream.read(limit + 1)
        if (fingerprint(os.fstat(stream.fileno())) != opened or
                fingerprint(path.lstat()) != expected or len(data) != expected[2]):
            raise RollbackDenied('copy_changed')
    if not data.startswith(b'SQLite format 3\x00') or data[18:20] != b'\x01\x01':
        raise RollbackDenied('copy_requires_standalone_sqlite')
    return data


def rehearse_v4(copies: Path, device_id: str) -> None:
    """Validate the v5 settings and matching replay data, then project to v4."""
    try:
        if (not copies.is_absolute() or copies.resolve(strict=True) != copies or
                settings.IDENTIFIER.fullmatch(device_id) is None):
            raise RollbackDenied('copy_directory_invalid')
        info = copies.lstat()
        if (not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & settings.REPARSE or
                (os.name != 'nt' and (info.st_uid != os.geteuid() or info.st_mode & 0o077))):
            raise RollbackDenied('copy_directory_invalid')
        settings_bytes = _read_copy(copies / 'worker-session-settings.sqlite3', settings.MAX_BYTES)
        replay_bytes = _read_copy(copies / 'read-replay.sqlite3', replay.MAX_BYTES)
        with closing(sqlite3.connect(':memory:', isolation_level=None)) as cfg, \
             closing(sqlite3.connect(':memory:', isolation_level=None)) as journal:
            cfg.deserialize(settings_bytes)
            journal.deserialize(replay_bytes)
            cfg.execute('PRAGMA trusted_schema=OFF')
            journal.execute('PRAGMA trusted_schema=OFF')
            journal.execute('PRAGMA query_only=ON')
            device_hash = hashlib.sha256(device_id.encode('ascii')).digest()
            settings.PersonalSessionSettings._validate_snapshot(cfg, device_hash=device_hash, version=5)
            replay.PersonalReplay._validate_snapshot(journal)
            if journal.execute("SELECT 1 FROM claimed WHERE typeof(id)!='blob' OR length(id)!=32 LIMIT 1").fetchone():
                raise RollbackDenied('replay_invalid_claim')
            if cfg.execute('SELECT revision,max_sessions FROM terminal_settings').fetchone() != (
                    0, settings.MAX_TERMINAL_SESSIONS):
                raise RollbackDenied('v4_would_discard_terminal_setting_or_history')
            required_claims = {hashlib.sha256(settings.PROVISION_MARKER.encode('ascii')).digest()}
            for table in ('changes', 'idle_changes', 'result_changes', 'request_changes'):
                required_claims.update(row[0] for row in cfg.execute(f'SELECT request_hash FROM {table}'))
            if any(journal.execute('SELECT 1 FROM claimed WHERE id=?', (claim,)).fetchone() is None
                   for claim in required_claims):
                raise RollbackDenied('replay_missing_settings_claim')
            cfg.execute('DROP TABLE terminal_changes')
            cfg.execute('DROP TABLE terminal_settings')
            cfg.execute('PRAGMA user_version=4')
            settings.PersonalSessionSettings._validate_snapshot(cfg, device_hash=device_hash, version=4)
    except RollbackDenied:
        raise
    except (AttributeError, OSError, TypeError, ValueError, sqlite3.Error):
        raise RollbackDenied('rollback_copy_invalid') from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--copies', required=True, type=Path)
    parser.add_argument('--device-id', required=True)
    args = parser.parse_args(argv)
    try:
        rehearse_v4(args.copies, args.device_id)
    except RollbackDenied as exc:
        print(f'H1063_V4_ROLLBACK_REHEARSAL=REFUSED {exc}')
        return 2
    print('H1063_V4_ROLLBACK_REHEARSAL=PASS_IN_MEMORY')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
