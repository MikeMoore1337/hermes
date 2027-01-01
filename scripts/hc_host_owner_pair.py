"""Interactive owner binding of one fresh HC-2 or HC-4 code. No credential issuance."""
from __future__ import annotations

import os
import secrets
import sqlite3
import time

from device_fabric.host_protocol import PROFILES
from scripts.h15_brc_owner_private_pair import CODE, DB, PairDenied, host_db_preflight, prompt_tty
from scripts.h454_linux_personal_owner_pair import _pending, _approve
from scripts.h454_native_owner_pair import _owner

NAME = {key: profile[1] for key, profile in PROFILES.items()}
IDENTITY = {key: profile[0] for key, profile in PROFILES.items()}
PREFIX = {"hc2": "hc2-lin-", "hc4": "hc4-win-"}


def pending(conn, target, user_code, now_ms):
    return _pending(conn, target, user_code, now_ms, NAME)


def approve(conn, *, target, user_code, original, new_hex, now_ms):
    return _approve(conn, target=target, user_code=user_code, original=original, new_hex=new_hex,
                    now_ms=now_ms, names=NAME, prefixes=PREFIX, identities=IDENTITY)


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description="Bind one Hermes host profile")
    parser.add_argument("--target", choices=sorted(NAME), required=True)
    args = parser.parse_args(argv)
    try:
        # The existing owner-verified host gate also ensures root TTY,
        # correct relay DB permissions, actual VPS hostname and UID.
        identity = host_db_preflight()
        with open("/dev/tty", "r", encoding="ascii") as reader, \
             open("/dev/tty", "w", encoding="ascii", buffering=1) as writer:
            code = prompt_tty(reader, writer,
                "Enter fresh Hermes host pairing code (NEVER the bearer): ", 64)
            if CODE.fullmatch(code) is None:
                raise PairDenied("H454_NATIVE_CODE_FORMAT_DENIED")
            os.setgroups([])
            os.setgid(identity.pw_gid)
            os.setuid(identity.pw_uid)
            if os.geteuid() != identity.pw_uid:
                raise PairDenied("H454_NATIVE_UID_DROP_DENIED")
            conn = sqlite3.connect(f"file:{DB}?mode=rw", uri=True,
                                   isolation_level=None, timeout=3.0)
            conn.row_factory = sqlite3.Row
            try:
                if conn.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                    raise PairDenied("H454_NATIVE_DB_NOT_WAL")
                _owner(conn)
                current = pending(conn, args.target, code, int(time.time()*1000))
                # Exact owner review: target, code, ID namespace, no writes
                # outside this one device_codes row.
                print("TARGET=" + args.target)
                print("DEVICE_NAME=" + NAME[args.target])
                print("DEVICE_ID_PREFIX=" + PREFIX[args.target])
                print("PAIRING_CODE_PENDING=YES")
                print("TOKEN_ISSUED=NO")
                check = prompt_tty(reader, writer,
                    f"Confirm exactly: PAIR HOST {args.target} {code}\n> ", 160)
                if check != f"PAIR HOST {args.target} {code}":
                    raise PairDenied("H454_NATIVE_CONFIRMATION_DENIED")
                approve(conn, target=args.target, user_code=code,
                        original=current, new_hex=secrets.token_hex(16),
                        now_ms=int(time.time()*1000))
                print("HC_HOST_PAIRING_APPROVAL=PASS")
                print("NATIVE_ID=BOUND_TO_PENDING_CODE")
                print("DEVICE_TOKEN=RELAY_POLL_ONLY")
            finally:
                conn.close()
        return 0
    except PairDenied:
        print("HC_HOST_PAIRING_APPROVAL=REFUSED")
        return 2
    except (OSError, sqlite3.Error, UnicodeError, ValueError):
        print("HC_HOST_PAIRING_APPROVAL=REFUSED")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
