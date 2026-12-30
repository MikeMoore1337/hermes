"""Shared guards for the fixed, local diagnostic inputs. No request-derived paths."""
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import stat

EVIDENCE = Path("/var/lib/hermes-control-center/diagnostics.json")
INVALID = (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError)


def timestamp(value):
    if type(value) is not str or len(value) > 40:
        raise ValueError("time")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timezone")
    return parsed.astimezone(UTC)


def iso(moment):
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def source(now, at=None, ttl=180, *, status="unknown", **facts):
    stamp = timestamp(at) if at else None
    if stamp and stamp > now:
        return {"observed_at": iso(stamp), "expires_at": None, "freshness": "future",
                "status": "unknown", **facts}
    expires = stamp + timedelta(seconds=ttl) if stamp else None
    freshness = ("missing" if stamp is None
                 else "stale" if now >= expires else "fresh")
    return {"observed_at": iso(stamp) if stamp else None,
            "expires_at": iso(expires) if expires else None,
            "freshness": freshness, "status": status if freshness == "fresh" else "unknown",
            **facts}


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def read_fixed(path, limit, *, private=True, immutable=False):
    """Check both sides of open, including metadata on hosts without O_NOFOLLOW."""
    if any(p.is_symlink() for p in path.parents):
        raise ValueError("indirect source")
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError("file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not os.path.samestat(before, info) or info.st_nlink != 1
                or not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit
                or (immutable and os.name == "posix" and stat.S_IMODE(info.st_mode) not in (0o400, 0o440, 0o444))
                or (os.name == "posix" and (info.st_uid not in (0, os.geteuid())
                    or info.st_mode & (0o077 if private else 0o022)))):
            raise ValueError("unsafe metadata")
        raw = stream.read(limit + 1)
        if (len(raw) != info.st_size or (immutable and
                (os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns
                 or not os.path.samestat(info, path.lstat())))):
            raise ValueError("changed file")
        return raw


def evidence(path=EVIDENCE):
    try:
        data = json.loads(read_fixed(path, 65536, private=False), object_pairs_hook=unique)
        if data.get("schema") == "hermes-evidence-v1":
            return data
    except INVALID:
        pass
    return {}
