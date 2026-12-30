"""Decode private *copies* of historical pair journals. No host lookup or writes."""
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import PurePosixPath
import re
import stat

from scripts import h371_pair_upgrade as pair
from scripts import h371_docker_host as host
from scripts import h297_observer_rollout as observer
from scripts import h297_staged_window as staged
from scripts import h853_recovery_window as reuse
from scripts.h371_inventory_v2 import encode, fingerprint

V1, OBSERVER, STAGED, REUSE = "h371-v1", "h297-observer", "h297-staged", "h853-reuse"
PREFIXES = {V1: (), OBSERVER: ("intent", "relay", "proxy"), STAGED: ("decision",), REUSE: ()}
TERMINALS = {"committed", "restored"}
LIMIT = 131072


class Hold(ValueError):
    """Only fixed reason codes cross the report boundary."""


def require(ok, reason):
    if not ok:
        raise Hold(reason)


def _unique(items):
    result = dict(items)
    require(len(result) == len(items), "DUPLICATE_FIELD")
    return result


def _invalid(_):
    raise Hold("INVALID_NUMBER")


def decode(raw):
    require(0 < len(raw) <= LIMIT, "BAD_SIZE")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid)


@contextmanager
def locked_copy(directory):
    """Lock the directory inode, never a new file. Walk below cwd without links."""
    path = PurePosixPath(directory)
    require(not path.is_absolute() and path.parts and ".." not in path.parts, "COPY_PATH")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(".", flags)
    try:
        for component in path.parts:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "COPY_MODE")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Hold("BUSY") from None
        yield fd
    finally:
        os.close(fd)


def _identity(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_nlink


def _names(fd):
    names = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            names.add(entry.name)
            require(len(names) <= 6, "UNEXPECTED_ENTRIES")
    return names


def snapshot(fd, kind):
    """Read an exact prefix. A v1 outcome aliases prepared, later writers copy it."""
    require(kind in PREFIXES, "UNKNOWN_FORMAT")
    prefix = PREFIXES[kind]
    names = _names(fd)
    terminal = names & TERMINALS
    require(len(terminal) <= 1, "TWO_OUTCOMES")
    chain = prefix + ("prepared",)
    count = len(names - terminal)
    require(names - terminal == set(chain[:count]) and (not terminal or count == len(chain)),
            "UNEXPECTED_ENTRIES")
    frames, stamps = {}, {}
    for name in sorted(names):
        before = os.stat(name, dir_fd=fd, follow_symlinks=False)
        links = 2 if kind == V1 and terminal else 1
        require(before.st_uid == os.geteuid() and before.st_mode == stat.S_IFREG | 0o600
                and before.st_nlink == links and 0 < before.st_size <= LIMIT, "UNTRUSTED_RECORD")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
            stamps[name] = _identity(before)
            require(_identity(os.fstat(stream.fileno())) == stamps[name], "RECORD_CHANGED")
            frames[name] = stream.read(LIMIT + 1)
            require(len(frames[name]) == before.st_size and _identity(os.fstat(stream.fileno())) == stamps[name],
                    "RECORD_CHANGED")
    if terminal:
        outcome, = terminal
        require(frames[outcome] == frames["prepared"], "OUTCOME_DRIFT")
        if kind == V1:
            require(stamps[outcome][:2] == stamps["prepared"][:2], "NOT_LINKED")
    require(_names(fd) == names and all(
        _identity(os.stat(name, dir_fd=fd, follow_symlinks=False)) == stamp
        for name, stamp in stamps.items()), "RECORD_CHANGED")
    return frames, stamps


def hex_id(value, size=64):
    return type(value) is str and len(value) == size and re.fullmatch("[0-9a-f]+", value)


def _backup(item):
    require(set(item) == {"backup", "backup_sha"} and hex_id(item["backup_sha"])
            and re.fullmatch(r"relay-[A-Za-z0-9_.-]{1,128}\.sqlite3", item["backup"]), "BACKUP_INVALID")


def _decision(ref, frames, base):
    kind = ref["kind"]
    if kind == STAGED:
        raw = frames["decision"]
        doc = decode(raw)
        require(raw == encode(doc), "DECISION_ENCODING")
    else:
        doc = ref["decision"]
    # Only immutable constants and a pure document builder from the old writers.
    # Bind the first receipt to the supplied *copy*, never a production identifier.
    expected = dict(release=ref["release"], start_utc=ref["start_utc"], runtime=base["image"],
                    wss=reuse.plan.PROXY_SHA, reconnect_seconds=reuse.SETTLE,
                    security_qa_approved=True, accepted_residual_cves=list(reuse.tx.RISK))
    if kind == STAGED:
        expected = staged.document(ref["release"], base, ref["start_utc"])
        expected["intent"] = fingerprint({k: v for k, v in base.items() if k != "new"})
    elif kind == OBSERVER:
        expected.update(scope="h297-observer-only", authorize_switch_and_rollback=True,
                        source=observer.SOURCE, config=observer.CONFIG, archive=observer.ARCHIVE,
                        predecessor=observer.COMMITTED, inventory=observer.INVENTORY,
                        baseline=observer.RUNTIME, report=observer.REPORT, ledger=observer.LEDGER)
    else:
        expected.update(scope="h853-reuse-restored-pair-no-enrollment", authorize_reuse_and_rollback=True,
                        first_receipt=fingerprint(base), first_decision=base["approval"],
                        inventory=reuse.AFTER, baseline=reuse.RUNTIME, triage=reuse.tx.TRIAGE)
    require(encode(doc) == encode(expected) and fingerprint(doc) == ref["approval"], "DECISION_DRIFT")


def expected(ref, frames):
    """Rebuild the writer's bytes from independent references, never from prepared."""
    kind = ref["kind"]
    require(all(type(ref[k]) is list for k in ("old", "new", "clients", "images")), "REFERENCE_TYPE")
    ids = ref["old"] + ref["new"]
    complete = kind != OBSERVER or "prepared" in frames
    require(len(ref["old"]) == 2 and len(ref["new"]) <= 2
            and (not complete or len(ids) == 4) and len(set(ids)) == len(ids)
            and all(hex_id(i) for i in ids), "PAIR_IDS")
    sessions = ref["clients"]
    require(0 < len(sessions) <= 25 and sessions == sorted(set(sessions))
            and all(hex_id(i) for i in sessions), "SESSION_BASELINE")
    require(hex_id(ref["release"], 40) and hex_id(ref["approval"])
            and type(ref["start_utc"]) is int and ref["start_utc"] > 0, "ADMISSION")
    require(kind == V1 or len(sessions) == 9, "SESSION_COUNT")
    old_image, allowed = {
        V1: (pair.IMAGES[0], (host.IMAGE,)),
        REUSE: (host.IMAGE, (reuse.plan.MANIFEST,)),
        STAGED: (reuse.plan.MANIFEST, (observer.MANIFEST,)),
        OBSERVER: (reuse.plan.MANIFEST, (observer.MANIFEST, observer.CONFIG)),
    }[kind]
    require(len(ref["images"]) == 4 and ref["images"][0] == old_image
            and ref["images"][1] == ref["images"][3] == pair.IMAGES[1]
            and ref["images"][2] in allowed, "IMAGES")
    if kind == V1:
        journal = pair.PairJournal(".", ref["approval"])
        return journal.receipt(ref["old"], ref["new"], sessions)
    base = dict(old=ref["old"], new=ref["new"], clients=sessions, image=ref["images"][2])
    if kind == OBSERVER:
        _backup(ref["snapshot"])
        base.update(approval=ref["approval"], **ref["snapshot"])
        intent = encode({k: v for k, v in base.items() if k != "new"})
        require(frames["intent"] == intent, "INTENT_DRIFT")
        for index, role in enumerate(("relay", "proxy")):
            if role in frames:
                require(frames[role] == ref["new"][index].encode(), "STAGING_DRIFT")
    else:
        prior = ref["prior"]
        require(set(prior) == {"approval", "backup", "backup_sha"} and hex_id(prior["approval"])
                and prior["approval"] != ref["approval"], "PRIOR_ADMISSION")
        _backup({k: prior[k] for k in ("backup", "backup_sha")})
        base.update(prior)
    _decision(ref, frames, base)
    if not complete:
        return None
    if kind != OBSERVER:
        if "prepared" not in frames:
            return None
        _backup(ref["snapshot"])
        require(ref["snapshot"]["backup"] != base["backup"], "BACKUP_REUSED")
        base.update(window=ref["approval"], **ref["snapshot"])
    return encode(base)
