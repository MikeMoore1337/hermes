"""Cold copy of a synthetic profile. Nothing from arbitrary archives is extracted."""

from contextlib import closing
import hashlib
from pathlib import Path
import sqlite3

from scripts.ha1_probe import COMMIT

FILES = ("config.yaml", "state.db", "memories/USER.md", "skills/lab-format/SKILL.md")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def capture(home):
    # All profile processes have exited. SQLite backup includes committed WAL data.
    blobs = {}
    for name in FILES:
        path = home / name
        if path.resolve(strict=True) != path or not path.is_file():
            raise ValueError("unsafe_file")
        if name == "state.db":
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as src:
                with closing(sqlite3.connect(":memory:")) as target:
                    src.backup(target)
                    blobs[name] = target.serialize()
        else:
            blobs[name] = path.read_bytes()
    # Caller retains the manifest separately and supplies it to restore.
    return blobs, {"engine": COMMIT, "files": {k: digest(v) for k, v in blobs.items()}}


def restore(target: Path, blobs, trusted):
    if (trusted.get("engine") != COMMIT or set(blobs) != set(FILES)
            or trusted.get("files") != {k: digest(v) for k, v in blobs.items()}):
        raise ValueError("invalid_backup")
    if target.parent.resolve(strict=True) != target.parent:
        raise ValueError("unsafe_target")
    target.mkdir(mode=0o700, exist_ok=False)
    for name in FILES:
        path = target / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as file:
            file.write(blobs[name])
