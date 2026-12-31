"""Owner-side planning only. No Docker invocation, grants, or #297 journal reuse."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import stat
import time

from control_center.diagnostic_socket import LISTENER, relay_uid
from scripts import h15_brc_transactional_upgrade as legacy
from scripts import h371_pair_owner as owner
from scripts import h371_pair_upgrade as pair
from scripts.h371_reconcile import staged_args

SOURCE = Path(LISTENER)
DESTINATION = "/run/hermes-diagnostics.sock"
NAME = pair.NAMES[0] + "-h1134-staged"


def socket_identity():
    directory, sock = SOURCE.parent.lstat(), SOURCE.lstat()
    if (SOURCE.parent.resolve(strict=True) != SOURCE.parent
            or directory.st_uid != 0 or directory.st_mode != stat.S_IFDIR | 0o700
            or sock.st_mode != stat.S_IFSOCK | 0o600 or sock.st_nlink != 1
            or sock.st_uid != relay_uid() or sock.st_uid != 979):
        raise ValueError("socket boundary")
    return sock.st_dev, sock.st_ino, sock.st_ctime_ns


@dataclass(frozen=True, repr=False)
class Binding:
    owner_hash: str
    chatgpt_hash: str
    codex_hash: str
    grants_from: int
    panel_hash: str

    def environment(self, github_id):
        pins = self.owner_hash, self.chatgpt_hash, self.codex_hash
        if (type(github_id) is not int or github_id <= 0
                or any(not re.fullmatch("[0-9a-f]{64}", pin) for pin in pins)
                or len(set(pins)) != 3 or type(self.grants_from) is not int
                or not 1_000_000_000 <= self.grants_from <= time.time()
                or sha256(f"{github_id}:{self.owner_hash}".encode()).hexdigest() != self.panel_hash):
            raise ValueError("diagnostic binding")
        return {"HERMES_DIAGNOSTICS_" + key: value for key, value in zip(
            ("OWNER_SHA256", "CHATGPT_SHA256", "CODEX_SHA256", "GRANTS_FROM"),
            (*pins, str(self.grants_from)), strict=True)}


def candidate(image, transaction, binding, github_id):
    """Caller must separately authenticate the approved image and transaction."""
    if not re.fullmatch("sha256:[0-9a-f]{64}", image):
        raise ValueError("image digest")
    identity = socket_identity()
    args = owner.relay_args(legacy)
    if args[args.index("--user") + 1] != "979:975" or "--read-only" not in args:
        raise ValueError("relay identity")
    args[3], args[-1] = NAME, image
    args[-1:-1] = ["--mount", f"type=bind,src={SOURCE},dst={DESTINATION},readonly"]
    for key, value in binding.environment(github_id).items():
        args[-1:-1] = ["-e", key + "=" + value]
    return staged_args(args, transaction), identity


def verify_mount(relay, identity):
    """Additional check after the full pair checks, never a standalone GO."""
    mounts = [m for m in relay["Mounts"] if m["Destination"] == DESTINATION
              or m.get("Source") in (str(SOURCE), str(SOURCE.parent))]
    if (identity != socket_identity() or relay["Config"]["User"] != "979:975"
            or relay["HostConfig"]["ReadonlyRootfs"] is not True or len(mounts) != 1
            or mounts[0]["Type"] != "bind" or mounts[0]["Source"] != str(SOURCE)
            or mounts[0]["Destination"] != DESTINATION or mounts[0]["RW"] is not False):
        raise ValueError("diagnostic mount")
