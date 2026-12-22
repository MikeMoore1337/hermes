"""Private owner controller. No public server or unattended activation."""
import json
import os
import re
import stat
import secrets

from scripts import h371_pair_upgrade as pair
from scripts.h371_mcp_bridge import connected_owner
from scripts.h371_docker_host import DockerHost


def validate_clients(sessions):
    pair.require(sessions and len(sessions) <= 25 and len(set(sessions)) == len(sessions)
                 and all(re.fullmatch("[0-9a-f]{64}", s) for s in sessions), "BAD_FINGERPRINTS")


class Controller(DockerHost):
    def __init__(self, reader, writer, directory, approval):
        owner = connected_owner(reader, writer)
        self.stage = pair.PairJournal(directory, approval)
        owner.stage_log = self.stage
        super().__init__(owner, pair.PairJournal(directory / "transaction", approval))

    def record_clients(self, sessions):
        validate_clients(sessions)
        pair.require(not any(self.stage.path.iterdir()), "PREVIOUS_ADMISSION")
        self.journal.path.mkdir(mode=0o700)
        self.stage._append("transaction-id", secrets.token_hex(32).encode())
        self.stage._append("clients", json.dumps(sorted(sessions)).encode())

    def record_rollback(self, ids):
        from scripts.h371_reconcile import restored
        super().record_rollback(ids)
        restored(self.stage, ids)

    def abort_partial(self):
        from scripts.h371_docker_host import deploy_lock
        from scripts.h371_reconcile import retire
        pair.require(os.geteuid() == 0, "OWNER_ONLY")
        with deploy_lock():
            pair.require(not any(self.journal.path.iterdir()), "PREPARED_TRANSACTION")
            pair.baseline(self.live())
            retire(self.stage, True)
            pair.audit()

    def execute(self):
        pair.transition(self)

    def resume_rollback(self):
        # No client query until the original relay has been restarted.
        for directory in (self.stage.path, self.journal.path):
            info = directory.lstat()
            pair.require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFDIR | 0o700,
                         "UNTRUSTED_DIRECTORY")
        def read(path):
            info = path.lstat()
            pair.require(info.st_uid == os.geteuid() and info.st_mode == stat.S_IFREG | 0o600
                         and info.st_nlink == 1 and info.st_size <= 8192, "BAD_RECEIPT")
            return path.read_text(encoding="ascii")
        if not any(self.journal.path.iterdir()):
            return self.abort_partial()
        sessions = json.loads(read(self.stage.path / "clients"))
        validate_clients(sessions)
        prepared = json.loads(read(self.journal.path / "prepared"))
        old, new = tuple(prepared["old"]), tuple(prepared["new"])
        pair.require(new == tuple(read(self.stage.path / n) for n in ("relay", "proxy")),
                     "STAGING_MISMATCH")
        self.recover(old, new, tuple(sessions))
