"""Preserve stopped candidates and append exact restoration evidence."""
import json
import re
from scripts import h371_pair_upgrade as pair
from scripts import h371_docker_host as host

LABEL = "com.hermes.h371.transaction"
ROLES = ("relay", "proxy")


def staged_args(args, transaction):
    pair.require(re.fullmatch("[0-9a-f]{64}", transaction), "BAD_TRANSACTION")
    return [args[0], "--label", LABEL + "=" + transaction, *args[1:]]


def retire(stage, partial):
    """Only rename stopped objects owned by this transaction. Safe after a crash."""
    transaction = pair.private_record(stage.path / "transaction-id").decode()
    pair.require(re.fullmatch("[0-9a-f]{64}", transaction), "BAD_TRANSACTION")
    ids = host.docker("ps", "-aq", "--no-trunc", "--filter",
                      "label=" + LABEL + "=" + transaction).decode().splitlines()
    pair.require(len(ids) <= 2 and (partial or len(ids) == 2), "STAGING_COUNT")
    found = {}
    for identity in ids:
        pair.require(re.fullmatch("[0-9a-f]{64}", identity), "BAD_ID")
        obj = host.inspect(identity)
        pair.require(obj["Id"] == identity and obj["Config"]["Labels"][LABEL] == transaction
                     and obj["State"]["Status"] in (("created",) if partial else ("created", "exited")),
                     "UNSAFE_STAGE")
        index = (host.IMAGE, pair.IMAGES[1]).index(obj["Image"])
        role = ROLES[index]
        intent = pair.private_record(stage.path / (role + "-intent")).decode()
        if index:
            pair.require(intent == pair.private_record(stage.path / "relay").decode()
                         and obj["HostConfig"]["NetworkMode"] == "container:" + intent, "PARENT_DRIFT")
        else:
            pair.require(intent == host.IMAGE, "IMAGE_DRIFT")
        path = stage.path / role
        if path.exists() or not partial:
            pair.require(pair.private_record(path).decode() == identity, "STAGED_ID_DRIFT")
        retired = "h371-retained-" + identity
        pair.require(role not in found and obj["Name"] in
                     ("/" + pair.NAMES[index] + "-h371-staged", "/" + retired), "NAME_DRIFT")
        found[role] = (identity, retired)
    for role in ROLES:
        if (stage.path / role).exists():
            pair.require(role in found, "MISSING_STAGE")
    for role in reversed(ROLES):
        if role in found:
            identity, target = found[role]
            if host.inspect(identity)["Name"] != "/" + target:
                host.docker("rename", identity, target)
            pair.require(host.inspect(identity)["Name"] == "/" + target, "RETAIN_FAILED")


def restored(stage, old):
    live = tuple(host.inspect(name) for name in pair.NAMES)
    pair.baseline(live)
    pair.require(tuple(o["Id"] for o in live) == old, "SOURCE_CHANGED")
    retire(stage, False)
    times = [o["State"]["FinishedAt"] for o in live]
    pair.history(restoring=times)
    data = json.dumps([pair.HISTORY, pair.PAIR, times]).encode()
    name = "h371-restored-" + pair.digest(data)
    if not (pair.ROOT / name).exists():
        pair.PairJournal(pair.ROOT, stage.approval)._append(name, data)
    pair.history()
