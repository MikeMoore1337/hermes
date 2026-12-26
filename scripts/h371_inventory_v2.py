"""Offline H371 inventory migration. No Docker commands, GC authority or host writes.

The immutable input is a reviewed projection, not a replacement for the private
v1 receipt. A successor accounts for archived pairs without rewriting history.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from scripts import h371_pair_upgrade as h371
from scripts import h454_paired_rollback_gc as gc

# Exact reviewed baseline including the old rows, new anchors, outside edges,
# external pins and retention metadata. Never learn these pins from a request.
SNAPSHOT = "05fad8836be1c084db899c9e3ac59f4299a11b189bf23c4ede624e1f705dcdf2"
OBSERVED = datetime(2026, 12, 26, 13, 28, tzinfo=timezone.utc)
FIELDS = ("id", "image", "status", "network", "restart", "finished")
RELAY, PROXY = h371.NAMES


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fingerprint(value):
    return h371.digest(encode(value))


def project(parent, items, anchors, refs, *, markers, legacy):
    """Project an already collected inventory. Never serialize credentials or bind sources."""
    h371.require(h371.digest(parent) == h371.HISTORY, "HISTORY_DIGEST")
    record = json.loads(parent)
    h371.require(markers == {k: v["sha256"] for k, v in record["markers"].items()}, "MARKER_DRIFT")
    h371.require(legacy == record["legacy"], "LEGACY_DRIFT")
    before = record["inventory"]
    scoped = {n: c for n, c in items.items() if n.startswith((*h371.NAMES, "h371-retained-"))}
    rows, outside, identifiers = {}, [], set()
    for name, item in items.items():
        edges = sorted(c["id"] for c in scoped.values() if gc.attached(item, c))
        if name not in scoped:
            outside.append(edges)
            continue
        identifiers.update((name, item["id"], item["image"][7:]))
        rows[name] = {k: item[k] for k in (*FIELDS, "running", "restarting", "health", "readonly")}
        rows[name].update(attached=edges, mounts=sorted(item["mounts"]),
                          mount_targets=sorted(item["mount_targets"]),
                          preserve=item["labels"].get("hermes.storage.preserve") == "true")
    # Keep pins on original identities visible after simulated retirement.
    for name, row in before.items():
        identifiers.update((name, row[0], row[1][7:]))
    return dict(before=before, items=rows, anchors=anchors, external=sorted(outside),
                protected=sorted(identifiers.intersection(refs)))


def _baseline(snapshot):
    h371.require(fingerprint(snapshot) == SNAPSHOT, "UNREVIEWED_INVENTORY")
    items, anchors = snapshot["items"], snapshot["anchors"]
    ids = {c["id"] for c in items.values()}
    h371.require(len(ids) == len(items), "DUPLICATE_ID")
    for name, prior in snapshot["before"].items():
        if name in h371.NAMES:
            parked = items[name + "-h371-rollback"]
            h371.require([parked["id"], parked["image"]] == prior[:2]
                          and parked["status"] == "exited", "PARKED_DRIFT")
        else:
            h371.require([items[name][k] for k in FIELDS] == prior, "HISTORY_DRIFT")
    live = [items[n]["id"] for n in h371.NAMES]
    old = items[PROXY + "-rollback-ff726178"]
    h371.require(anchors["committed"] == live and anchors["relay"] == live[:1]
                  and anchors["proxy"] == [old["id"]] and old["status"] == "exited"
                  and anchors["prepared"] == [live[0], old["id"], live[1]], "REARM_DRIFT")
    return items


def _eligible(snapshot, rows):
    # Use the same structural, age, latest-three and batch rules as paired GC.
    # This view never replaces canonical pins on the host.
    items = {n: dict(c, name=n, labels={"hermes.storage.preserve": str(c["preserve"]).lower()},
                     pid="", ipc="", links=[], volumes=[]) for n, c in rows.items()}
    pins = {}
    for prefix, name in zip(("relay", "sidecar"), h371.NAMES):
        for field in ("name", "id", "image"):
            pins[prefix + "_" + field] = items[name][field]
    refs = set(snapshot["protected"])
    refs.update(i for edges in snapshot["external"] for i in edges)
    for name, c in items.items():
        if name.startswith(RELAY + "-h454-") and c["image"][7:] in refs:
            refs.add(name)
        for target in c["attached"]:
            # The proxy's own namespace edge retires with its relay.
            if not (name.startswith(PROXY + "-h454-") and c["network"] == "container:" + target
                    and items.get(RELAY + name[len(PROXY):], {}).get("id") == target):
                refs.add(target)
    pairs, _ = gc.plan(items, pins, refs, OBSERVED)
    return {p["suffix"]: (p["relay"]["name"], p["proxy"]["name"]) for p in pairs}


def prepare(snapshot):
    """Canonical genesis bytes. Store separately by digest, never over v1."""
    rows = _baseline(snapshot)
    return encode(dict(schema="hermes.h371.history.v2", parent=h371.HISTORY,
                       snapshot=SNAPSHOT, activation=False, gc=False, inventory=rows,
                       archived={}, generation=0))


def _advance(snapshot, previous, proofs, reviewed):
    """Produce one bounded successor. reviewed is a separate trusted set of proof digests.

    A digest identifies an independently reviewed archive + restore receipt.
    No approval can be inferred from local test success or the receipt itself.
    """
    record = json.loads(previous)
    rows = record["inventory"]
    pairs = _eligible(snapshot, rows)
    h371.require(type(proofs) is dict and 0 < len(proofs) <= gc.MAX_BATCH, "INVALID_BATCH")
    h371.require(type(reviewed) is frozenset and reviewed, "REVIEW_REQUIRED")
    parent = h371.digest(previous)
    for suffix, proof in proofs.items():
        h371.require(suffix in pairs, "PROTECTED_PAIR")
        names = pairs[suffix]
        pair = {name: rows[name] for name in names}
        h371.require(type(proof) is dict and set(proof) == {"parent", "pair", "archive", "restore"}
                      and proof["parent"] == parent and proof["pair"] == fingerprint(pair)
                      and all(isinstance(proof[k], str) and gc.HEX.fullmatch(proof[k])
                              for k in ("archive", "restore"))
                      and proof["archive"] != proof["restore"]
                      and fingerprint(proof) in reviewed, "UNVERIFIED_ESCROW")
        record["archived"][suffix] = dict(rows=pair, proof=proof)
        for name in names:
            del rows[name]
    record.update(parent=parent, generation=record["generation"] + 1)
    return encode(record)


def verify(snapshot, chain, observed, *, reviewed, head):
    """Replay every generation against a separately pinned head and a fresh observation."""
    h371.require(type(chain) is tuple and 0 < len(chain) <= len(snapshot["items"]) + 1,
                  "INVALID_CHAIN")
    h371.require(all(type(entry) is bytes and len(entry) <= 131072 for entry in chain),
                  "INVALID_RECEIPT")
    h371.require(h371.digest(chain[-1]) == head, "HEAD_DRIFT")
    h371.require(chain[0] == prepare(snapshot), "PARENT_DRIFT")
    prior = json.loads(chain[0])
    for previous, successor in zip(chain, chain[1:]):
        doc = json.loads(successor)
        proofs = {k: v["proof"] for k, v in doc["archived"].items() if k not in prior["archived"]}
        expected = _advance(snapshot, previous, proofs, reviewed)
        h371.require(expected == successor, "SUCCESSOR_DRIFT")
        prior = doc
    expected_snapshot = dict(snapshot, items=prior["inventory"])
    h371.require(encode(observed) == encode(expected_snapshot), "INVENTORY_DRIFT")
    return head


def rotate(snapshot, chain, observed, proofs, *, reviewed, head):
    """Prepare a separate receipt. Never mutate the caller's snapshots or chain."""
    verify(snapshot, chain, observed, reviewed=reviewed, head=head)
    return _advance(snapshot, chain[-1], proofs, reviewed)


def publish_local(directory, snapshot, chain, observed, *, reviewed, head):
    """Append only a verified generation to a private, locked Linux lab directory."""
    verify(snapshot, chain, observed, reviewed=reviewed, head=head)
    journal = h371.PairJournal(directory, head)
    for entry in chain[:-1]:
        path = journal.path / ("h371-v2-" + h371.digest(entry) + ".json")
        h371.require(h371.private_record(path) == entry, "STORED_PARENT_DRIFT")
    journal._append("h371-v2-" + head + ".json", chain[-1])


def rehearse(snapshot):
    """Simulate all batches in memory. Never publish or return simulated proof bytes."""
    chain = (prepare(snapshot),)
    observed = json.loads(encode(snapshot))
    reviewed = frozenset()
    batches = []
    while pairs := _eligible(snapshot, observed["items"]):
        head = h371.digest(chain[-1])
        proofs = {
            key: dict(parent=head, pair=fingerprint({n: observed["items"][n] for n in names}),
                      archive=fingerprint(["LAB-ONLY-ARCHIVE", key]),
                      restore=fingerprint(["LAB-ONLY-RESTORE", key]))
            for key, names in pairs.items()
        }
        reviewed = reviewed.union(map(fingerprint, proofs.values()))
        successor = rotate(snapshot, chain, observed, proofs, reviewed=reviewed, head=head)
        chain += (successor,)
        for names in pairs.values():
            for name in names:
                del observed["items"][name]
        verify(snapshot, chain, observed, reviewed=reviewed, head=h371.digest(successor))
        batches.append(list(pairs))
    for previous, current in reversed(list(zip(chain, chain[1:]))):
        prior = json.loads(previous)
        for key, archived in json.loads(current)["archived"].items():
            if key not in prior["archived"]:
                observed["items"].update(archived["rows"])
        h371.require(observed["items"] == prior["inventory"], "ROLLBACK_DRIFT")
    h371.require(encode(observed) == encode(snapshot), "ROLLBACK_DRIFT")
    return dict(mode="SIMULATION_ONLY", parent=h371.HISTORY, snapshot=SNAPSHOT,
                genesis=h371.digest(chain[0]), batches=batches, restored=len(observed["items"]),
                external=len(snapshot["external"]), gc=False, activation=False)


if __name__ == "__main__":
    import sys

    raw = sys.stdin.buffer.read(131073)
    h371.require(len(raw) <= 131072 and h371.digest(raw) == SNAPSHOT, "UNREVIEWED_INVENTORY")
    print(json.dumps(rehearse(json.loads(raw)), sort_keys=True))
