"""Read-only replay of one sealed lab bundle. Never grants production authority."""
import hashlib
import json
import sys
from pathlib import Path

from scripts import h371_inventory_v2 as v2
from scripts.h371_pair_upgrade import digest, require

BUNDLE = "225c39b6a25ab25d297f95eaaee23d08bde91b7bdf1c9ca643c9e1c80bb116d8"
# Independently computed from the lab genesis and sealed receipts, cumulative.
LAB_SETS = (
    "d5e54f743cfe2570c694dc855511e4154932925491a5b6ce24f2ea805dffb668",
    "3decc172e171b03735f99e7588aa5839cd973747926840f332152c6ec9b65b71",
)


def sealed(root):
    sums = (root / "SHA256SUMS").read_bytes()
    require(digest(sums) == BUNDLE, "BUNDLE_DRIFT")
    records = {}
    for line in sums.decode().splitlines():
        expected, name = line.split("  ", 1)
        path = root / name
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root.resolve()),
                "MISSING_FILE")
        with path.open("rb") as stream:
            if name.endswith(".json"):
                raw = stream.read()
                actual = digest(raw)
                records[name] = raw
            else:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == expected, "FILE_DRIFT")
    return records


def bind(row, pair, parent, receipt):
    meta = row["pair"]
    require(set(meta["inventory"]) == set(row["settings"]) == set(pair), "PAIR_NAMES")
    for name, item in pair.items():
        role = "relay" if name.startswith(v2.RELAY) else "wss"
        require(item["image"] == "sha256:" + meta[role]
                and row["settings"][name]["id"] == item["id"]
                and all(meta["inventory"][name][k] == val for k, val in item.items()), "PAIR_DRIFT")
    require(json.loads(receipt) == dict(relay=meta["relay"], wss=meta["wss"], proxy=meta["proxy"],
            scope="synthetic isolated tmpfs", status="PASS",
            checks=["TLS true WS 401", "welcome devices=1", "TLS true WS 101"]), "RESTORE_DRIFT")
    return dict(parent=parent, pair=v2.fingerprint(pair), restore=digest(receipt),
                archive=v2.fingerprint(dict(bundle=BUNDLE, record=row)))


def replay(snapshot, root, observation):
    chain = (v2.prepare(snapshot),)
    require("digest " + v2.SNAPSHOT in observation["checks"].splitlines(), "HOST_DRIFT")
    files = sealed(root)
    manifest = json.loads(files["manifest.json"])
    sizes = json.loads(files["disk.json"])["images"]
    require(sizes == observation["images"], "SIZE_DRIFT")
    rows = snapshot["items"]
    candidates = {}
    while True:
        batch = v2._eligible(snapshot, rows)
        if not batch:
            break
        candidates.update(batch)
        removed = {name for names in batch.values() for name in names}
        rows = {n: c for n, c in rows.items() if n not in removed}
    require(set(candidates) == set(manifest) and len(candidates) == 23, "COVERAGE")
    # Three tiny deltas stay. Limit scope to sixteen large relay images.
    selected = list(candidates)[3:19]
    groups, hashes = [], set()
    observed = snapshot
    for keys, pin in zip((selected[:9], selected[9:]), LAB_SETS, strict=True):
        parent = digest(chain[-1])
        proofs, entries = {}, {}
        for key in keys:
            pair = {n: observed["items"][n] for n in candidates[key]}
            row = manifest[key]
            image = row["pair"]["relay"]
            proof = bind(row, pair, parent, files[image[:12] + ".test.json"])
            size, shared, count = sizes[image]
            require(count == 1 and 0 <= shared < size, "IMAGE_USAGE")
            proofs[key] = proof
            hashes.add(v2.fingerprint(proof))
            entries[key] = dict(proof=proof, relay_image=image, unique_bytes=size-shared,
                                containers={n: c["id"] for n, c in pair.items()})
        require(v2.fingerprint(sorted(hashes)) == pin, "LAB_PROOF_DRIFT")
        successor = v2.rotate(snapshot, chain, observed, proofs, reviewed=frozenset(hashes), head=parent)
        chain += (successor,)
        observed = dict(snapshot, items=json.loads(successor)["inventory"])
        head = v2.verify(snapshot, chain, observed, reviewed=frozenset(hashes), head=digest(successor))
        groups.append(dict(parent=parent, head=head, entries=entries,
                           unique_bytes=sum(e["unique_bytes"] for e in entries.values())))
    return dict(bundle=BUNDLE, observation=v2.fingerprint(observation), groups=groups,
                production_authorized=False, activation=False, gc=False, scope="offline replay")


if __name__ == "__main__":
    inventory, bundle, host = map(Path, sys.argv[1:])
    print(v2.encode(replay(json.loads(inventory.read_bytes()), bundle,
                           json.loads(host.read_bytes()))).decode())
