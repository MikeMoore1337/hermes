"""Artificial journal writers and in-memory PairContainers. No real device or daemon."""
import json
import os
from pathlib import Path
import sys
from unittest.mock import patch

from scripts import pair_journal as j
from scripts import h297_staged_window as staged
from scripts import h297_observer_rollout as observer
from scripts import h853_recovery_window as reuse

NOW = 1_798_500_000
ROOT = Path(__file__).resolve().parents[1]
OLD = ["a"*64, "b"*64]
NEW = ["c"*64, "d"*64]
CLIENTS = [f"{i:064x}" for i in range(1, 10)]
RELEASE = "f"*40
PRIOR = dict(approval="6"*64, backup="relay-first.sqlite3", backup_sha="5"*64)
CURRENT = dict(backup="relay-second.sqlite3", backup_sha="9"*64)


def fixture(kind, *, at=NOW):
    """Make records using the historical encoders, separately from the reader."""
    frames = {}
    tx = {j.V1: "h371", j.REUSE: "h853", j.STAGED: "h297", j.OBSERVER: "h297"}[kind]
    old, candidate = {
        j.V1: (j.pair.IMAGES[0], reuse.host.IMAGE),
        j.REUSE: (reuse.host.IMAGE, reuse.plan.MANIFEST),
        j.STAGED: (reuse.plan.MANIFEST, observer.MANIFEST),
        j.OBSERVER: (reuse.plan.MANIFEST, observer.CONFIG),
    }[kind]
    images = [old, j.pair.IMAGES[1], candidate, j.pair.IMAGES[1]]
    ref = dict(kind=kind, old=OLD.copy(), new=NEW.copy(), release=RELEASE,
               clients=CLIENTS.copy(), start_utc=at-10, images=images)
    base = dict(old=OLD.copy(), new=NEW.copy(), clients=CLIENTS.copy(), image=images[2])
    if kind == j.V1:
        ref.update(approval="3"*64, transaction="4"*64, expires_utc=at+300)
        label = ref["transaction"]
        frames["prepared"] = j.pair.PairJournal(".", ref["approval"]).receipt(OLD, NEW, CLIENTS)
    else:
        ref["snapshot"] = CURRENT.copy()
        doc = dict(release=RELEASE, start_utc=at-10, runtime=images[2], security_qa_approved=True)
        if kind == j.OBSERVER:
            doc.update(scope="h297-observer-only", authorize_switch_and_rollback=True,
                       source=observer.SOURCE, config=observer.CONFIG, archive=observer.ARCHIVE,
                       predecessor=observer.COMMITTED, inventory=observer.INVENTORY, baseline=observer.RUNTIME,
                       wss=observer.plan.PROXY_SHA, reconnect_seconds=observer.previous.SETTLE,
                       report=observer.REPORT, ledger=observer.LEDGER, accepted_residual_cves=list(observer.RISK))
            ref["decision"] = doc
            label = j.fingerprint(doc)
            base.update(approval=label, **CURRENT)
            frames.update(intent=j.encode({k: v for k, v in base.items() if k != "new"}),
                          relay=NEW[0].encode(), proxy=NEW[1].encode())
        else:
            ref["prior"] = PRIOR.copy()
            base.update(PRIOR)
            label = PRIOR["approval"]
            if kind == j.STAGED:
                intent = {k: v for k, v in base.items() if k != "new"}
                with patch.object(staged, "INTENT", j.fingerprint(intent)):
                    doc = staged.document(RELEASE, base, at-10)
                frames["decision"] = j.encode(doc)
            else:
                doc.update(scope="h853-reuse-restored-pair-no-enrollment", authorize_reuse_and_rollback=True,
                           first_receipt=j.fingerprint(base), first_decision=PRIOR["approval"],
                           inventory=reuse.AFTER, baseline=reuse.RUNTIME, wss=reuse.plan.PROXY_SHA,
                           reconnect_seconds=reuse.SETTLE, triage=reuse.tx.TRIAGE,
                           accepted_residual_cves=list(reuse.tx.RISK))
                ref["decision"] = doc
            base.update(window=j.fingerprint(doc), **CURRENT)
        ref["approval"] = j.fingerprint(doc)
        frames["prepared"] = j.encode(base)
    objects = []
    for i, ident in enumerate(OLD + NEW):
        name = "/" + j.pair.NAMES[i % 2]
        state = "running"
        if i >= 2:
            name += "-" + tx + "-staged"
            state = "exited" if kind == j.REUSE else "created"
        objects.append(dict(id=ident, name=name, state=state, paused=False, image=images[i],
                            parent=(OLD + NEW)[i-1] if i % 2 else None,
                            label=label if i >= 2 else None))
    observed = dict(kind=kind, approval=ref["approval"], binding=j.fingerprint(ref),
                    release=RELEASE, observed_at=at, objects=objects, clients=CLIENTS.copy(),
                    authority_verified=True, policy_verified=True, independent_return=True,
                    healthy=True, backup_verified=True, free_bytes=6 << 30)
    return dict(schema="hermes-pair-copy-v1", reference=ref, observation=observed), frames


def write(folder, frames):
    folder.mkdir(mode=0o700, exist_ok=True)
    for name, value in frames.items():
        path = folder / name
        with path.open("xb") as stream:
            stream.write(value)
        path.chmod(0o600)


def finish(folder, kind, result):
    if kind == j.V1:
        os.link(folder / "prepared", folder / result)
    else:
        write(folder, {result: (folder / "prepared").read_bytes()})


def simulate(evidence, undo, events, stop=None):
    """Call the actual ID-based state machine, substituting only inspect and Docker."""
    rows = {r["id"]: r for r in evidence["observation"]["objects"]}

    def inspect(ident):
        obj = rows[ident]
        return dict(Id=ident, Name=obj["name"], State=dict(Status=obj["state"], Paused=obj["paused"]))

    def action(verb, *args):
        ident = args[0] if verb == "rename" else args[-1]
        if verb == "rename":
            target = "/" + args[1]
            assert target not in {r["name"] for r in rows.values()}
            rows[ident]["name"] = target
        else:
            rows[ident]["state"] = {"start": "running", "stop": "exited"}[verb]
        events.append([verb, ident])
        if stop == len(events):
            # Persist just the simulated observation on the test pipe. No finally/recovery.
            print(json.dumps([evidence, events]), flush=True)
            os._exit(73)

    kind = evidence["reference"]["kind"]
    tx = {j.V1: "h371", j.REUSE: "h853", j.STAGED: "h297", j.OBSERVER: "h297"}[kind]
    actions = j.pair.PairContainers(action, inspect, OLD, NEW, transaction=tx)
    for ident in reversed(NEW if undo else OLD):
        (actions.unstage if undo else actions.park)(ident)
    for ident in OLD if undo else NEW:
        (actions.restore if undo else actions.activate)(ident)


if __name__ == "__main__":
    data, undo, step = json.load(sys.stdin)
    if undo == "publish":
        kind = data["reference"]["kind"]
        frames = fixture(kind)[1]
        directory = Path("copy")
        write(directory, dict(list(frames.items())[:step]))
        if step > len(frames):
            finish(directory, kind, "committed")
        os._exit(73)
    simulate(data, undo, [], stop=step)
    raise AssertionError("test crash point not reached")
