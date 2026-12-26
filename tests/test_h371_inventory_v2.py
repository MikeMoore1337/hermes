"""Synthetic inventory only. No host files, Docker access or real identities."""
import copy
import json
from unittest import TestCase
from unittest.mock import patch

from scripts import h371_inventory_v2 as v
from scripts import h371_pair_upgrade as h371
from tests.test_h454_paired_rollback_gc import container


class InventoryTransitionTests(TestCase):
    def setUp(self):
        relay, proxy = h371.NAMES
        rows = {}

        def add(name, index, parent=None, running=False):
            network = "container:" + parent["id"] if parent else "bridge"
            obj = container(name, index, running=running, network=network)
            rows[name] = obj
            return obj

        old = add(relay, 1, running=True)
        add(proxy, 2, old, True)
        for i in range(28):
            suffix = f"-h454-personal-test-{i:02}-rollback"
            a = add(relay + suffix, 10 + i)
            b = add(proxy + suffix, 50 + i, a)
            a["finished"] = b["finished"] = f"2026-11-{28-i:02}T00:00:00+00:00"
        for i in range(12):
            add(proxy + "-legacy-" + str(i), 100 + i)
        rows[proxy + "-legacy-0"]["network"] = "container:" + rows[
            relay + "-h454-personal-test-25-rollback"]["id"]
        before = {n: [c[k] for k in v.FIELDS] for n, c in rows.items()}
        for name in h371.NAMES:
            obj = rows.pop(name)
            obj.update(name=name + "-h371-rollback", running=False, status="exited")
            rows[obj["name"]] = obj
        current = add(relay, 200, running=True)
        live = add(proxy, 201, current, True)
        spare = add(proxy + "-rollback-ff726178", 202, current)
        add("h371-retained-one", 203)
        add("h371-retained-two", 204)
        for i in range(7):
            add("outside-" + str(i), 300 + i)
        anchors = dict(committed=[current["id"], live["id"]], relay=[current["id"]],
                       proxy=[spare["id"]], prepared=[current["id"], spare["id"], live["id"]])
        self.parent = v.encode(dict(inventory=before, markers={}, legacy={}))
        self.enterContext(patch.object(h371, "HISTORY", h371.digest(self.parent)))
        self.args = (self.parent, rows, anchors, {relay + "-h454-personal-test-26-rollback"})
        self.snapshot = v.project(*self.args, markers={}, legacy={})
        self.enterContext(patch.object(v, "SNAPSHOT", v.fingerprint(self.snapshot)))
        self.first = v.prepare(self.snapshot)
        self.head = h371.digest(self.first)
        self.pairs = v._eligible(self.snapshot, self.snapshot["items"])
        self.key = next(iter(self.pairs))
        pair = {n: self.snapshot["items"][n] for n in self.pairs[self.key]}
        self.proof = dict(parent=self.head, pair=v.fingerprint(pair),
                          archive="a" * 64, restore="b" * 64)
        self.reviewed = frozenset([v.fingerprint(self.proof)])

    def step(self, proof, reviewed, key=None):
        return v.rotate(self.snapshot, (self.first,), self.snapshot,
                        {key or self.key: proof}, reviewed=reviewed, head=self.head)

    def test_production_receipt_replay_rejects_rebinding(self):
        from scripts.h371_rotation import proposal
        successor = self.step(self.proof, self.reviewed)
        group = dict(parent=self.head, head=h371.digest(successor),
                     entries={self.key: dict(proof=self.proof)})
        report = dict(groups=[group])
        self.assertEqual(proposal(self.snapshot, report, 0), (self.first, successor))
        self.proof["restore"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "HEAD_DRIFT"):
            proposal(self.snapshot, report, 0)

    def test_complete_replay_and_reverse_preserve_inputs(self):
        original = v.encode(self.snapshot)
        result = v.rehearse(self.snapshot)
        self.assertEqual([len(b) for b in result["batches"]], [12, 11])
        self.assertEqual((len(self.snapshot["before"]), result["restored"], result["external"]),
                         (70, 75, 7))
        self.assertEqual(v.encode(self.snapshot), original)
        self.assertEqual(v.prepare(self.snapshot), self.first)
        self.assertFalse(result["gc"] or result["activation"])
        self.assertEqual({key for batch in result["batches"] for key in batch},
                         {f"personal-test-{i:02}-rollback" for i in [*range(3, 25), 27]})

    def test_old_receipt_and_host_guards_must_match(self):
        for parent, markers, legacy in ((self.parent + b" ", {}, {}),
                                         (self.parent, {"extra": "marker"}, {}),
                                         (self.parent, {}, {"pins": "other"})):
            with self.assertRaises(ValueError):
                v.project(parent, *self.args[1:], markers=markers, legacy=legacy)

    def test_missing_approval_and_wrong_escrow_are_blocked(self):
        with self.assertRaisesRegex(ValueError, "REVIEW_REQUIRED"):
            self.step(self.proof, frozenset())
        for field in ("parent", "pair", "archive", "restore"):
            altered = dict(self.proof, **{field: "c" * 64})
            with self.assertRaisesRegex(ValueError, "UNVERIFIED_ESCROW"):
                self.step(altered, self.reviewed)
        with self.assertRaisesRegex(ValueError, "PROTECTED_PAIR"):
            self.step(self.proof, self.reviewed, "personal-test-25-rollback")

    def test_over_limit_never_returns_partial_receipt(self):
        with self.assertRaisesRegex(ValueError, "INVALID_BATCH"):
            v.rotate(self.snapshot, (self.first,), self.snapshot,
                     {str(i): self.proof for i in range(13)}, reviewed=self.reviewed, head=self.head)

    def test_partial_removal_extra_container_and_external_dependency_are_blocked(self):
        second = self.step(self.proof, self.reviewed)
        chain = (self.first, second)
        observed = copy.deepcopy(self.snapshot)
        a, b = self.pairs[self.key]
        del observed["items"][b]

        def verify():
            return v.verify(self.snapshot, chain, observed, reviewed=self.reviewed,
                            head=h371.digest(second))

        with self.assertRaisesRegex(ValueError, "INVENTORY_DRIFT"):
            verify()
        del observed["items"][a]
        self.assertEqual(verify(), h371.digest(second))
        observed["items"]["new"] = {}
        with self.assertRaisesRegex(ValueError, "INVENTORY_DRIFT"):
            verify()
        del observed["items"]["new"]
        observed["external"][0].append(self.snapshot["items"][a]["id"])
        with self.assertRaisesRegex(ValueError, "INVENTORY_DRIFT"):
            verify()

    def test_forgery_truncation_and_replay_are_blocked(self):
        second = self.step(self.proof, self.reviewed)
        doc = json.loads(second)
        doc["gc"] = True
        forged = v.encode(doc)
        for chain, head in (((self.first,), second), ((self.first, forged), forged),
                            ((self.first, second, second), second), ((second,), second)):
            with self.assertRaises(ValueError):
                v.verify(self.snapshot, chain, self.snapshot, reviewed=self.reviewed,
                         head=h371.digest(head))

    def test_anchor_drift_is_blocked_even_on_new_projection(self):
        altered = copy.deepcopy(self.snapshot)
        altered["anchors"]["committed"].reverse()
        with self.assertRaisesRegex(ValueError, "UNREVIEWED_INVENTORY"):
            v.prepare(altered)
        with patch.object(v, "SNAPSHOT", v.fingerprint(altered)):
            with self.assertRaisesRegex(ValueError, "REARM_DRIFT"):
                v.prepare(altered)
