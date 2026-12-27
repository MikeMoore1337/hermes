import unittest
from unittest.mock import patch
from scripts import h371_rotation as r


class SecondWindow(unittest.TestCase):
    def test_scope(self):
        group = dict(head=r.SECOND_HEAD, entries=list(range(7)))
        owner = dict(separate_window=True, previous_commit=r.FIRST_COMMIT)
        self.assertTrue(r.second_window(owner, 1, group))
        for o, i, g in ((owner, 0, group), (dict(owner, previous_commit="x"), 1, group),
                        (owner, 1, dict(group, entries=[])), (owner, 1, dict(group, head="x")),
                        (dict(owner, separate_window=1), 1, group)):
            with self.assertRaises(ValueError):
                r.second_window(o, i, g)

    def test_prior_receipt_immutable(self):
        first = dict(parent="a", head="b")
        old = dict(first, start=1, release="old", generation=1, live="same")
        successor = b'{"ok":1}'
        commit = r.commitment(old, successor)
        pin = r.history.digest(commit)
        owner = dict(old, generation=2, release="new", start=4000,
                     previous_commit=pin, separate_window=True)
        files = {"resumed-1": r.v2.encode(old), "prepared-1": b"original",
                 "committed-1": commit, r.OWNER.name: r.v2.encode(old)}
        with (patch.object(r, "present", return_value=True),
              patch.object(r, "FIRST_COMMIT", pin),
              patch.object(r, "PREPARED_SHA", r.history.digest(b"original")),
              patch.object(r.history, "private_record", side_effect=lambda p: files[p.name])):
            r.verify_previous(owner, first, successor)
            for change in (dict(start=3600), dict(live="different"), dict(previous_commit="bad")):
                with self.assertRaises(ValueError):
                    r.verify_previous(dict(owner, **change), first, successor)
            for key in files:
                with patch.dict(files, {key: b"{}"}), self.assertRaises((ValueError, KeyError)):
                    r.verify_previous(owner, first, successor)
