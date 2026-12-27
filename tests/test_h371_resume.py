import json
import unittest
from unittest.mock import patch
from scripts import h371_rotation as r


class Recovery(unittest.TestCase):
    def test_bad_evidence(self):
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_DRIFT"):
            r.checkpoint({}, {}, b"bad", b"bad")

    def test_pair_boundary(self):
        image = "sha256:" + "a" * 64
        other = "sha256:" + "b" * 64
        marker = json.dumps(dict(identity=["pair", "a", "b", image, other])).encode()
        entries = {str(n): {} for n in range(8)}
        entries["pair"] = dict(containers={"x": "a", "y": "b"}, relay_image=image[7:])
        rows = {"x": dict(id="a"), "y": dict(id="b"), "z": dict(id="z")}
        with patch.object(r.history, "digest", side_effect=lambda x: r.FENCE_SHA if x == marker else r.PREPARED_SHA), patch.object(r.gc, "docker") as docker:
            docker.return_value = other
            self.assertEqual(r.checkpoint(rows, entries, marker, b"old"), ({"z": rows["z"]}, "pair"))
            self.assertEqual(len(rows), 3)
            for value in ("", "bad", image):
                docker.return_value = value
                with self.assertRaisesRegex(ValueError, "CHECKPOINT_IMAGE"):
                    r.checkpoint(rows, entries, marker, b"old")
            rows["x"]["id"] = "changed"
            with self.assertRaisesRegex(ValueError, "CHECKPOINT_PAIR"):
                r.checkpoint(rows, entries, marker, b"old")
