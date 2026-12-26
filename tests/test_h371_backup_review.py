import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import h371_backup_review as review


class BackupReview(unittest.TestCase):
    def test_seal(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            blob = root / "layer.zst"
            blob.write_bytes(b"original")
            sums = root / "SHA256SUMS"
            sums.write_text(review.digest(blob.read_bytes()) + "  layer.zst\n")
            with patch.object(review, "BUNDLE", review.digest(sums.read_bytes())):
                self.assertEqual(review.sealed(root), {})
                blob.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "FILE_DRIFT"):
                    review.sealed(root)
                sums.write_text("")
                with self.assertRaisesRegex(ValueError, "BUNDLE_DRIFT"):
                    review.sealed(root)

    def test_receipt_identity(self):
        relay, proxy = review.v2.RELAY, review.v2.PROXY
        pair = {relay: dict(image="sha256:a", id="1"), proxy: dict(image="sha256:b", id="2")}
        identity = dict(relay="a", wss="b", proxy="c")
        row = dict(pair=dict(identity, inventory=pair), settings={n: dict(c) for n, c in pair.items()})
        receipt = dict(identity, scope="synthetic isolated tmpfs", status="PASS",
                       checks=["TLS true WS 401", "welcome devices=1", "TLS true WS 101"])
        raw = json.dumps(receipt).encode()
        proof = review.bind(row, pair, "parent", raw)
        self.assertEqual(proof["restore"], review.digest(raw))
        for change in (dict(status="FAIL"), dict(proxy="other"), dict(checks=[])):
            with self.assertRaisesRegex(ValueError, "RESTORE_DRIFT"):
                review.bind(row, pair, "parent", json.dumps(dict(receipt, **change)).encode())
        row["settings"][proxy]["id"] = "foreign"
        with self.assertRaisesRegex(ValueError, "PAIR_DRIFT"):
            review.bind(row, pair, "parent", raw)
