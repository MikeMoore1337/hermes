from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch, Mock
from scripts import h371_reconcile as r


class Recovery(unittest.TestCase):
    def test_partial_and_repeat(self):
        with TemporaryDirectory() as tmp:
            stage = Mock(path=Path(tmp))
            identity = "1" * 64
            tx = "2" * 64
            (stage.path / "transaction-id").write_text(tx)
            (stage.path / "relay-intent").write_text(r.host.IMAGE)
            obj = dict(Id=identity, Image=r.host.IMAGE, Name="/hermes-brc-relay-h371-staged",
                       Config={"Labels": {r.LABEL: tx}}, State={"Status": "created"})
            def docker(action, *args):
                if action == "ps":
                    return identity.encode()
                self.assertEqual((action, args[0]), ("rename", identity))
                obj["Name"] = "/" + args[1]
            with patch.object(r.host, "inspect", return_value=obj), patch.object(
                    r.host, "docker", side_effect=docker), patch.object(r.pair, "private_record", Path.read_bytes):
                r.retire(stage, True)
                r.retire(stage, True)
                self.assertEqual(obj["Name"], "/h371-retained-" + identity)
                obj["State"]["Status"] = "running"
                with self.assertRaises(ValueError):
                    r.retire(stage, True)

    def test_restoration_audited_twice(self):
        old = ("a", "b")
        live = [dict(Id=i, State={"FinishedAt": "time"}) for i in old]
        with patch.object(r.host, "inspect", side_effect=live), patch.object(r.pair, "baseline"), \
                patch.object(r, "retire"), patch.object(r.pair, "PairJournal"), patch.object(r.pair, "history") as audit:
            r.restored(Mock(), old)
            self.assertEqual(audit.call_count, 2)
            audit.assert_called_with()
