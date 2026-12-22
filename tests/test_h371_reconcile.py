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
        with TemporaryDirectory() as root, patch.object(r.pair, "ROOT", Path(root)), \
                patch.object(r.host, "inspect", side_effect=live), patch.object(r.pair, "baseline"), \
                patch.object(r, "retire"), patch.object(r.pair, "history") as audit:
            r.restored(Mock(approval="a"*64), old)
            self.assertEqual(len(list(Path(root).glob("h371-restored-*"))), 1)
            self.assertEqual(audit.call_count, 2)
            audit.assert_called_with()

    @unittest.skipUnless(hasattr(__import__("os"), "O_TMPFILE"), "Linux")
    def test_interruption_before_publish(self):
        with TemporaryDirectory() as tmp:
            journal = r.pair.PairJournal(tmp, "1"*64)
            with patch("os.fsync", side_effect=OSError):
                with self.assertRaises(OSError):
                    journal._append("prepared", b"receipt")
            self.assertEqual(list(Path(tmp).iterdir()), [])
            journal._append("prepared", b"receipt")
            self.assertEqual((Path(tmp)/"prepared").read_bytes(), b"receipt")

    def test_history_restart(self):
        import json
        p = r.pair
        names = p.NAMES
        live = {n: [n, "img", "running", "net", "unless-stopped", "old"] for n in names}
        inventory = dict(live)
        inventory[names[0]+"-h454-prev"] = ["r", "img", "exited", "net", "no", "old"]
        inventory[names[1]+"-h454-prev"] = ["p", "img", "exited", "container:r", "no", "old"]
        record = dict(schema="hermes.h371.history.v1", capacity=32, activation=False, gc=False,
                      markers={"capacity-1031-cutover.pending": {"sha256": p.digest(b"marker")}},
                      legacy={}, readonly_mounts={}, live=live, inventory=inventory, rollback="prev")
        raw = json.dumps(record).encode()
        files = {"h371-reconciled-"+p.digest(raw)+".json": raw, "capacity-1031-cutover.pending": b"marker"}
        for n in names:
            live[n][-1] = "new"
        def output(args, **kw):
            if args[1] == "ps":
                return "\n".join(inventory)
            return "\n".join(json.dumps(["/"+n, *v]) for n, v in inventory.items())
        with TemporaryDirectory() as tmp, patch.object(p, "ROOT", Path(tmp)), \
                patch.object(p, "HISTORY", p.digest(raw)), patch.object(p, "private_record", side_effect=lambda f: files[f.name]), \
                patch.object(p.subprocess, "check_output", side_effect=output), \
                patch.object(Path, "lstat", return_value=Mock(st_uid=0, st_mode=0o40700)):
            p.history(restoring=["new", "new"])
            with self.assertRaises(KeyError):
                p.history()
            data = json.dumps([p.HISTORY, p.PAIR, ["new", "new"]]).encode()
            files["h371-restored-"+p.digest(data)] = data
            p.history()
            live[names[0]][1] = "wrong"
            with self.assertRaisesRegex(ValueError, "CHECKPOINT_DRIFT"):
                p.history()
