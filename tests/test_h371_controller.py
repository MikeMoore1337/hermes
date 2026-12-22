import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from scripts.h371_controller import Controller
from scripts.h371_mcp_bridge import Samples


@unittest.skipUnless(os.name == "posix", "Linux")
class Recovery(unittest.TestCase):
    def test_pipe_full(self):
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        os.set_blocking(w, False)
        with self.assertRaises(BlockingIOError):
            while True:
                os.write(w, bytes(4096))
        with self.assertRaises(TimeoutError):
            Samples(r, w, 0.01)()

    def test_resume_without_live_reader(self):
        with TemporaryDirectory() as root:
            c = Controller(-1, -1, Path(root), "a"*64)
            old, new, sessions = ("b"*64, "c"*64), ("d"*64, "e"*64), ("f"*64,)
            c.record_clients(sessions)
            for name, value in zip(("relay", "proxy"), new):
                c.stage._append(name, value.encode())
            c.journal.checkpoint(old, new, sessions)
            fresh = Controller(-1, -1, Path(root), "a"*64)
            with patch.object(fresh, "recover") as recover:
                fresh.resume_rollback()
                recover.assert_called_once_with(old, new, sessions)
            (Path(root)/"relay").write_text("1"*64)
            with self.assertRaisesRegex(ValueError, "STAGING_MISMATCH"):
                fresh.resume_rollback()
