import os
import json
import unittest
from unittest.mock import patch
from scripts.h371_mcp_bridge import Samples


@unittest.skipUnless(os.name == "posix", "Linux pipe")
class Bridge(unittest.TestCase):
    def setUp(self):
        self.r, self.w = os.pipe()
        self.req, self.out = os.pipe()
        for fd in (self.r, self.w, self.req, self.out):
            self.addCleanup(os.close, fd)
        self.read = Samples(self.r, self.out, 0.1)

    def test_timeout(self):
        with self.assertRaises(TimeoutError):
            self.read()

    def test_sample(self):
        data = {"nonce": "fresh", "devices": []}
        with patch("secrets.token_hex", side_effect=["fresh", "another"]):
            for _ in range(2):
                os.write(self.w, (json.dumps(data)+"\n").encode())
                if _ == 0:
                    self.assertEqual(self.read(), {"devices": []})
                else:
                    with self.assertRaisesRegex(ValueError, "STALE_SAMPLE"):
                        self.read()
