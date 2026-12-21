"""Check the production proxy baseline before the SCM overlay."""
from pathlib import Path
import unittest

from scripts import h371_scm_proxy_candidate as candidate
from scripts import h454_wss_capacity_patch as capacity
from scripts import h454_wss_personal_status_patch as personal


class ProxyCapacity(unittest.TestCase):
    def test_preserve_live_personal_capacity(self):
        raw = (Path(__file__).resolve().parents[1] /
               "scripts/h454_wss_relay_proxy.mjs").read_bytes().replace(b"\r\n", b"\n")
        existing = capacity.patch(personal.patch(raw))
        result = candidate.build(raw)
        self.assertEqual(existing.count(capacity.AFTER), 1)
        self.assertEqual(result.count(capacity.AFTER), 1)
        self.assertNotIn(capacity.BEFORE, result)
        self.assertIn(b"registerSCM: 'local-once'", result)
        self.assertIn(b"win-native|win-scm|win-personal", result)
        with self.assertRaises(ValueError):
            candidate.build(raw + b"\n")
