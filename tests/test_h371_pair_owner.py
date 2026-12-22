import unittest
from unittest.mock import Mock
from scripts import h371_pair_owner as owner


class PairTests(unittest.TestCase):
    def test_equal_counts(self):
        rows = [dict(deviceId=str(i), online=True, paused=False) for i in range(8)]
        baseline = owner.fingerprints(rows)
        self.assertEqual(baseline, owner.fingerprints(rows[::-1]))
        with self.assertRaises(ValueError):
            owner.fingerprints(rows + rows[:1])
        rows[-1]["deviceId"] = "replacement"
        self.assertNotEqual(baseline, owner.fingerprints(rows))

    def test_create_without_start(self):
        labels = {"com.hermes.h454.request": "b"*64, "com.hermes.h454.role": "wss-proxy"}
        proxy = owner.proxy_args("a"*64, labels)
        legacy = Mock()
        legacy.run_args.return_value = ["run", "-d", "--name", owner.pair.NAMES[0],
                                        "--restart", "no", owner.host.IMAGE]
        relay = owner.relay_args(legacy)
        for args in (relay, proxy):
            self.assertEqual(args[:2], ["create", "--pull=never"])
            self.assertIn("unless-stopped", args)
        self.assertIn("container:" + "a"*64, proxy)
        self.assertEqual(proxy.count("--mount"), 4)
        self.assertIn("BRC_WORKSPACE_REGISTRY=/run/h454/workspace-registry.json", relay)
