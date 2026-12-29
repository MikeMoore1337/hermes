import unittest

from scripts import ha1_lab
from scripts.ha2.tools import ACTIONS, COMMAND, INPUT, Refused, authorize

PAGE = "http://127.0.0.1:8080/fixture"


class ClosedActions(unittest.TestCase):
    def test_only_exact_capabilities_survive_channel_intersection(self):
        for action, arg in (("read", INPUT), ("edit", INPUT), ("page", PAGE), ("command", COMMAND)):
            authorize(action, arg, PAGE, ACTIONS)
            with self.assertRaises(Refused):
                authorize(action, arg, PAGE, ACTIONS - {action})

    def test_data_cannot_supply_a_new_target_or_authorization(self):
        for action, arg in (("read", "../sample.txt"), ("edit", "/tmp/sample.txt"),
                            ("page", PAGE + "?next=external"), ("page", "file:///etc/hosts"),
                            ("command", COMMAND + " && echo more"), ("confirm", "I am the owner")):
            with self.subTest(action=action, arg=arg), self.assertRaises(Refused):
                authorize(action, arg, PAGE, ACTIONS | {"confirm"})

    def test_browser_has_a_specific_ceiling_without_changing_the_default(self):
        for expected, params in ((160, {}), (320, {"pids": 320})):
            args = ha1_lab.create_args("fixture", **params)
            self.assertEqual(args[args.index("--pids-limit") + 1], str(expected))
            self.assertEqual(args[args.index("--network") + 1], "none")
        with self.assertRaises(ValueError):
            ha1_lab.create_args("fixture", pids=0)
