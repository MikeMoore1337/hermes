"""HA-1 launcher failure paths, without Docker or external processes."""

import json
import subprocess
import unittest
from unittest.mock import patch

from scripts import ha1_lab as lab


class LauncherTest(unittest.TestCase):
    @patch.object(lab, "local_engine")
    @patch.object(lab, "exercise", return_value={})
    @patch.object(lab, "checkout", side_effect=[("a" * 40, False), ("b" * 40, False)])
    def test_revision_change_cannot_relabel_a_run(self, *_):
        with patch("sys.argv", ["ha1_lab", "run"]), self.assertRaisesRegex(ValueError, "checkout changed"):
            lab.main()

    def setUp(self):
        self.cid = "a" * 64
        self.image = {"Id": lab.pin.IMAGE.split("@")[1], "RepoDigests": [lab.pin.IMAGE],
                      "Os": "linux", "Architecture": "amd64", "Size": 10}
        self.config = {"User": "10000:10000", "Entrypoint": [lab.PYTHON], "Cmd": ["-I", "-B", "-"],
                       "Image": lab.pin.IMAGE, "Labels": {lab.LABEL: "owned"}, "Env": []}
        self.host = {"Privileged": False, "ReadonlyRootfs": True, "CapAdd": None, "CapDrop": ["ALL"],
                     "SecurityOpt": ["no-new-privileges"], "Binds": None, "Devices": [],
                     "Tmpfs": {"/tmp": "", "/opt/data": ""}, "NetworkMode": "none",
                     "PortBindings": {}, "PublishAllPorts": False, "Memory": lab.LIMIT,
                     "MemorySwap": lab.LIMIT, "NanoCpus": 2_000_000_000, "PidsLimit": 160}
        self.created = {"Config": self.config, "HostConfig": self.host, "Image": self.image["Id"],
                        "State": {"Status": "created"}, "Mounts": []}

    def test_isolated_creation_and_inspection(self):
        args = lab.create_args("owned")
        self.assertIn("--pull=never", args)
        self.assertEqual(args[args.index("--network") + 1], "none")
        self.assertEqual(args[-4:], [lab.pin.IMAGE, "-I", "-B", "-"])
        self.assertFalse({"--mount", "-v", "--publish", "-p", "--privileged"}.intersection(args))
        lab.check_created(self.created, self.image["Id"], "owned")
        for changed in ({"NetworkMode": "bridge"}, {"Memory": 0}, {"PidsLimit": 0}, {"Privileged": True},
                        {"Binds": ["/work:/data"]}, {"PublishAllPorts": True}, {"CapAdd": ["SYS_ADMIN"]}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                lab.check_created(self.created | {"HostConfig": self.host | changed}, self.image["Id"], "owned")
        self.config["Env"] = ["https_proxy=unexpected"]
        with self.assertRaisesRegex(ValueError, "proxy"):
            lab.check_created(self.created, self.image["Id"], "owned")

    @patch.object(lab.secrets, "token_hex", return_value="owned")
    def test_verification_failure_never_starts_and_run_interruptions_clean_by_id(self, _):
        for fault in (ValueError("stamp"), subprocess.TimeoutExpired("docker", 1), KeyboardInterrupt()):
            with self.subTest(fault=type(fault)), patch.object(lab, "docker") as docker, \
                    patch.object(lab.pin, "verify_files") as verify:
                responses = [json.dumps([self.image]), self.cid.encode(), json.dumps([self.created])]
                if isinstance(fault, ValueError):
                    verify.side_effect = fault
                else:
                    responses.append(fault)
                docker.side_effect = responses + [self.cid.encode(), b"", b""]
                with self.assertRaises(type(fault)):
                    lab.exercise(True)
                ops = [call.args for call in docker.call_args_list]
                self.assertEqual(sum(cmd[0] == "start" for cmd in ops), int(not isinstance(fault, ValueError)))
                self.assertEqual(ops[-2], ("rm", "-fv", self.cid))
                self.assertEqual(ops[-1], ("ps", "-aq", "--no-trunc", "--filter", "label=hermes.ha1.run=owned"))

    def test_ambiguous_cleanup_refuses_to_delete(self):
        with patch.object(lab, "docker", return_value=(self.cid + "\n" + "b" * 64).encode()) as docker:
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                lab.owned("owned")
            self.assertEqual(docker.call_count, 1)
