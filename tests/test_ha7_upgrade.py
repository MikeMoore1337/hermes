"""HA-7.2. Offline checks never pull images or use a real profile."""
from contextlib import redirect_stderr
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts import ha1_candidate as candidate, ha1_lab as lab, ha7_lab as upgrade
from scripts.ha7 import baseline


class ExtensionTests(unittest.TestCase):
    def test_client_evidence_never_clears_the_failed_revocation_or_another_build(self):
        for mirror in (False, True):
            record = upgrade.client_evidence(candidate.COMMIT, candidate.image_ref(mirror))
            self.assertEqual(record["webapp_session_revocation"], "FAIL")
            self.assertEqual(record["iphone"], "NOT_RUN")
            self.assertFalse(record["retested_in_lab"])
        for engine, image in ((baseline.COMMIT, candidate.IMAGE), (candidate.COMMIT, baseline.IMAGE)):
            with self.assertRaisesRegex(ValueError, "unverified client build"):
                upgrade.client_evidence(engine, image)

    def test_partial_or_overprivileged_extension_result_stops_the_run(self):
        self.enterContext(redirect_stderr(io.StringIO()))

        def result(**fields):
            return dict(engine=candidate.COMMIT, containers_remaining=0,
                        probe=dict(children_remaining=0, **fields))

        cron = result(local_deliveries=2, acknowledged=1, unknown_paused=1, active_schedules=0)
        mcp = result(matched_commander=True, refused_before_dispatch=8, mcp_sdk="2.3.0")
        plugin = result(cold_disable=True, denials={"disabled": 3})
        for bad, reason in (([result(local_deliveries=3)], "schedule replay"),
                            ([cron, result(matched_commander=False)], "unexpected tool permissions"),
                            ([cron, mcp, result(cold_disable=False)], "extension remained active")):
            with patch.object(lab, "exercise", side_effect=bad), self.assertRaisesRegex(ValueError, reason):
                upgrade.extensions(False)
        with patch.object(lab, "exercise", side_effect=[cron, mcp, plugin]):
            self.assertEqual(upgrade.extensions(False)["disabled_tools"], 3)

    def test_isolated_ha4_bundle_imports_without_the_host_checkout(self):
        from scripts.ha4_lab import bundle

        with TemporaryDirectory() as root:
            for name, contents in bundle().items():
                path = Path(root) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(contents, encoding="utf-8")
            code = ("import sys; sys.path.insert(0, sys.argv[1]); "
                    "import scripts.ha4.probe, control_center.operator_inbox")
            subprocess.run([sys.executable, "-IBS", "-c", code, root], cwd=root,
                           check=True, timeout=15)


class BuildPairTests(unittest.TestCase):
    def test_only_immutable_digest_can_be_retried_on_mirror(self):
        with patch.object(lab, "docker", side_effect=[RuntimeError(), b""]) as docker, \
                patch.object(lab, "_exercise", return_value={"verified": True}):
            self.assertTrue(upgrade.verify(baseline, prepare=True)["mirror"])
            self.assertEqual([call.args[-1] for call in docker.call_args_list],
                             [baseline.IMAGE, "mirror.gcr.io/" + baseline.IMAGE])

    def test_exact_images_are_not_interchangeable(self):
        for build, other in ((candidate, baseline), (baseline, candidate)):
            image = dict(Id=build.IMAGE.split("@")[1], RepoDigests=[build.IMAGE],
                         Os="linux", Architecture="amd64")
            build.verify_image(image)
            args = lab.create_args("unit", artifact=build)
            self.assertEqual(args[-4], build.IMAGE)
            self.assertEqual(args[args.index("--network") + 1], "none")
            for changes in (dict(Architecture="arm64"), dict(Id=other.IMAGE.split("@")[1]),
                            dict(RepoDigests=[other.IMAGE])):
                with self.assertRaises(ValueError):
                    build.verify_image(image | changes)
        with self.assertRaisesRegex(ValueError, "unknown build"):
            upgrade.verify(object())

    def test_mismatch_refuses_execution_without_mirror_retry(self):
        with patch.object(lab, "docker") as docker, patch.object(lab, "_exercise",
                side_effect=ValueError("stamp")) as exercise:
            with self.assertRaisesRegex(ValueError, "stamp"):
                upgrade.verify(baseline)
            self.assertEqual(docker.call_count, 1)
            exercise.assert_called_once_with(baseline, False, probe=None, mirror=False)

    def test_stamp_and_static_parity_are_both_required(self):
        for key in ("wrong", candidate.COMMIT, baseline.COMMIT[:8]):
            with self.assertRaisesRegex(ValueError, "baseline stamp"):
                baseline.verify_files(lambda _: json.dumps({"commit": key}))
        with self.assertRaisesRegex(ValueError, "source mismatch"):
            baseline.verify_files(lambda _: json.dumps({"commit": baseline.COMMIT}).encode())
