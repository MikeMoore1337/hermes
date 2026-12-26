"""Opt-in disposable GitHub runner: genuine Docker import/create/export, no start."""
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts.h33_cold_rootfs_evidence import EvidenceHold, compare_exports, inspect_export


@unittest.skipUnless(
    os.environ.get("HERMES_CI_ROOTFS_FIXTURE") == "1"
    and os.environ.get("GITHUB_ACTIONS") == "true"
    and os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
    and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
    "Only explicitly opted-in disposable GitHub-hosted PR runner",
)
class DockerRootfsFixture(unittest.TestCase):
    def docker(self, *args, **kwargs):
        return subprocess.run(["docker", "--host", "unix:///var/run/docker.sock", *args],
                              check=True, timeout=60, **kwargs)

    def test_exact_export_and_changed_fixture(self):
        images, containers = [], []
        with tempfile.TemporaryDirectory(prefix="h33-rootfs-ci-") as directory:
            try:
                exports = []
                for index, content in enumerate((b"original-fixture", b"modified-fixture")):
                    payload = io.BytesIO()
                    with tarfile.open(fileobj=payload, mode="w") as archive:
                        for name in ("etc", "tmp"):
                            entry = tarfile.TarInfo(name)
                            entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                            archive.addfile(entry)
                        entry = tarfile.TarInfo("etc/fixture")
                        entry.mode, entry.size = 0o644, len(content)
                        archive.addfile(entry, io.BytesIO(content))
                    image = self.docker("import", "-", input=payload.getvalue(),
                                        stdout=subprocess.PIPE).stdout.decode().strip()
                    self.assertRegex(image, r"^sha256:[0-9a-f]{64}$")
                    images.append(image)
                    container = self.docker("create", "--network", "none", "--read-only",
                                            "--entrypoint", "/never-start", image,
                                            stdout=subprocess.PIPE).stdout.decode().strip()
                    self.assertRegex(container, r"^[0-9a-f]{64}$")
                    containers.append(container)
                    path = Path(directory) / f"export-{index}.tar"
                    self.docker("export", "--output", str(path), container)
                    exports.append(path)
                    status = self.docker("inspect", "--format", "{{.State.Status}}", container,
                                         stdout=subprocess.PIPE).stdout.decode().strip()
                    self.assertEqual(status, "created")
                repeated = Path(directory) / "repeat.tar"
                self.docker("export", "--output", str(repeated), containers[0])
                with exports[0].open("rb") as original, repeated.open("rb") as again:
                    evidence = compare_exports(original, again)
                    self.assertGreaterEqual(evidence.entries, 3)
                recreated = self.docker("create", "--network", "none", "--read-only",
                                        "--entrypoint", "/never-start", images[0],
                                        stdout=subprocess.PIPE).stdout.decode().strip()
                self.assertRegex(recreated, r"^[0-9a-f]{64}$")
                containers.append(recreated)
                restored_export = Path(directory) / "recreated.tar"
                self.docker("export", "--output", str(restored_export), recreated)
                with exports[0].open("rb") as original, restored_export.open("rb") as restored:
                    try:
                        compare_exports(original, restored)
                    except EvidenceHold as exc:
                        # A real metadata difference is a HOLD, not a parity claim.
                        self.assertEqual(str(exc), "ROOTFS_VISIBLE_EXPORT_DRIFT")
                        print("SYNTHETIC_RECREATE_EXPORT=HOLD_VISIBLE_DRIFT")
                    else:
                        print("SYNTHETIC_RECREATE_EXPORT=MATCH_VISIBLE_ONLY")
                with exports[0].open("rb") as original, exports[1].open("rb") as changed:
                    self.assertNotEqual(inspect_export(original), inspect_export(changed))
                    with self.assertRaisesRegex(EvidenceHold, "ROOTFS_VISIBLE_EXPORT_DRIFT"):
                        compare_exports(original, changed)
            finally:
                for container in reversed(containers):
                    self.docker("rm", container, stdout=subprocess.DEVNULL)
                for image in reversed(images):
                    self.docker("image", "rm", image, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    unittest.main()
