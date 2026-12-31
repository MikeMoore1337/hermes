"""Offline behavior of the REAL deploy shell (production paths substituted in a temp copy).

Synthetic git archive, fake systemd and HTTP adapter; no VPS, production credentials
or privileged operations. CI runs this test on Linux.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("ops_watch", "qa_advisor", "research_scout", "scripts", "agent_budget",
           "editorial_review", "knowledge_quality", "content_research", "marketing",
           "plugins", "control_center")
DEPS = ("bash", "git", "tar", "gzip", "python3")
SYNTHETIC_GC_DISABLED = (
    b"import sys\nprint('legacy_gc_disabled_by_owner')\nsys.exit(78)\n"
)


def executable(path, source):
    path.write_text(source, encoding="utf-8")
    path.chmod(0o755)


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "Linux shell required")
class CopyBudget(unittest.TestCase):
    def test_exact_copies_and_one_byte_short(self):
        source = (ROOT / "deploy/hermes-main-deploy.sh").read_text()
        guard = source[source.index("reserve_bytes="):source.index("# The incoming archive")]
        ui = re.findall(r'cp -a -- "\$release/(\w+)" "\$ui_release/"', source)
        self.assertEqual(ui, ["control_center", "research_scout"])
        self.assertIn("ui_modules=(" + " ".join(ui) + ")", source)
        budget = source[source.index("modules=("):source.index('mkdir "$work/src"')]
        script = """set -euo pipefail
work=$1
base=$1
ui=$1
state=$1/state
block_size=4096
df() { echo "$available"; }
die() { echo "$1" >&2; exit 1; }
available=$2
""" + guard + budget
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "releases").mkdir()
            expected = (5120 + 64 + 16) * 1024**2
            with tarfile.open(path / "source.tar.gz", "w:gz") as archive:
                for name in (*MODULES, "docs"):
                    directory = tarfile.TarInfo(name)
                    directory.type = tarfile.DIRTYPE
                    archive.addfile(directory)
                    blob = tarfile.TarInfo(name + "/data")
                    blob.size = 4097
                    archive.addfile(blob, io.BytesIO(bytes(blob.size)))
                    # Source once, deployed module or UI once, Scout in both.
                    copies = {"docs": 1, "research_scout": 3}.get(name, 2)
                    expected += copies * (2 * 16384 + 8192)
            for delta in (0, -1):
                result = subprocess.run(["bash", "-c", script, "budget", tmp, str(expected + delta)],
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, int(delta < 0), result.stderr)
                if delta < 0:
                    self.assertIn(b"DISK_RESERVE_HOLD", result.stderr)


@unittest.skipUnless(os.name == "posix" and Path("/proc/uptime").exists()
                     and all(shutil.which(cmd) for cmd in DEPS), "Linux utilities required")
class ProductionDeployBehavior(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="hermes-cd-offline-")
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.bin = self.dir / "bin"
        self.bin.mkdir()
        self.base = self.dir / "base"
        self.ui = self.dir / "ui"
        (self.base / "releases").mkdir(parents=True)
        (self.base / "ops_watch").mkdir()
        (self.base / "ops_watch" / "old").write_text("old")
        (self.ui / "releases" / "old").mkdir(parents=True)
        (self.ui / "current").symlink_to(self.ui / "releases" / "old")
        self.state = self.dir / "last-success.sha"
        self.clock = self.dir / "clock"
        self.clock.write_text("0")
        self._prepare_mocks()
        self.sha, self.data = self._make_archive()
        self.digest = hashlib.sha256(self.data).hexdigest()
        self.script = self.dir / "deploy.sh"
        source = (ROOT / "deploy/hermes-main-deploy.sh").read_text()
        for before, after in (
            ("export PATH=/usr/sbin:/usr/bin:/bin",
             'export PATH="' + str(self.bin) + ':/usr/sbin:/usr/bin:/bin"'),
            ('[[ "$EUID" == 0 ]]', '[[ "$EUID" -ge 0 ]]'),
            ("base=/opt/hermes-agent-owner", 'base="' + str(self.base) + '"'),
            ("ui=/opt/hermes-control-center", 'ui="' + str(self.ui) + '"'),
            ("state=/var/lib/hermes-main-deploy/last-success.sha", 'state="' + str(self.state) + '"'),
            ("mkdir -p /var/lib/hermes-main-deploy ", "mkdir -p " + str(self.dir / "state") + " "),
            ("exec 9>/run/lock/hermes-main-deploy.lock", 'exec 9>"' + str(self.dir / "lock") + '"'),
        ):
            self.assertIn(before, source)
            source = source.replace(before, after, 1)
        # Every clock call advances by 500ms, including curl network budget accounting.
        clock_function = ('health_monotonic_ms() {\n'
                          '  local n\n'
                          '  n=$(cat "$MOCK_CLOCK")\n'
                          '  n=$((n + 500))\n'
                          '  echo "$n" > "$MOCK_CLOCK"\n'
                          '  echo "$n"\n'
                          '}')
        source, count = re.subn(r'health_monotonic_ms\(\) \{.*?^\}',
                                clock_function, source, count=1,
                                flags=re.MULTILINE | re.DOTALL)
        self.assertEqual(count, 1)
        self.script.write_text(source)
        subprocess.run(["bash", "-n", str(self.script)], check=True)

    def _prepare_mocks(self):
        # The fake endpoints are processes (not text assertions): every invocation records state.
        executable(self.bin / "curl", """#!/usr/bin/env python3
import os, pathlib, sys
p = pathlib.Path(os.environ["MOCK_HTTP_COUNT"])
n = int(p.read_text()) + 1 if p.exists() else 1
p.write_text(str(n))
entries = os.environ["MOCK_HTTP"].split(",")
item = entries[min(n - 1, len(entries) - 1)]
if item == "ERR":
    sys.exit(7)
args = sys.argv
out = pathlib.Path(args[args.index("--output") + 1]) if "--output" in args else None
if item == "200:ok":
    if out: out.write_text("ok")
    else: print("ok", end="")
    code = "200"
elif item == "200:empty":
    code = "200"
elif item == "200:space":
    if out: out.write_text("  \\n")
    code = "200"
else:
    if out: out.write_text("error")
    code = item
if "--write-out" in args:
    print(code, end="")
""")
        # Every disk guard invokes df on several paths. Keep one real process
        # per call but avoid starting a Python interpreter for a counter.
        executable(self.bin / "df", """#!/bin/sh
set -eu
n=0
if [ -f "$MOCK_DISK_COUNT" ]; then n=$(cat "$MOCK_DISK_COUNT"); fi
n=$((n + 1))
printf %s "$n" > "$MOCK_DISK_COUNT"
value=$MOCK_DISK_AVAILABLE
if [ "$MOCK_DISK_DROP_AT" -gt 0 ] && [ "$n" -ge "$MOCK_DISK_DROP_AT" ]; then
    value=5368709120
fi
echo Avail
echo "$value"
""")
        executable(self.bin / "systemctl", """#!/usr/bin/env python3
import json, os, pathlib, sys
a = sys.argv[1:]
with open(os.environ["MOCK_SYSTEMCTL_CALLS"], "a", encoding="utf-8") as calls:
    calls.write(json.dumps(a) + "\\n")
if a[:2] == ["is-active", "--quiet"]:
    name = a[2]
    if name == "hermes-agent-sandbox.service":
        mode = os.environ["MOCK_LEGACY_GATEWAY"]
        switched = pathlib.Path(os.environ["MOCK_RESTART_COUNT"]).exists()
        sys.exit(0 if mode == "active" or (mode == "late" and switched) else 3)
    if name == "hermes-control-center.service":
        p = pathlib.Path(os.environ["MOCK_SYSTEM_COUNT"])
        n = int(p.read_text()) + 1 if p.exists() else 1
        p.write_text(str(n))
        sys.exit(3 if int(os.environ["MOCK_STOP_AT"]) and n >= int(os.environ["MOCK_STOP_AT"]) else 0)
    sys.exit(3 if name.endswith(".service") else 0)
if a == ["restart", "hermes-control-center.service"]:
    p = pathlib.Path(os.environ["MOCK_RESTART_COUNT"])
    n = int(p.read_text()) + 1 if p.exists() else 1
    p.write_text(str(n))
    if n == 1 and os.environ.get("MOCK_GC_MUTATE"):
        pathlib.Path(os.environ["MOCK_GC_MUTATE"]).write_bytes(b"candidate-gc" + bytes([10]))
    sys.exit(0)
sys.exit(9)
""")
        executable(self.bin / "systemd-run", """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["MOCK_SYSTEMD_ARGS"], "a", encoding="utf-8") as calls:
    calls.write(json.dumps(sys.argv[1:]) + "\\n")
if "unittest" in sys.argv:
    if os.environ.get("MOCK_LOG_OVERFLOW") == "yes":
        sys.stdout.write("x" * (17 * 1024 * 1024))
    print("Ran 1 tests in 0.001s\\n\\nOK", file=sys.stderr)
""")
        for cmd in ("runuser", "chown", "sleep"):
            executable(self.bin / cmd, "#!/bin/sh\nexit 0\n")

    def _make_archive(self, suffix=""):
        repo = self.dir / ("fixture" + suffix)
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        for key, value in (("user.email", "test@example.invalid"), ("user.name", "Fixture")):
            subprocess.run(["git", "-C", str(repo), "config", key, value], check=True)
        for name in MODULES:
            folder = repo / name
            folder.mkdir()
            (folder / "fixture.txt").write_text(name + suffix)
            if name == "scripts":
                (folder / "h01_docker_gc_safe.py").write_text("candidate-gc\n")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "fixture"], check=True)
        sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
        data = subprocess.check_output(["git", "-C", str(repo), "archive", "--format=tar.gz", sha])
        return sha, data

    def deploy(self, http="200:ok", sha=None, digest=None, data=None, stop_at=0, command=None, mutate_gc=False,
               disk_available=8 * 1024**3, disk_drop_at=0, log_overflow=False, legacy="inactive"):
        env = dict(os.environ, SSH_ORIGINAL_COMMAND=command or
                   ("deploy " + (sha or self.sha) + " " + (digest or self.digest)),
                   MOCK_HTTP=http, MOCK_HTTP_COUNT=str(self.dir / "curl-count"),
                   MOCK_SYSTEM_COUNT=str(self.dir / "system-count"),
                   MOCK_RESTART_COUNT=str(self.dir / "restart-count"),
                   MOCK_STOP_AT=str(stop_at), MOCK_CLOCK=str(self.clock),
                   MOCK_GC_MUTATE=str(self.base / "scripts" / "h01_docker_gc_safe.py") if mutate_gc else "",
                   MOCK_LEGACY_GATEWAY=legacy,
                   MOCK_SYSTEMD_ARGS=str(self.dir / "systemd-args.jsonl"),
                   MOCK_DISK_COUNT=str(self.dir / "disk-count"),
                   MOCK_DISK_AVAILABLE=str(disk_available),
                   MOCK_DISK_DROP_AT=str(disk_drop_at),
                   MOCK_LOG_OVERFLOW="yes" if log_overflow else "no",
                   MOCK_SYSTEMCTL_CALLS=str(self.dir / "systemctl-calls.jsonl"))
        return subprocess.run(["bash", str(self.script)], input=self.data if data is None else data,
                              capture_output=True, env=env, timeout=30)

    def assert_rollback(self, result):
        self.assertNotEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual((self.ui / "current").resolve(), self.ui / "releases" / "old")
        self.assertEqual((self.base / "ops_watch" / "old").read_text(), "old")
        self.assertFalse(self.state.exists(), "false successful state after rollback")
        self.assertFalse((self.base / "releases" / ("main-" + self.sha)).exists())

    def _seed_gc(self, active, baseline=None, receipt_mode="source"):
        directory = self.base / "scripts"
        directory.mkdir()
        target = directory / "h01_docker_gc_safe.py"
        target.write_bytes(active)
        target.chmod(0o644)
        if baseline is not None:
            old_sha = "a" * 40
            old = self.base / "releases" / ("main-" + old_sha)
            (old / "scripts").mkdir(parents=True)
            (old / "scripts" / "h01_docker_gc_safe.py").write_bytes(baseline)
            receipt = "SHA=" + old_sha + "\n"
            if receipt_mode is not None:
                receipt += "GC_MODE=" + receipt_mode + "\n"
            (old / ".deployment-receipt.txt").write_text(receipt)
            self.state.write_text(old_sha + "\n")
        return target

    def _allow_synthetic_owner_disabled(self, data):
        # The real production stub never leaves the host. Substitute only its
        # hash in the temporary copy so the same shell path runs on fixture bytes.
        pinned = "5ed2c88ef6d0d6eec6f8a07c7628fdd7250b83bfba1edb061a1fa63c251c2fcb"
        script = self.script.read_text()
        self.assertEqual(script.count(pinned), 1)
        self.script.write_text(script.replace(pinned, hashlib.sha256(data).hexdigest()))

    def _assert_owner_disabled(self, target):
        result = subprocess.run([sys.executable, "-B", str(target)], capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 78)
        self.assertEqual(result.stdout.strip(), b"legacy_gc_disabled_by_owner")

    def test_committed_release_can_be_forward_fixed_with_security_invariants(self):
        disabled = SYNTHETIC_GC_DISABLED
        target = self._seed_gc(disabled)
        self._allow_synthetic_owner_disabled(disabled)
        repo = self.dir / "fixture"
        protected = (
            "scripts/h15_brc_harden_relay.py",
            "ops_watch/device_fabric_alerts.py",
            "deploy/hermes-h01-ops-agent.timer",
        )
        expected = {}
        for name in protected:
            expected[name] = (ROOT / name).read_bytes()
            destination = repo / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(expected[name])

        symptom = repo / "ops_watch" / "forward-recovery-fixture.txt"
        symptom.write_text("degraded\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "--", *protected,
                        "ops_watch/forward-recovery-fixture.txt"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "degraded release"],
                       check=True)

        def snapshot():
            sha = subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            data = subprocess.check_output(
                ["git", "-C", str(repo), "archive", "--format=tar.gz", sha])
            return sha, data, hashlib.sha256(data).hexdigest()

        first_sha, first_data, first_digest = snapshot()
        first = self.deploy(sha=first_sha, data=first_data, digest=first_digest)
        self.assertEqual(first.returncode, 0, first.stderr.decode(errors="replace"))
        self.assertEqual(self.state.read_text().strip(), first_sha)
        self.assertEqual((self.base / "ops_watch" /
                          "forward-recovery-fixture.txt").read_text(), "degraded\n")
        self._assert_owner_disabled(target)
        first_release = self.base / "releases" / ("main-" + first_sha)
        first_receipt = (first_release / ".deployment-receipt.txt").read_bytes()

        symptom.write_text("candidate\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "--",
                        "ops_watch/forward-recovery-fixture.txt"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "failed forward candidate"],
                       check=True)
        failed_sha, failed_data, failed_digest = snapshot()
        failed = self.deploy(http="ERR", sha=failed_sha, data=failed_data,
                             digest=failed_digest)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn(b"health readiness timed out", failed.stderr)
        self.assertEqual(self.state.read_text().strip(), first_sha)
        self.assertEqual((first_release / ".deployment-receipt.txt").read_bytes(),
                         first_receipt)
        self.assertFalse((self.base / "releases" / ("main-" + failed_sha)).exists())
        self.assertEqual((self.ui / "current").resolve(),
                         self.ui / "releases" / ("main-" + first_sha))
        self.assertEqual((self.base / "ops_watch" /
                          "forward-recovery-fixture.txt").read_text(), "degraded\n")
        for name in protected[:2]:
            self.assertEqual((self.base / name).read_bytes(), expected[name])
        self.assertEqual((first_release / protected[2]).read_bytes(), expected[protected[2]])
        self._assert_owner_disabled(target)

        symptom.write_text("recovered\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "--",
                        "ops_watch/forward-recovery-fixture.txt"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "forward fix"],
                       check=True)
        fixed_sha, fixed_data, fixed_digest = snapshot()
        self.assertNotEqual(first_sha, fixed_sha)
        changed = subprocess.check_output(
            ["git", "-C", str(repo), "diff", "--name-only", first_sha, fixed_sha],
            text=True).splitlines()
        self.assertEqual(changed, ["ops_watch/forward-recovery-fixture.txt"])

        fixed = self.deploy(sha=fixed_sha, data=fixed_data, digest=fixed_digest)
        self.assertEqual(fixed.returncode, 0, fixed.stderr.decode(errors="replace"))
        self.assertEqual(self.state.read_text().strip(), fixed_sha)
        self.assertEqual((self.base / "ops_watch" /
                          "forward-recovery-fixture.txt").read_text(), "recovered\n")
        self._assert_owner_disabled(target)
        for name in protected[:2]:
            self.assertEqual((self.base / name).read_bytes(), expected[name])
        fixed_release = self.base / "releases" / ("main-" + fixed_sha)
        self.assertEqual((fixed_release / protected[2]).read_bytes(), expected[protected[2]])
        self.assertEqual((self.ui / "current").resolve(),
                         self.ui / "releases" / ("main-" + fixed_sha))
        receipt = dict(line.split("=", 1) for line in
                       (fixed_release / ".deployment-receipt.txt").read_text().splitlines())
        self.assertEqual(receipt["SHA"], fixed_sha)
        self.assertEqual(receipt["GC_MODE"], "owner_disabled_pinned")
        self.assertEqual(Path(receipt["PREVIOUS_UI"]),
                         self.ui / "releases" / ("main-" + first_sha))
        backup = Path(receipt["BACKUP"])
        self.assertEqual((backup / "scripts" / target.name).read_bytes(), disabled)
        self.assertEqual((backup / protected[1]).read_bytes(), expected[protected[1]])

        replay = self.deploy(sha=first_sha, data=first_data, digest=first_digest)
        self.assertNotEqual(replay.returncode, 0)
        self.assertIn(b"release path already exists", replay.stderr)
        self.assertEqual(self.state.read_text().strip(), fixed_sha)
        self.assertEqual((self.base / "ops_watch" /
                          "forward-recovery-fixture.txt").read_text(), "recovered\n")
        self.assertEqual((self.ui / "current").resolve(),
                         self.ui / "releases" / ("main-" + fixed_sha))
        for name in protected[:2]:
            self.assertEqual((self.base / name).read_bytes(), expected[name])
        self._assert_owner_disabled(target)

        calls = [json.loads(line) for line in
                 (self.dir / "systemctl-calls.jsonl").read_text().splitlines()]
        changed_units = [args for args in calls if args and args[0] in
                         {"start", "stop", "restart", "reload", "enable", "disable",
                          "mask", "unmask", "daemon-reload", "reset-failed"}]
        self.assertEqual(changed_units, [
            ["restart", "hermes-control-center.service"],
            ["restart", "hermes-control-center.service"],
            ["restart", "hermes-control-center.service"],
            ["restart", "hermes-control-center.service"],
        ])

    def test_owner_disabled_gc_survives_successful_source_update(self):
        old = SYNTHETIC_GC_DISABLED
        target = self._seed_gc(old)
        self._allow_synthetic_owner_disabled(old)
        result = self.deploy()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(target.read_bytes(), old)
        self._assert_owner_disabled(target)
        self.assertEqual((self.base / "scripts" / "fixture.txt").read_text(), "scripts")
        receipt = (self.base / "releases" / ("main-" + self.sha) / ".deployment-receipt.txt").read_text()
        values = dict(line.split("=", 1) for line in receipt.splitlines())
        self.assertEqual(values["GC_MODE"], "owner_disabled_pinned")
        backup_target = Path(values["BACKUP"]) / "scripts" / target.name
        self.assertEqual(backup_target.read_bytes(), old)
        self._assert_owner_disabled(backup_target)

    def _deploy_with_owner_disabled(self):
        target = self._seed_gc(SYNTHETIC_GC_DISABLED)
        self._allow_synthetic_owner_disabled(SYNTHETIC_GC_DISABLED)
        first = self.deploy()
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        return target

    def _rewrite_gc_receipt(self, replacement):
        release = self.base / "releases" / ("main-" + self.sha)
        receipt = release / ".deployment-receipt.txt"
        release.chmod(0o755)
        receipt.chmod(0o644)
        content = receipt.read_text()
        self.assertEqual(content.count("GC_MODE="), 1)
        receipt.write_text(content.replace("GC_MODE=owner_disabled_pinned\n", replacement))
        receipt.chmod(0o444)
        release.chmod(0o555)

    def test_idempotent_owner_disabled_gc_is_verified_before_success(self):
        target = self._deploy_with_owner_disabled()
        result = self.deploy(data=b"")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(("ALREADY_DEPLOYED=" + self.sha).encode(), result.stdout)
        self._assert_owner_disabled(target)
        self.assertEqual((self.dir / "restart-count").read_text(), "1")

    def test_idempotent_deploy_refuses_reenabled_gc_even_if_source_matches(self):
        target = self._deploy_with_owner_disabled()
        target.write_text("candidate-gc\n")
        result = self.deploy(data=b"")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"GC receipt mode mismatch", result.stderr)
        self.assertNotIn(b"ALREADY_DEPLOYED", result.stdout)
        self.assertEqual(target.read_text(), "candidate-gc\n")
        self.assertEqual(self.state.read_text().strip(), self.sha)
        self.assertEqual((self.dir / "restart-count").read_text(), "1")

    def test_idempotent_deploy_refuses_missing_or_unknown_gc(self):
        target = self._deploy_with_owner_disabled()
        target.unlink()
        missing = self.deploy(data=b"")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn(b"installed GC module unavailable", missing.stderr)
        self.assertNotIn(b"ALREADY_DEPLOYED", missing.stdout)
        target.write_text("unknown local GC\n")
        unknown = self.deploy(data=b"")
        self.assertNotEqual(unknown.returncode, 0)
        self.assertIn(b"unrecognized GC drift", unknown.stderr)
        self.assertNotIn(b"ALREADY_DEPLOYED", unknown.stdout)

    def test_idempotent_deploy_refuses_ambiguous_gc_receipt(self):
        self._deploy_with_owner_disabled()
        self._rewrite_gc_receipt("GC_MODE=owner_disabled_pinned\nGC_MODE=source\n")
        result = self.deploy(data=b"")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"ambiguous GC receipt mode", result.stderr)
        self.assertNotIn(b"ALREADY_DEPLOYED", result.stdout)

    def test_idempotent_legacy_receipt_requires_known_disabled_gc(self):
        target = self._deploy_with_owner_disabled()
        self._rewrite_gc_receipt("")
        result = self.deploy(data=b"")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(b"ALREADY_DEPLOYED", result.stdout)
        self._assert_owner_disabled(target)
        target.write_text("candidate-gc\n")
        unverified = self.deploy(data=b"")
        self.assertNotEqual(unverified.returncode, 0)
        self.assertIn(b"legacy GC mode unverified", unverified.stderr)
        self.assertNotIn(b"ALREADY_DEPLOYED", unverified.stdout)

    def test_idempotent_gc_file_must_not_be_group_writable(self):
        target = self._deploy_with_owner_disabled()
        target.chmod(0o666)
        result = self.deploy(data=b"")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"unsafe GC permissions", result.stderr)
        self.assertNotIn(b"ALREADY_DEPLOYED", result.stdout)

    def test_new_release_refuses_reenabled_gc_when_prior_receipt_was_disabled(self):
        target = self._deploy_with_owner_disabled()
        # This is byte-for-byte the old release source, but it no longer
        # satisfies the previously recorded owner-disabled protection.
        target.write_text("candidate-gc\n")
        next_sha, next_data = self._make_archive("-next")
        self.assertNotEqual(next_sha, self.sha)
        result = self.deploy(sha=next_sha, data=next_data,
                             digest=hashlib.sha256(next_data).hexdigest())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"GC receipt mode mismatch", result.stderr)
        self.assertEqual(self.state.read_text().strip(), self.sha)
        self.assertEqual(target.read_text(), "candidate-gc\n")
        self.assertEqual((self.ui / "current").resolve(), self.ui / "releases" / ("main-" + self.sha))
        self.assertFalse((self.base / "releases" / ("main-" + next_sha)).exists())
        self.assertEqual((self.dir / "restart-count").read_text(), "1")

    def test_owner_can_disable_gc_after_normal_release_before_next_delivery(self):
        first = self.deploy()
        self.assertEqual(first.returncode, 0, first.stderr.decode())
        target = self.base / "scripts" / "h01_docker_gc_safe.py"
        self.assertEqual(target.read_text(), "candidate-gc\n")
        receipt = self.base / "releases" / ("main-" + self.sha) / ".deployment-receipt.txt"
        self.assertIn("GC_MODE=source\n", receipt.read_text())

        self._allow_synthetic_owner_disabled(SYNTHETIC_GC_DISABLED)
        target.write_bytes(SYNTHETIC_GC_DISABLED)
        repeat = self.deploy(data=b"")
        self.assertEqual(repeat.returncode, 0, repeat.stderr.decode())
        self.assertIn(("ALREADY_DEPLOYED=" + self.sha).encode(), repeat.stdout)
        self._assert_owner_disabled(target)

        next_sha, next_data = self._make_archive("-next")
        self.assertNotEqual(next_sha, self.sha)
        result = self.deploy(sha=next_sha, data=next_data,
                             digest=hashlib.sha256(next_data).hexdigest())
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self._assert_owner_disabled(target)
        next_receipt = self.base / "releases" / ("main-" + next_sha) / ".deployment-receipt.txt"
        self.assertIn("GC_MODE=owner_disabled_pinned\n", next_receipt.read_text())

    def test_new_release_rejects_ambiguous_prior_gc_receipt(self):
        target = self._deploy_with_owner_disabled()
        self._rewrite_gc_receipt("GC_MODE=owner_disabled_pinned\nGC_MODE=source\n")
        next_sha, next_data = self._make_archive("-next")
        result = self.deploy(sha=next_sha, data=next_data,
                             digest=hashlib.sha256(next_data).hexdigest())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"ambiguous GC receipt mode", result.stderr)
        self.assertEqual(self.state.read_text().strip(), self.sha)
        self._assert_owner_disabled(target)
        self.assertFalse((self.base / "releases" / ("main-" + next_sha)).exists())

    def test_new_release_legacy_receipt_requires_known_disabled_gc(self):
        old = b"previous reviewed GC source\n"
        target = self._seed_gc(old, baseline=old, receipt_mode=None)
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"legacy GC mode unverified", result.stderr)
        self.assertEqual(self.state.read_text().strip(), "a" * 40)
        self.assertEqual(target.read_bytes(), old)
        self.assertFalse((self.base / "releases" / ("main-" + self.sha)).exists())

    def test_owner_disabled_gc_changed_after_swap_causes_rollback(self):
        old = SYNTHETIC_GC_DISABLED
        target = self._seed_gc(old)
        self._allow_synthetic_owner_disabled(old)
        result = self.deploy(mutate_gc=True)
        self.assertIn(b"GC changed after swap", result.stderr)
        self.assertNotIn(b"PRODUCTION_DEPLOYED", result.stdout)
        self.assert_rollback(result)
        self.assertEqual(target.read_bytes(), old)
        self._assert_owner_disabled(target)

    def test_owner_disabled_gc_survives_failed_update_rollback(self):
        old = SYNTHETIC_GC_DISABLED
        target = self._seed_gc(old)
        self._allow_synthetic_owner_disabled(old)
        result = self.deploy(http="ERR")
        self.assert_rollback(result)
        self.assertEqual(target.read_bytes(), old)
        self._assert_owner_disabled(target)
        self.assertFalse((self.base / "scripts" / "fixture.txt").exists())

    def test_known_unmodified_gc_source_receives_updated_release(self):
        old = b"previous reviewed GC source\n"
        target = self._seed_gc(old, baseline=old)
        result = self.deploy()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertEqual(target.read_text(), "candidate-gc\n")

    def test_unrecognized_gc_drift_refuses_without_replacing_scripts(self):
        target = self._seed_gc(b"unknown local override\n", baseline=b"old GC source\n")
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"unrecognized GC drift", result.stderr)
        self.assertEqual(target.read_bytes(), b"unknown local override\n")
        self.assertEqual(self.state.read_text().strip(), "a" * 40)
        self.assertEqual((self.ui / "current").resolve(), self.ui / "releases" / "old")

    def test_group_writable_gc_directory_fails_closed(self):
        old = SYNTHETIC_GC_DISABLED
        target = self._seed_gc(old)
        self._allow_synthetic_owner_disabled(old)
        target.parent.chmod(0o777)
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"unsafe GC directory permissions", result.stderr)
        self.assertEqual(target.read_bytes(), old)

    def test_missing_installed_gc_does_not_restore_it_from_source(self):
        (self.base / "scripts").mkdir()
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"installed GC module unavailable", result.stderr)
        self.assertFalse((self.base / "scripts" / "h01_docker_gc_safe.py").exists())

    def test_symlink_gc_fails_closed_even_when_target_is_owner_disabled(self):
        old = SYNTHETIC_GC_DISABLED
        target = self._seed_gc(old)
        target.unlink()
        other = self.dir / "outside-gc"
        other.write_bytes(old)
        target.symlink_to(other)
        self._allow_synthetic_owner_disabled(old)
        result = self.deploy()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"unsafe GC file", result.stderr)
        self.assertTrue(target.is_symlink())
        self.assertEqual(other.read_bytes(), old)

    def test_full_suite_keeps_nonroot_and_openat2_isolation(self):
        import json
        result = self.deploy()
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        calls = [json.loads(line) for line in
                 (self.dir / "systemd-args.jsonl").read_text().splitlines()]
        self.assertEqual(len(calls), 4)
        for args in calls:
            for flag in ("PrivateNetwork=yes", "NoNewPrivileges=yes",
                         "ProtectSystem=strict", "ProtectHome=yes",
                         "PrivateDevices=yes", "MemoryMax=1G", "TasksMax=128"):
                self.assertIn(flag, args)
            self.assertNotIn("User=root", args)
        for args in calls[:3]:
            self.assertIn("DynamicUser=yes", args)
            self.assertIn("PrivateTmp=yes", args)
            self.assertNotIn("User=65534", args)
            self.assertFalse(any(x.startswith(("TemporaryFileSystem=", "HOME=")) for x in args))
        full = calls[3]
        for flag in ("DynamicUser=no", "User=65534", "Group=65534",
                     "RestrictSUIDSGID=no", "CapabilityBoundingSet=", "PrivateTmp=no",
                     "RuntimeMaxSec=840"):
            self.assertIn(flag, full)
        self.assertFalse(any(x.startswith("CacheDirectory") for x in full))
        home = Path(next(x.removeprefix("HOME=") for x in full if x.startswith("HOME=")))
        self.assertEqual(home.parent.parent, self.base / "releases")
        self.assertEqual(home.name, "test-home")
        self.assertIn(
            "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=128M,mode=1777 "
            "/var/tmp:rw,nosuid,nodev,size=128M,mode=1777 "
            f"{home}:rw,nosuid,nodev,size=64M,mode=0700,uid=65534,gid=65534",
            full,
        )

        python = full.index("/usr/bin/python3")
        self.assertEqual(full[python + 1], "-c")
        self.assertEqual(full[python + 3:], ["-m", "unittest", "discover", "-s", "tests", "-q"])
        # A normal directory must fail before any candidate Python runs.
        no_mount = subprocess.run(
            ["/usr/bin/python3", "-c", full[python + 2], "-c", "raise SystemExit(73)"],
            env=dict(os.environ, HOME=str(self.dir)),
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(no_mount.returncode, 1)
        self.assertIn("FULL_SUITE_SCRATCH_INVALID", no_mount.stderr)

    def test_shared_panel_chain_retry_failure_and_drift(self):
        # Exercise the real tree comparison, replacing only host-specific observations.
        source = self.script.read_text().replace("if st.st_uid or st.st_mode", "if st.st_mode")
        start = source.index('unit = "hermes-control-center.service"')
        end = source.index("\nPY\n", start)
        self.script.write_text(source[:start] + "print(digest.hex())" + source[end:])
        self._deploy_with_owner_disabled()
        repo = self.dir / "fixture"

        def change(module, value, **kw):
            (repo / module / "fixture.txt").write_text(value)
            subprocess.run(["git", "-C", str(repo), "commit", "-qam", value], check=True)
            sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            data = subprocess.check_output(["git", "-C", str(repo), "archive", "--format=tar.gz", sha])
            args = dict(sha=sha, data=data, digest=hashlib.sha256(data).hexdigest())
            result = self.deploy(**args, **kw)
            self.assertEqual(result.returncode == 0, not kw, result.stderr.decode())
            return args

        panel = change("control_center", "second")["sha"]
        for value in ("third", "fourth"):
            args = change("ops_watch", value)
            name = "main-" + args["sha"]
            self.assertFalse((self.ui / "releases" / name).exists())
            receipt = (self.base / "releases" / name / ".deployment-receipt.txt").read_text()
            self.assertIn("UI_SHA=" + panel, receipt)
            self.assertIn("PREVIOUS_UI=" + str(self.ui / "releases" / ("main-" + self.sha)), receipt)
            self.assertIn(b"ALREADY_DEPLOYED", self.deploy(**args).stdout)
        change("ops_watch", "failed", http="ERR")
        self.assertEqual(self.state.read_text().strip(), args["sha"])
        self.assertEqual((self.ui / "current").resolve().name, "main-" + panel)
        self.assertEqual((self.dir / "restart-count").read_text(), "2")
        change("research_scout", "different")
        self.assertEqual((self.dir / "restart-count").read_text(), "3")

    def test_immediate_ready_and_exact_receipt(self):
        r = self.deploy()
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertIn(("PRODUCTION_DEPLOYED=" + self.sha).encode(), r.stdout)
        self.assertEqual(self.state.read_text().strip(), self.sha)
        receipt = (self.base / "releases" / ("main-" + self.sha) / ".deployment-receipt.txt").read_text()
        self.assertIn("SHA=" + self.sha + "\n", receipt)
        self.assertIn("ARCHIVE_SHA256=" + self.digest + "\n", receipt)

    def test_delayed_web_start_succeeds(self):
        r = self.deploy(http="ERR,ERR,200:ok")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertEqual((self.dir / "curl-count").read_text(), "3")

    def test_persistent_unavailable_and_deadline(self):
        r = self.deploy(http="ERR")
        self.assert_rollback(r)
        self.assertIn(b"readiness timed out", r.stderr)
        self.assertLessEqual(int(self.clock.read_text()), 21500)
        self.assertLess(int((self.dir / "curl-count").read_text()), 80)

    def test_401_403_500_and_empty_responses(self):
        for result_code in ("401", "403", "500", "200:empty", "200:space"):
            with self.subTest(code=result_code):
                self.assert_rollback(self.deploy(http=result_code))

    def test_stopped_service_fails(self):
        r = self.deploy(http="ERR,200:ok", stop_at=3)
        self.assert_rollback(r)
        self.assertIn(b"stopped during readiness", r.stderr)

    def test_duplicate_exact_sha_is_idempotent(self):
        self.assertEqual(self.deploy().returncode, 0)
        r = self.deploy(data=b"")
        self.assertEqual(r.returncode, 0, r.stderr.decode())
        self.assertIn(("ALREADY_DEPLOYED=" + self.sha).encode(), r.stdout)
        self.assertEqual((self.dir / "restart-count").read_text(), "1")
        # A later unscoped startup must invalidate even an exact-SHA replay.
        bad = self.deploy(data=b"", legacy="active")
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(b"unscoped gateway unexpectedly active", bad.stderr)
        self.assertNotIn(b"ALREADY_DEPLOYED", bad.stdout)
        self.assertEqual((self.dir / "restart-count").read_text(), "1")
        self.assertEqual(self.state.read_text().strip(), self.sha)

    def test_unscoped_gateway_blocks_before_switch_and_rolls_back_after_switch(self):
        early = self.deploy(legacy="active")
        self.assert_rollback(early)
        self.assertIn(b"unscoped gateway unexpectedly active", early.stderr)
        self.assertFalse((self.dir / "restart-count").exists())
        late = self.deploy(legacy="late")
        self.assert_rollback(late)
        self.assertIn(b"unscoped gateway unexpectedly enabled", late.stderr)
        self.assertEqual((self.dir / "restart-count").read_text(), "2")
        calls = [json.loads(line) for line in (self.dir / "systemctl-calls.jsonl").read_text().splitlines()]
        self.assertEqual([args for args in calls if args[0] != "is-active"],
                         [["restart", "hermes-control-center.service"]] * 2)

    def test_disk_reserve_refuses_before_staging(self):
        result = self.deploy(disk_available=5 * 1024**3)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"DISK_RESERVE_HOLD", result.stderr)
        self.assertEqual(list((self.base / "releases").iterdir()), [])
        self.assertEqual((self.base / "ops_watch" / "old").read_text(), "old")
        self.assertFalse(self.state.exists())

    def test_disk_drop_mid_copy_rolls_back_without_abandoned_stage(self):
        result = self.deploy(disk_drop_at=22)
        self.assertIn(b"DISK_RESERVE_HOLD", result.stderr)
        self.assert_rollback(result)
        self.assertFalse(list(self.base.glob(".incoming-*")))

    def test_unbounded_test_output_fails_before_switch(self):
        result = self.deploy(log_overflow=True)
        self.assertIn(b"OFFLINE_UNIT_SUITE_FAILED_OR_TIMED_OUT", result.stderr)
        self.assert_rollback(result)
        self.assertFalse(list((self.base / "releases").glob(".incoming-*")))

    def test_preexisting_stage_never_removed(self):
        path = self.base / (".incoming-" + self.sha[:12] + "-ops_watch")
        path.mkdir()
        (path / "untouched").write_text("preserved")
        result = self.deploy()
        self.assertIn(b"incoming module path already exists", result.stderr)
        self.assert_rollback(result)
        self.assertEqual((path / "untouched").read_text(), "preserved")

    def test_bad_sha_digest_archive(self):
        for case in ({"sha": "invalid"}, {"digest": "nothex"},
                     {"digest": "0" * 64}, {"data": b"badgzip",
                       "digest": hashlib.sha256(b"badgzip").hexdigest()}):
            with self.subTest(case=str(case)[:40]):
                self.assertNotEqual(self.deploy(**case).returncode, 0)
                self.assertFalse(self.state.exists())

    def test_unapproved_ssh_command_refused(self):
        r = self.deploy(command="id")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"invalid command", r.stderr)
        self.assertFalse(self.state.exists())

    def test_missing_credentials_fail_without_leak(self):
        # Mirrors the actual workflow credential gate. No production secrets used.
        workflow = (ROOT / ".github/workflows/production-deploy.yml").read_text()
        self.assertIn("Production SSH configuration missing", workflow)
        gate = """set -euo pipefail
[[ -n "$HERMES_DEPLOY_KEY" && -n "$HERMES_DEPLOY_TARGET" &&
   -n "$HERMES_DEPLOY_PORT" && -n "$HERMES_DEPLOY_KNOWN_HOSTS" ]] ||
   { echo "Production SSH configuration missing" >&2; exit 1; }
"""
        names = ("HERMES_DEPLOY_KEY", "HERMES_DEPLOY_TARGET",
                 "HERMES_DEPLOY_PORT", "HERMES_DEPLOY_KNOWN_HOSTS")
        for missing in names:
            env = dict(os.environ, **dict.fromkeys(names, "SECRET_NOT_FOR_LOGS"))
            env[missing] = ""
            r = subprocess.run(["bash", "-c", gate], capture_output=True, env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn(b"SECRET_NOT_FOR_LOGS", r.stdout + r.stderr)
