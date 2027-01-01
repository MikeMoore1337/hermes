"""Real, disposable, non-root Linux host tests. No network or original accounts."""
from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from device_fabric.linux_host_profile import (
    HostDenied, HostPin, LinuxHostProfile, PROFILE, PROBE, edit_payload,
)
from device_fabric.linux_native_process import LocalProcessPolicy, encode_process_request
from device_fabric.linux_native_read_dispatch import READ, SEARCH
from device_fabric.native_effect_admission import LocalAdmissionConfig
from device_fabric.native_effect_grants import NativeEffect, SCHEMA, sign_envelope
from scripts.h15_native_effect_receipts import inspect


def read_frame(relative=PROBE, project="hermes"):
    return json.dumps({"type": "call", "id": uuid.uuid4().hex, "tool": READ,
                       "args": {"project": project, "relative": relative}}).encode()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0
                     and platform.machine().lower() in ("x86_64", "aarch64"),
                     "requires an unprivileged Linux openat2 runner")
class LinuxProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="hc2-")
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        root = base / "original test directory"
        home, state = base / "home", base / "receipts"
        for path in (root, home, state):
            path.mkdir(mode=0o700)
        self.marker = root / PROBE
        self.marker.write_bytes(b"before")
        self.marker.chmod(0o600)
        self.program = str(Path(sys.executable).resolve(strict=True))
        self.config = LocalAdmissionConfig(
            state, "hc2-disposable", frozenset({"hermes"}), os.urandom(48))
        self.revoked = False
        self.isolated = True
        self.policy = LocalProcessPolicy(
            home, frozenset({self.program}), lambda: self.isolated)
        info = root.stat()
        # Independently observe the host directory, uid, limits and file from
        # inside an actual child. No absolute host path is sent in the request.
        self.test = self.request(
            "import os,resource,sys;from pathlib import Path;"
            "s=os.stat('.');"
            f"assert (s.st_dev,s.st_ino)=={(info.st_dev, info.st_ino)!r};"
            f"assert os.geteuid()=={os.geteuid()}!=0;"
            "assert resource.getrlimit(resource.RLIMIT_NOFILE)[1]<=64;"
            "assert resource.getrlimit(resource.RLIMIT_CORE)[1]==0;"
            "assert resource.getrlimit(resource.RLIMIT_CPU)[1]<=20;"
            "assert resource.getrlimit(resource.RLIMIT_AS)[1]<=768*1024**2;"
            f"sys.exit(0 if Path({PROBE!r}).read_bytes()==b'after' else 7)")
        self.overflow = self.request("print('x'*20000)")
        self.sleep = self.request("import time;time.sleep(5)", 1)
        self.pin = HostPin(root, info.st_dev, info.st_ino, os.geteuid(),
                           frozenset({self.test, self.overflow, self.sleep}))
        self.profile = self.open()

    def request(self, python, seconds=4):
        return encode_process_request([self.program, "-I", "-B", "-c", python], seconds)

    def open(self, pin=None, config=None):
        instance = LinuxHostProfile(pin or self.pin, config or self.config, self.policy,
                                    is_revoked=lambda: self.revoked)
        self.addCleanup(instance.close)
        return instance

    def sign(self, payload, action="process_run", relative="", *,
             project="hermes", device=None, age=0, ttl=90):
        then = int(time.time()) - age
        self.op = str(uuid.uuid4())
        effect = NativeEffect(SCHEMA, device or self.config.device_id, project,
                              self.op, action, relative, hashlib.sha256(payload).hexdigest(),
                              then + ttl)
        return sign_envelope(effect, issuer_key=self.config.verifier_key, now=then)

    def edit(self, before=b"before", after=b"after", relative=PROBE):
        return self.sign(edit_payload(before, after), "file_edit", relative)

    def test_existing_reader_and_independent_child_see_atomic_change_then_restore(self):
        read = self.profile.read(read_frame())
        self.assertEqual(read["profile"], PROFILE)
        self.assertEqual(base64.b64decode(read["result"]["data"]), b"before")
        self.assertEqual(self.profile.run(self.sign(self.test), self.test)["exit_code"], 7)
        grant = self.edit()
        with self.marker.open("rb") as old:
            outcome = self.profile.edit_probe(grant, b"before", b"after")
            self.assertEqual(outcome["status"], "replaced")
            self.assertEqual(inspect(self.config.state_directory, self.op), "completed")
            self.assertNotEqual(os.fstat(old.fileno()).st_ino, self.marker.stat().st_ino)
            self.assertEqual(old.read(), b"before")
            self.assertEqual(self.marker.read_bytes(), b"after")
        search = json.dumps({"type": "call", "tool": SEARCH, "id": "find",
                             "args": {"mode": "content", "query": "after",
                                      "relative_root": "", "project": "hermes"}}).encode()
        self.assertEqual(self.profile.read(search)["result"]["matches"],
                         [{"path": PROBE, "line": 1}])
        self.assertEqual(self.profile.run(self.sign(self.test), self.test)["exit_code"], 0)
        self.profile.close()
        reopened = self.open()
        restore = self.edit(b"after", b"before")
        reopened.edit_probe(restore, b"after", b"before")
        with self.assertRaises(HostDenied):
            reopened.edit_probe(grant, b"before", b"after")
        self.assertEqual(self.marker.read_bytes(), b"before")
        self.assertEqual(list(self.pin.root.iterdir()), [self.marker])

    def test_other_project_wrong_device_revoked_expired_replayed_and_unsigned(self):
        for frame in (self.sign(self.test, project="other"),
                      self.sign(self.test, device="hc2-other"),
                      self.sign(self.test, age=180), b"{}",
                      self.sign(self.sleep)):
            with self.assertRaises(HostDenied):
                self.profile.run(frame, self.test)
        other = self.request("print(1)")
        with self.assertRaises(HostDenied):
            self.profile.run(self.sign(other), other)
        once = self.sign(self.test)
        self.profile.run(once, self.test)
        with self.assertRaises(HostDenied):
            self.open().run(once, self.test)
        self.revoked = True
        with self.assertRaises(HostDenied):
            self.profile.run(self.sign(self.test), self.test)
        with self.assertRaises(HostDenied):
            self.profile.read(read_frame())

    def test_reject_stale_content_wrong_destination_and_modified_payload(self):
        for grant in (self.edit(b"before", b"different"), self.edit(relative="else.txt"),
                      self.sign(edit_payload(b"before", b"after"), "file_write", PROBE)):
            with self.assertRaises(HostDenied):
                self.profile.edit_probe(grant, b"before", b"after")
        with self.assertRaises(HostDenied):
            self.profile.edit_probe(self.edit(b"outdated"), b"outdated", b"after")
        self.assertEqual(self.marker.read_bytes(), b"before")

    def test_refuse_substitution_traversal_symlinks_and_hardlinks(self):
        outside = self.pin.root.parent / "outside.txt"
        self.marker.rename(outside)
        for link in (self.marker.symlink_to, self.marker.hardlink_to):
            link(outside)
            with self.assertRaises(HostDenied):
                self.profile.read(read_frame())
            with self.assertRaises(HostDenied):
                self.profile.edit_probe(self.edit(), b"before", b"after")
            self.marker.unlink()
            self.assertEqual(outside.read_bytes(), b"before")
        for frame in (read_frame("../outside.txt"), read_frame(project="other")):
            with self.assertRaises(HostDenied):
                self.profile.read(frame)
        self.pin.root.rename(self.pin.root.parent / "moved")
        self.pin.root.mkdir(mode=0o700)
        with self.assertRaises(HostDenied):
            self.profile.run(self.sign(self.test), self.test)
        with self.assertRaises(HostDenied):
            self.open()

    def test_fail_closed_if_pin_identity_os_boundary_or_reserved_profile_wrong(self):
        for change in (dict(service_uid=0), dict(inode=0), dict(root=Path("/workspace")),
                       dict(tests=frozenset())):
            with self.assertRaises(HostDenied):
                self.open(replace(self.pin, **change))
        with self.assertRaises(HostDenied):
            self.open(config=replace(self.config, device_id="read-only"))
        self.isolated = None
        with self.assertRaises(HostDenied):
            self.profile.read(read_frame())
        with self.assertRaises(HostDenied):
            self.open()

    def test_revoke_after_staging_leaves_original_and_burns_grant(self):
        original = os.fsync

        def revoke(fd):
            original(fd)
            if any(path.name.startswith(".hc2-") for path in self.pin.root.iterdir()):
                self.revoked = True

        grant = self.edit()
        with patch("os.fsync", side_effect=revoke), self.assertRaises(HostDenied):
            self.profile.edit_probe(grant, b"before", b"after")
        self.assertEqual(inspect(self.config.state_directory, self.op), "failed")
        self.revoked = False
        with self.assertRaises(HostDenied):
            self.profile.edit_probe(grant, b"before", b"after")
        self.assertEqual(self.marker.read_bytes(), b"before")
        self.assertEqual(list(self.pin.root.iterdir()), [self.marker])

    def test_shorter_grant_also_caps_watchdog_deadline(self):
        from device_fabric.linux_native_process import LinuxNativeOneShotProcess
        frame = self.sign(self.test, ttl=2)
        actual = LinuxNativeOneShotProcess._capture
        remaining = []

        def observe(runner, process, deadline):
            remaining.append(deadline - time.monotonic())
            return actual(runner, process, deadline)

        with patch.object(LinuxNativeOneShotProcess, "_capture", observe):
            self.profile.run(frame, self.test)
        self.assertTrue(0 < remaining[0] <= 2)

    def test_wall_and_output_limits_burn_the_grant(self):
        for request in (self.sleep, self.overflow):
            start = time.monotonic()
            with self.assertRaises(HostDenied):
                self.profile.run(self.sign(request), request)
            self.assertLess(time.monotonic() - start, 4)
            self.assertEqual(inspect(self.config.state_directory, self.op), "failed")
