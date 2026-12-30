"""Isolated OpenSSL/TLS regression tests for staged WSS leaf rotation (#346)."""
from __future__ import annotations

import datetime as dt
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from scripts.h15_presence_tls_preflight import check, PreflightError
from scripts.h15_presence_tls_rotation import (
    RotationError, RotationPaths, _active_name, _exclusive, _file,
    _pending_name, _probe, _probe_tls_context, _switch, _write, activate, auto, recover, stage,
)


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], timeout=12, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class RotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        p = Path(cls.keys.name)
        cls.ca, cls.ca_key = p / "ca.pem", p / "ca.key"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "50",
                "-keyout", str(cls.ca_key), "-out", str(cls.ca),
                "-subj", "/CN=Synthetic isolated CA", "-addext",
                "basicConstraints=critical,CA:true", "-addext",
                "keyUsage=critical,keyCertSign,cRLSign")
        cls.certificates = []
        for idx in range(3):
            key, cert, csr, ext = [p / f"{idx}.{suffix}" for suffix in ("key", "pem", "csr", "ext")]
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(csr), "-subj", "/CN=localhost")
            ext.write_text("subjectAltName=DNS:localhost\n"
                           "basicConstraints=critical,CA:false\n"
                           "extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n")
            openssl("x509", "-req", "-in", str(csr), "-CA", str(cls.ca),
                    "-CAkey", str(cls.ca_key), "-CAcreateserial", "-out", str(cert),
                    "-days", "15" if idx == 0 else "35", "-extfile", str(ext))
            os.chmod(key, 0o600)
            cls.certificates.append((cert, key))

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "tls"
        root.mkdir(mode=0o750)
        (root / "generations").mkdir(mode=0o750)
        (root / "ca-public.pem").write_bytes(self.ca.read_bytes())
        os.chmod(root / "ca-public.pem", 0o640)
        self.paths = RotationPaths(root, owner_uid=os.getuid())
        self.gid = os.getgid()

    def staged(self, idx=0):
        leaf, key = self.certificates[idx]
        return stage(self.paths, leaf=leaf, key=key, gid=self.gid)

    def initial(self):
        name = self.staged()
        _switch(self.paths, name)
        (self.paths.root / "pending").unlink()
        return name

    def test_stage_bootstrap_identity_and_permissions(self):
        old = self.initial()
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertTrue((self.paths.active / "cert.pem").is_file())
        self.assertEqual((self.paths.generations / old / "key.pem").stat().st_mode & 0o777, 0o640)

    def test_stage_does_not_change_active(self):
        old = self.initial()
        new = self.staged(1)
        self.assertNotEqual(old, new)
        self.assertEqual(_pending_name(self.paths, gid=self.gid), new)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)

    def test_active_generation_cannot_be_restaged_as_pending(self):
        old = self.initial()
        leaf, key = self.certificates[0]
        with self.assertRaisesRegex(RotationError, "CANDIDATE_ALREADY_ACTIVE"):
            stage(self.paths, leaf=leaf, key=key, gid=self.gid)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))

    def test_staging_retry_after_generation_published_before_pending_pointer(self):
        # Simulate a power loss just after rename(generation) but before
        # atomic publication of the pending symlink.
        name = self.staged(0)
        (self.paths.root / "pending").unlink()
        leaf, key = self.certificates[0]
        self.assertEqual(stage(self.paths, leaf=leaf, key=key, gid=self.gid), name)
        self.assertEqual(_pending_name(self.paths, gid=self.gid), name)
        self.assertEqual(len(list(self.paths.generations.glob("leaf-*"))), 1)

    def test_stale_incoming_directory_does_not_block_staging_retry(self):
        # Earlier deterministic .incoming path would make mkdir() fail
        # forever after a process crash during candidate copy.
        name = self.staged(0)
        (self.paths.root / "pending").unlink()
        (self.paths.generations / name / "cert.pem").unlink()
        (self.paths.generations / name / "key.pem").unlink()
        (self.paths.generations / name).rmdir()
        stale = self.paths.generations / (".incoming-" + name)
        stale.mkdir(mode=0o700)
        (stale / "key.pem").write_text("private leftover test fixture")
        leaf, key = self.certificates[0]
        self.assertEqual(stage(self.paths, leaf=leaf, key=key, gid=self.gid), name)
        self.assertEqual(_pending_name(self.paths, gid=self.gid), name)
        self.assertTrue((stale / "key.pem").exists())

    def test_staging_retry_rejects_mutated_existing_generation_key(self):
        name = self.staged(0)
        (self.paths.root / "pending").unlink()
        (self.paths.generations / name / "key.pem").write_bytes(
            self.certificates[1][1].read_bytes())
        with self.assertRaisesRegex(RotationError, "STAGED_GENERATION_SOURCE_MISMATCH"):
            self.staged(0)
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))

    def test_second_pending_is_rejected(self):
        self.initial()
        self.staged(1)
        with self.assertRaisesRegex(RotationError, "PENDING_CANDIDATE_ALREADY_EXISTS"):
            self.staged(2)

    def test_successful_activation_probes_exact_leaf(self):
        self.initial()
        new = self.staged(1)
        probes = []
        def probe(**kwargs):
            probes.append(kwargs["leaf"])
            return True
        self.assertEqual(activate(self.paths, new, gid=self.gid,
                                  restart=lambda unit: True, probe=probe), "ROTATION=PASS")
        self.assertEqual(probes, [self.paths.generations / new / "cert.pem"])
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))
        self.assertFalse((self.paths.root / ".rollback-target").exists())

    def test_failed_probe_restores_previous_certificate(self):
        old = self.initial()
        new = self.staged(1)
        probes = []
        def probe(**kwargs):
            probes.append(_active_name(self.paths, gid=self.gid))
            return len(probes) == 2
        with self.assertRaisesRegex(RotationError, "ROTATION_ROLLED_BACK"):
            activate(self.paths, new, gid=self.gid, restart=lambda unit: True, probe=probe)
        self.assertEqual(probes, [new, old])
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))

    def test_interrupted_marker_write_preserves_recoverable_state(self):
        # Simulate failure after a marker file is created but before its bytes
        # are written. Only a private temporary file may be incomplete.
        from unittest.mock import patch
        old = self.initial()
        new = self.staged(1)
        def partial_write(path, data, *, uid, gid, mode):
            if path.name.startswith(".rollback-target"):
                path.touch(mode=0o600)
                raise OSError("INTERRUPTED_WRITE")
            return _write(path, data, uid=uid, gid=gid, mode=mode)

        with patch("scripts.h15_presence_tls_rotation._write", side_effect=partial_write):
            with self.assertRaisesRegex(OSError, "INTERRUPTED_WRITE"):
                activate(self.paths, new, gid=self.gid,
                         restart=lambda u: True, probe=lambda **kw: True)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertFalse((self.paths.root / ".rollback-target").exists())
        self.assertEqual(list(self.paths.root.glob(".rollback-target-*")), [])
        self.assertEqual(recover(self.paths, gid=self.gid), "ROTATION=NO_PENDING_RECOVERY")
        self.assertEqual(activate(self.paths, new, gid=self.gid,
                                  restart=lambda u: True, probe=lambda **kw: True),
                         "ROTATION=PASS")

    def test_interrupted_marker_publication_does_not_block_retry(self):
        from unittest.mock import patch
        old = self.initial()
        new = self.staged(1)
        with patch("scripts.h15_presence_tls_rotation.os.replace",
                   side_effect=OSError("SIMULATED_RENAME_FAILURE")):
            with self.assertRaisesRegex(OSError, "SIMULATED_RENAME_FAILURE"):
                activate(self.paths, new, gid=self.gid,
                         restart=lambda u: True, probe=lambda **kw: True)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertFalse((self.paths.root / ".rollback-target").exists())
        self.assertEqual(activate(self.paths, new, gid=self.gid,
                                  restart=lambda u: True, probe=lambda **kw: True),
                         "ROTATION=PASS")

    def test_unverified_rollback_is_a_failure(self):
        old = self.initial()
        new = self.staged(1)
        with self.assertRaisesRegex(RotationError, "ROLLBACK_HEALTH_UNVERIFIED"):
            activate(self.paths, new, gid=self.gid, restart=lambda unit: False)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertTrue((self.paths.root / ".rollback-target").exists())

    def test_initial_migration_never_restarts_automatically(self):
        new = self.staged()
        calls = []
        with self.assertRaisesRegex(RotationError, "INITIAL_MIGRATION_REQUIRED"):
            activate(self.paths, new, gid=self.gid, restart=lambda u: calls.append(u))
        self.assertEqual(calls, [])

    def test_early_auto_is_noop(self):
        self.initial()
        calls = []
        self.assertEqual(auto(self.paths, gid=self.gid, restart=lambda u: calls.append(u)),
                         "ROTATION=NOT_DUE")
        self.assertEqual(calls, [])

    def test_auto_near_expiry_rotates_pending(self):
        self.initial()
        new = self.staged(1)
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=13)
        self.assertEqual(auto(self.paths, gid=self.gid, now=later,
                              restart=lambda unit: True, probe=lambda **kw: True),
                         "ROTATION=PASS")
        self.assertEqual(_active_name(self.paths, gid=self.gid), new)

    def test_auto_recovers_expired_but_trusted_active_with_valid_pending(self):
        old = self.initial()
        new = self.staged(1)
        at = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=20)
        self.assertEqual(auto(self.paths, gid=self.gid, now=at,
                              restart=lambda u: True, probe=lambda **kw: True),
                         "ROTATION=PASS")
        self.assertNotEqual(old, new)
        self.assertEqual(_active_name(self.paths, gid=self.gid), new)

    def test_auto_expired_but_tampered_active_fails_closed(self):
        old = self.initial()
        new = self.staged(1)
        key = self.paths.generations / old / "key.pem"
        key.write_bytes(self.certificates[1][1].read_bytes())
        at = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=20)
        restarted = []
        with self.assertRaisesRegex(RotationError, "ACTIVE_CERTIFICATE_INVALID"):
            auto(self.paths, gid=self.gid, now=at,
                 restart=lambda u: restarted.append(u) or True,
                 probe=lambda **kw: True)
        self.assertEqual(restarted, [])
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertEqual(_pending_name(self.paths, gid=self.gid), new)

    def test_auto_expired_leaf_with_failed_restart_keeps_rollback_marker(self):
        old = self.initial()
        self.staged(1)
        at = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=20)
        restarts = []
        def restart(unit):
            restarts.append(unit)
            return len(restarts) > 1
        with self.assertRaisesRegex(RotationError, "ROLLBACK_HEALTH_UNVERIFIED"):
            auto(self.paths, gid=self.gid, now=at,
                 restart=restart, probe=lambda **kw: False)
        self.assertEqual(restarts, ["hermes-device-fabric-pilot.service"])
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertTrue((self.paths.root / ".rollback-target").exists())

    def test_auto_requires_pending_candidate(self):
        self.initial()
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=13)
        with self.assertRaisesRegex(RotationError, "NEED_STAGED_PENDING_CANDIDATE"):
            auto(self.paths, gid=self.gid, now=later)

    def test_multiple_prior_generations_do_not_block_later_cycle(self):
        self.initial()
        one = self.staged(1)
        activate(self.paths, one, gid=self.gid, restart=lambda u: True,
                 probe=lambda **kw: True)
        two = self.staged(2)
        self.assertEqual(_pending_name(self.paths, gid=self.gid), two)

    def test_crash_marker_recovers_previous_cert(self):
        old = self.initial()
        new = self.staged(1)
        _write(self.paths.root / ".rollback-target", old.encode("ascii"),
               uid=self.paths.owner_uid, gid=self.gid, mode=0o600)
        _switch(self.paths, new)
        self.assertEqual(recover(self.paths, gid=self.gid, restart=lambda u: True,
                                 probe=lambda **kw: True), "ROTATION=RECOVERED")
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertFalse((self.paths.root / ".rollback-target").exists())

    def test_crash_recovery_quarantines_pending_instead_of_blind_retry(self):
        old = self.initial()
        new = self.staged(1)
        _write(self.paths.root / ".rollback-target", old.encode("ascii"),
               uid=self.paths.owner_uid, gid=self.gid, mode=0o600)
        _switch(self.paths, new)
        self.assertEqual(recover(self.paths, gid=self.gid,
                                 restart=lambda u: True, probe=lambda **kw: True),
                         "ROTATION=RECOVERED")
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=13)
        with self.assertRaisesRegex(RotationError, "NEED_STAGED_PENDING_CANDIDATE"):
            auto(self.paths, gid=self.gid, now=later,
                 restart=lambda u: True, probe=lambda **kw: True)

    def test_auto_recovers_crash_before_trying_new_candidate(self):
        old = self.initial()
        new = self.staged(1)
        _write(self.paths.root / ".rollback-target", old.encode("ascii"),
               uid=self.paths.owner_uid, gid=self.gid, mode=0o600)
        _switch(self.paths, new)
        calls = []
        self.assertEqual(auto(self.paths, gid=self.gid,
                              restart=lambda u: calls.append(u) or True,
                              probe=lambda **kw: True), "ROTATION=RECOVERED")
        self.assertEqual(len(calls), 1)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)

    def test_concurrent_rotation_lock_is_rejected(self):
        with _exclusive(self.paths):
            with self.assertRaisesRegex(RotationError, "ROTATION_ALREADY_RUNNING"):
                with _exclusive(self.paths):
                    pass

    def test_corrupted_leaf_is_rejected_without_changing_active(self):
        old = self.initial()
        bad = Path(self.tmp.name) / "corrupted.pem"
        bad.write_text("not a certificate", encoding="ascii")
        with self.assertRaises(PreflightError):
            stage(self.paths, leaf=bad, key=self.certificates[1][1], gid=self.gid)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))

    def test_path_traversal_active_pointer_is_rejected(self):
        self.initial()
        self.paths.active.unlink()
        self.paths.active.symlink_to("generations/../../../../tmp")
        with self.assertRaisesRegex(RotationError, "ACTIVE_POINTER_UNTRUSTED"):
            _active_name(self.paths, gid=self.gid)

    def test_restart_failure_then_recovery_restores_old_generation(self):
        old = self.initial()
        new = self.staged(1)
        restarts = []
        def restart(unit):
            restarts.append(unit)
            return len(restarts) == 2
        with self.assertRaisesRegex(RotationError, "ROTATION_ROLLED_BACK"):
            activate(self.paths, new, gid=self.gid,
                     restart=restart, probe=lambda **kw: True)
        self.assertEqual(restarts, ["hermes-device-fabric-pilot.service"] * 2)
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)
        self.assertFalse((self.paths.root / ".rollback-target").exists())

    def test_one_approved_ca_trusts_old_and_new_leaf_over_real_tls(self):
        # Identical client trust anchor accepts successive localhost leaves;
        # a deliberately wrong trust anchor fails closed.
        client = ssl.create_default_context(cafile=str(self.ca))
        client.check_hostname = True

        def handshake(cert, key, *, context, should_pass):
            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.load_cert_chain(str(cert), str(key))
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(5)
            port = listener.getsockname()[1]
            def serve():
                try:
                    with listener.accept()[0] as conn:
                        try:
                            with server_ctx.wrap_socket(conn, server_side=True):
                                pass
                        except (OSError, ssl.SSLError):
                            pass
                finally:
                    listener.close()
            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                if should_pass:
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                        with context.wrap_socket(sock, server_hostname="localhost") as tls:
                            self.assertIsNotNone(tls.getpeercert(binary_form=True))
                else:
                    with self.assertRaises(ssl.SSLError):
                        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
                            with context.wrap_socket(sock, server_hostname="localhost"):
                                pass
            finally:
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())

        handshake(*self.certificates[0], context=client, should_pass=True)
        handshake(*self.certificates[1], context=client, should_pass=True)
        wrong_trust = ssl.create_default_context(cafile=str(self.certificates[0][0]))
        handshake(*self.certificates[1], context=wrong_trust, should_pass=False)

    def test_wrong_ca_cannot_stage(self):
        (self.paths.root / "ca-public.pem").write_bytes(self.certificates[0][0].read_bytes())
        with self.assertRaises(PreflightError):
            self.staged()

    def test_mismatched_private_key_cannot_stage(self):
        leaf, _ = self.certificates[0]
        key = self.certificates[1][1]
        with self.assertRaisesRegex(PreflightError, "KEY_MISMATCH"):
            stage(self.paths, leaf=leaf, key=key, gid=self.gid)

    def test_no_san_cannot_stage(self):
        bare = Path(self.tmp.name) / "bare.pem"
        csr = Path(self.keys.name) / "0.csr"
        openssl("x509", "-req", "-in", str(csr), "-CA", str(self.ca),
                "-CAkey", str(self.ca_key), "-CAcreateserial",
                "-out", str(bare), "-days", "15")
        with self.assertRaisesRegex(PreflightError, "SAN_MISSING"):
            stage(self.paths, leaf=bare, key=self.certificates[0][1], gid=self.gid)

    def test_symlinked_ca_is_rejected(self):
        ca = self.paths.ca
        ca.unlink()
        ca.symlink_to(self.ca)
        with self.assertRaises(RotationError):
            self.staged()

    def test_mutable_root_is_rejected(self):
        os.chmod(self.paths.root, 0o770)
        with self.assertRaisesRegex(RotationError, "WRITABLE_BY_OTHERS"):
            self.staged()

    def test_untrusted_active_pointer_is_rejected(self):
        self.initial()
        self.paths.active.unlink()
        self.paths.active.symlink_to("/tmp/untrusted")
        with self.assertRaisesRegex(RotationError, "ACTIVE_POINTER_UNTRUSTED"):
            _active_name(self.paths, gid=self.gid)

    def test_changed_staged_leaf_is_rejected_before_restart(self):
        self.initial()
        name = self.staged(1)
        with open(self.paths.generations / name / "cert.pem", "ab") as f:
            f.write(b"\n")
        calls = []
        with self.assertRaisesRegex(RotationError, "GENERATION_CONTENT_MISMATCH"):
            activate(self.paths, name, gid=self.gid, restart=lambda u: calls.append(u))
        self.assertEqual(calls, [])

    def test_symlinked_staged_key_is_rejected(self):
        self.initial()
        name = self.staged(1)
        key = self.paths.generations / name / "key.pem"
        key.unlink()
        key.symlink_to(self.certificates[0][1])
        with self.assertRaisesRegex(RotationError, "GENERATION_FILE_PERMISSIONS"):
            activate(self.paths, name, gid=self.gid)

    def test_future_attime_rejects_expired_cert(self):
        leaf, key = self.certificates[0]
        later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=20)
        with self.assertRaises(PreflightError):
            check(self.ca, leaf, key, now=later)

    def test_orphaned_temp_symlink_cannot_block_crash_recovery(self):
        old = self.initial()
        new = self.staged(1)
        # This is a leftover deterministic tmp symlink from a killed process.
        stale = self.paths.root / (".active-" + old)
        stale.symlink_to("generations/" + old)
        _write(self.paths.root / ".rollback-target", old.encode("ascii"),
               uid=self.paths.owner_uid, gid=self.gid, mode=0o600)
        _switch(self.paths, new)
        self.assertEqual(recover(self.paths, gid=self.gid,
                                 restart=lambda unit: True,
                                 probe=lambda **kw: True), "ROTATION=RECOVERED")
        self.assertEqual(_active_name(self.paths, gid=self.gid), old)

    def test_not_yet_valid_ca_or_leaf_fails_at_evaluation_time(self):
        leaf, key = self.certificates[0]
        before_issuance = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=2)
        with self.assertRaises(PreflightError):
            check(self.ca, leaf, key, now=before_issuance)

    def test_real_loopback_tls_probe_checks_actual_der_not_only_ca(self):
        cert, key = self.certificates[0]
        wrong_cert, _ = self.certificates[1]
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(4)
        server.settimeout(5)

        def serve():
            try:
                for _ in range(2):
                    conn, _ = server.accept()
                    try:
                        with ctx.wrap_socket(conn, server_side=True):
                            pass
                    except (OSError, ssl.SSLError):
                        pass
            finally:
                server.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        port = server.getsockname()[1]
        self.assertTrue(_probe(ca=self.ca, leaf=cert, port=port))
        self.assertFalse(_probe(ca=self.ca, leaf=wrong_cert, port=port))
        thread.join(timeout=6)
        self.assertFalse(thread.is_alive())


    def test_bounded_probe_retry_is_independent_of_os_startup_speed(self):
        # The production VPS' isolated systemd test namespace may have a
        # different socket scheduling time than GitHub CI. Test the retry
        # state machine deterministically; a separate test below proves a
        # genuine loopback TLS handshake and exact leaf identity.
        from unittest.mock import MagicMock
        cert, _ = self.certificates[0]
        # Synthetic retry semantics do not spawn OpenSSL. The independent
        # real-loopback test verifies actual DER extraction and CA checks.
        expected = b"synthetic-leaf-der"
        fake_sock = MagicMock()
        fake_ctx = MagicMock()
        channel = fake_ctx.wrap_socket.return_value.__enter__.return_value
        channel.getpeercert.return_value = expected
        channel.version.return_value = "TLSv1.3"
        failures = [ConnectionRefusedError("startup pending") for _ in range(4)]
        with patch("scripts.h15_presence_tls_rotation._probe_loopback",
                   side_effect=failures + [fake_sock]) as connect, patch(
                   "scripts.h15_presence_tls_rotation._probe_tls_context",
                   return_value=fake_ctx) as create_context, patch(
                   "scripts.h15_presence_tls_rotation._probe_expected_der",
                   return_value=expected) as read_der, patch(
                   "scripts.h15_presence_tls_rotation._probe_retry_pause") as sleep:
            self.assertTrue(_probe(ca=self.ca, leaf=cert, port=38177))
            self.assertEqual(connect.call_count, 5)
            self.assertEqual(sleep.call_count, 4)
            create_context.assert_called_once_with(self.ca)
            read_der.assert_called_once_with(cert)
            connect.assert_called_with(38177)
            fake_ctx.wrap_socket.assert_called_once()
            self.assertEqual(fake_ctx.wrap_socket.call_args.kwargs["server_hostname"],
                             "localhost")
            channel.getpeercert.assert_called_once_with(binary_form=True)

    def test_probe_ca_context_requires_hostname_and_certificate_verification(self):
        # This test actually runs the stdlib SSLContext constructor; unlike
        # the retry simulation it never replaces the global ssl module.
        ctx = _probe_tls_context(self.ca)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_probe_times_out_without_weakened_tls_or_unbounded_retries(self):
        cert, _ = self.certificates[0]
        with patch("scripts.h15_presence_tls_rotation._probe_loopback",
                   side_effect=ConnectionRefusedError("synthetic outage")) as connect, patch(
                   "scripts.h15_presence_tls_rotation._probe_retry_pause") as sleep:
            self.assertFalse(_probe(ca=self.ca, leaf=cert, port=38177))
            self.assertEqual(connect.call_count, 8)
            self.assertEqual(sleep.call_count, 7)


if __name__ == "__main__":
    unittest.main()
