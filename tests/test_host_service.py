import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch, Mock
import uuid
from contextlib import contextmanager

from device_fabric import host_service as service, native_owner_issuer as owner
from device_fabric import native_effect_grants as grants
from scripts import hc2_service, hc4_scm, hc4_runtime, hc_owner_broker


class Lifecycle(unittest.TestCase):
    def test_idle_renews_closes_and_failure_stops(self):
        stop = Mock()
        stop.is_set.return_value = False
        stop.wait.return_value = False
        events = []

        @contextmanager
        def acquire():
            events.append("open")
            try:
                yield 42
            finally:
                events.append("close")

        dispatch = Mock(side_effect=["idle_timeout", "call_budget_exhausted", OSError()])
        with self.assertRaises(OSError):
            service._sessions(stop, acquire, dispatch)
        self.assertEqual(events, ["open", "close"] * 3)
        self.assertEqual(dispatch.call_count, 3)

    def test_denials_precede_secrets(self):
        acquire = Mock()
        with patch.object(service.host_worker, "_linux_unit", return_value=False):
            with self.assertRaises(service.ServiceDenied):
                service.linux_service(threading.Event(), acquire, uid=42, gid=42, broker_uid=0)
        with patch.object(hc4_scm, "_identity", return_value=False):
            self.assertEqual(hc4_scm.dispatch(acquire), 1)
        with patch.object(hc4_runtime, "_identity", return_value=False):
            with self.assertRaises(service.ServiceDenied), hc4_runtime.acquire():
                self.fail()
        acquire.assert_not_called()
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(hc_owner_broker.main(), 1)

    @unittest.skipUnless(sys.platform == "linux", "SO_PEERCRED")
    def test_peer_rejects_same_user_or_unknown_identity(self):
        a, b = socket.socketpair()
        with a, b:
            for uid in (0, os.geteuid(), os.geteuid()+1, True):
                with self.assertRaises(service.ServiceDenied):
                    service._peer(a, uid)

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "non-root")
    def test_exact_probe(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            meta = root.stat()
            _, payload = hc2_service.probe(os.geteuid(), meta.st_dev, meta.st_ino)
            from device_fabric.linux_native_process import _request
            argv, _ = _request(payload)
            for data, code in ((b"before", 7), (b"after", 0)):
                (root / "hc2-probe.txt").write_bytes(data)
                (root / "hc2-probe.txt").chmod(0o600)
                self.assertEqual(subprocess.run(argv, cwd=root, timeout=5).returncode, code)
            for index in (-1, -2, -3, -4):
                bad = argv.copy()
                bad[index] = "0"
                self.assertEqual(subprocess.run(bad, cwd=root, timeout=5).returncode, 125)
            marker = root / "hc2-probe.txt"
            marker.chmod(0o644)
            self.assertEqual(subprocess.run(argv, cwd=root, timeout=5).returncode, 125)
            marker.unlink()
            marker.symlink_to("/dev/null")
            self.assertEqual(subprocess.run(argv, cwd=root, timeout=5).returncode, 125)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux issuer")
class Broker(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.device = "hc2-lin-" + uuid.uuid4().hex
        self.config = owner.LocalOwnerIssuerConfig(Path(tmp.name), "owner-h454-test",
            self.device, frozenset({"hermes"}), os.urandom(48), os.urandom(48))
        self.revoked = False
        self.broker = self.create()
        self.args = (self.device, "process_run", "", b"exact")

    def create(self):
        return service.DecisionBroker(self.config, revoked=lambda: self.revoked)

    def ticket(self, device=None):
        now = int(time.time())
        effect = grants.NativeEffect(grants.SCHEMA, device or self.device, "hermes",
            str(uuid.uuid4()), "process_run", "", hashlib.sha256(b"exact").hexdigest(), now+90)
        return owner.seal_owner_decision(owner.OwnerDecision(owner.SCHEMA, self.config.owner_id,
            now, effect), authority_key=self.config.authority_verifier_key)

    def test_wrong_ticket_or_request(self):
        for ticket in (b"bad", self.ticket("hc2-lin-"+uuid.uuid4().hex)):
            with self.assertRaises(ValueError):
                self.broker.submit(ticket)
        ticket = self.ticket()
        self.broker.submit(ticket)
        with self.assertRaises(ValueError):
            self.broker.submit(ticket)
        with self.assertRaises(ValueError):
            self.broker._take(*self.args[:-1], b"changed")
        self.assertEqual(self.broker._take(*self.args), ticket)
        with self.assertRaises(ValueError):
            self.broker._take(*self.args)

    def test_revocation_removes_pending(self):
        self.broker.submit(self.ticket())
        self.revoked = True
        with self.assertRaises(ValueError):
            self.broker._take(*self.args)
        self.revoked = False
        with self.assertRaises(ValueError):
            self.broker._take(*self.args)

    def test_receipt_not_reissued_on_restart(self):
        ticket = self.ticket()
        for attempt in range(2):
            broker = self.create()
            broker.submit(ticket)
            signed = broker._take(*self.args)
            if attempt:
                with self.assertRaises(ValueError):
                    broker._issuer.issue(signed, b"exact")
            else:
                self.assertTrue(broker._issuer.issue(signed, b"exact"))

    def test_dynamic_authority_absent_or_wrong_scope(self):
        for result in (OSError(), self.ticket("hc4-win-" + uuid.uuid4().hex)):
            authority = Mock(side_effect=[result])
            broker = service.DecisionBroker(self.config, revoked=lambda: False, authority=authority)
            with self.assertRaises((ValueError, OSError)):
                broker._take(*self.args)
            authority.assert_called_once_with(*self.args)
            self.assertFalse(broker._pending)

    def test_real_wire_signed_and_replay_refusal(self):
        from device_fabric.host_protocol import OwnerPipe
        from concurrent.futures import ThreadPoolExecutor
        ticket = self.ticket()
        for attempt in range(2):
            broker = self.create()
            broker.submit(ticket)
            client, server = socket.socketpair()
            stop = threading.Event()
            with ThreadPoolExecutor(1) as pool, client, server, patch.object(service, "_peer"):
                future = pool.submit(broker.serve, server, stop=stop, worker_uid=120)
                try:
                    if attempt:
                        with self.assertRaises(ValueError):
                            OwnerPipe(client).request(*self.args)
                        with self.assertRaises(ValueError):
                            future.result(2)
                    else:
                        self.assertTrue(OwnerPipe(client).request(*self.args))
                        stop.set()
                        future.result(2)
                finally:
                    stop.set()

    def test_owner_refusal_then_independent_request(self):
        from concurrent.futures import ThreadPoolExecutor
        from device_fabric.host_protocol import OwnerPipe, OwnerRefused, REFUSED
        answers = iter([REFUSED, self.ticket()])
        broker = service.DecisionBroker(self.config, revoked=lambda: False,
                                        authority=lambda *args: next(answers))
        client, server = socket.socketpair()
        stop = threading.Event()
        with ThreadPoolExecutor(1) as pool, client, server, patch.object(service, "_peer"):
            future = pool.submit(broker.serve, server, stop=stop, worker_uid=120)
            try:
                pipe = OwnerPipe(client)
                with self.assertRaises(OwnerRefused):
                    pipe.request(*self.args)
                self.assertTrue(pipe.request(*self.args))
            finally:
                stop.set()
            future.result(2)
