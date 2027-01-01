"""Disposable decision links only. No listener, owner account, live key or terminal."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

from device_fabric import host_decision_bridge as bridge, host_protocol as protocol
from device_fabric import native_effect_grants as grants, native_owner_issuer as owner
from device_fabric import windows_host_session as host
from scripts.h15_native_effect_receipts import inspect
from tests import test_hc4_windows_host_session as windows


def _certificates(root):
    def run(*cmd):
        subprocess.run(["openssl", *cmd], check=True, cwd=root, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)

    run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", "ca.key", "-out", "ca.crt", "-days", "1",
        "-subj", "/CN=hc4-test", "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for role, name in (("server", bridge.AUTHORITY), ("client", "hc4-fixture")):
        run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-keyout", role+".key", "-out", role+".csr", "-subj", "/CN="+name)
        (root / "extensions").write_text(
            f"subjectAltName=DNS:{name}\nextendedKeyUsage={role}Auth\n", encoding="ascii")
        run("x509", "-req", "-in", role+".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
            "-CAcreateserial", "-out", role+".crt", "-days", "1", "-extfile", "extensions")


class LinkFixture(windows.HostFixture):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.keys = Path(tmp.name)
        _certificates(cls.keys)

    def setUp(self):
        super().setUp()
        self.device = self.config.device_id
        self.pool = ThreadPoolExecutor(max_workers=3)
        self.addCleanup(self.pool.shutdown)
        self.agent, self.local = socket.socketpair()
        self.addCleanup(self.agent.close)
        self.addCleanup(self.local.close)
        self.pipe = protocol.OwnerPipe(self.agent)
        self.client = self.peer("client")
        self.server = self.peer("server")
        self.calls = []

    def peer(self, role):
        raw = ssl.PEM_cert_to_DER_cert((self.keys / (role+".crt")).read_text())
        return bridge.DecisionPeer(self.device, hashlib.sha256(raw).digest())

    def connect(self, *, mutual=True, application=bridge.ALPN):
        def context(server):
            purpose = ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
            ctx = ssl.SSLContext(purpose)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_verify_locations(cafile=self.keys / "ca.crt")
            ctx.set_alpn_protocols([application])
            if not server or mutual:
                ctx.verify_mode = ssl.CERT_REQUIRED
            role = "server" if server else "client"
            ctx.load_cert_chain(self.keys / (role+".crt"), self.keys / (role+".key"))
            return ctx

        one, two = socket.socketpair()
        for sock in (one, two):
            self.addCleanup(sock.close)
            sock.settimeout(4)
        tls = self.pool.submit(context(True).wrap_socket, one, server_side=True)
        self.up = context(False).wrap_socket(two, server_hostname=bridge.AUTHORITY)
        self.addCleanup(self.up.close)
        self.down = tls.result(timeout=5)
        self.addCleanup(self.down.close)


class LinkTests(LinkFixture):
    """Actual client TLS and socketpair, opaque reply from a disposable peer."""

    def test_local_pipe_forwards_exact_payload(self):
        self.connect()
        task = self.pool.submit(bridge.forward_windows_decision, self.local, self.up, peer=self.server)
        result = self.pool.submit(self.pipe.request, self.device, "process_run", "", b"fixture")
        self.client.check(self.down, server=True)
        raw = protocol._receive(self.down, time.monotonic() + 4, 65536)
        self.assertEqual(protocol._decision_request(raw, self.device), ("process_run", "", b"fixture"))
        self.down.sendall((5).to_bytes(4, "big") + b"reply")
        self.assertEqual(result.result(timeout=5), b"reply")
        task.result(timeout=5)

    def test_inheritable_transport_refused(self):
        self.connect()
        self.up.set_inheritable(True)
        with self.assertRaisesRegex(ValueError, "host_forward_denied"):
            bridge.forward_windows_decision(self.local, self.up, peer=self.server)
        self.assertEqual(self.local.fileno(), -1)

    def test_bad_frame_rejected_locally(self):
        self.connect()
        self.agent.sendall((65537).to_bytes(4, "big"))
        with self.assertRaisesRegex(ValueError, "host_forward_denied"):
            bridge.forward_windows_decision(self.local, self.up, peer=self.server)
        self.assertEqual(self.local.fileno(), -1)

    def test_wrong_device_on_local_side_never_sent(self):
        self.connect()
        task = self.pool.submit(bridge.forward_windows_decision, self.local, self.up, peer=self.server)
        with self.assertRaisesRegex(ValueError, "host_decision_denied"):
            self.pipe.request("hc4-win-" + "0"*32, "process_run", "", b"request")
        with self.assertRaisesRegex(ValueError, "host_forward_denied"):
            task.result(timeout=5)
        self.assertEqual(self.up.fileno(), -1)

    def test_server_pin_rejected_before_forward(self):
        self.connect()
        with self.assertRaisesRegex(ValueError, "host_forward_denied"):
            bridge.forward_windows_decision(self.local, self.up,
                peer=replace(self.server, certificate_sha256=bytes(32)))
        self.assertEqual(self.local.fileno(), -1)
        self.assertEqual(self.up.fileno(), -1)

    def test_application_mismatch_refused(self):
        self.connect(application="other")
        with self.assertRaisesRegex(ValueError, "host_forward_denied"):
            bridge.forward_windows_decision(self.local, self.up, peer=self.server)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0,
                     "the independent issuer runs under a limited Linux identity")
class DecisionTests(LinkFixture):
    def setUp(self):
        super().setUp()
        self.state = self.root.parent / "issuer"
        self.state.mkdir(mode=0o700)
        self.authority = os.urandom(48)
        self.cfg = owner.LocalOwnerIssuerConfig(self.state, "owner-test", self.device,
                    self.config.projects, self.authority, self.config.verifier_key)
        self.issuer = owner.NativeOwnerGrantIssuer(self.cfg, is_device_revoked=lambda: self.revoked)

    def test_raw_owner_socket_refuses_windows_before_lookup(self):
        raw = (b'{"schema":"hermes-host-decision-v1","device":"' + self.device.encode("ascii") +
               b'","project":"hermes","action":"process_run","relative":"","payload":"eA=="}')
        self.assertEqual(protocol._decision_request(raw, self.device), ("process_run", "", b"x"))
        self.agent.sendall(len(raw).to_bytes(4, "big") + raw)
        with self.assertRaisesRegex(ValueError, "host_approval_denied"):
            protocol.serve_decision(self.local, device=self.device, issuer=self.issuer,
                                    lookup_ticket=lambda *key: self.calls.append(key))
        self.assertEqual(self.calls, [])
        self.assertEqual(self.local.fileno(), -1)

    def ticket(self, body, *, action="process_run", relative="", device=None):
        now = int(time.time())
        uid = str(uuid.uuid4())
        effect = grants.NativeEffect(grants.SCHEMA, device or self.device, "hermes", uid,
                action, relative, hashlib.sha256(body).hexdigest(), now + 90)
        return uid, owner.seal_owner_decision(
            owner.OwnerDecision(owner.SCHEMA, self.cfg.owner_id, now, effect),
            authority_key=self.authority)

    def launch(self, approved):
        def lookup(*key):
            self.calls.append(key)
            return approved

        far = self.pool.submit(bridge.serve_windows_decision, self.down, peer=self.client,
                               issuer=self.issuer, lookup_ticket=lookup)
        near = self.pool.submit(bridge.forward_windows_decision, self.local, self.up, peer=self.server)
        return far, near

    def test_signed_start_and_input_with_separate_receipts_and_no_replay(self):
        self.connect()
        cmd = {"shell": "powershell", "command": "[Console]::ReadLine()"}
        with patch.object(host, "restricted_service_token", return_value=True), \
                patch.object(host, "_system_directory", return_value=self.scratch), \
                patch.object(host, "AppContainerTerminal", windows.Job):
            session = self.broker([(cmd["shell"], cmd["command"])])
            try:
                for tool, args in [(host.START, cmd), (host.INPUT, {"input": "test"})]:
                    body = session.payload(tool, args)
                    uid, approved = self.ticket(body)
                    far, near = self.launch(approved)
                    reply = session.relay_call(self.channel, tool, args if tool == host.START else
                        {**args, "pid": pid}, request_grant=lambda payload:
                            self.pipe.request(self.device, "process_run", "", payload))
                    far.result(timeout=5)
                    near.result(timeout=5)
                    pid = reply["pid"]
                    self.assertEqual((reply["status"], reply["operation_id"]), ("accepted", uid))
                    self.assertEqual(self.calls[-1], (self.device, "process_run", "", body))
                    for folder in (self.state, self.config.state_directory):
                        self.assertEqual(inspect(folder, uid), "completed")
                self.assertEqual(session._terminal.input, [b"test\r\n"])
                self.denied(approved, body)
                self.assertEqual(session._terminal.input, [b"test\r\n"])
            finally:
                session.close()

    def denied(self, ticket, body):
        far, near = self.launch(ticket)
        with self.assertRaisesRegex(ValueError, "host_decision_denied"):
            self.pipe.request(self.device, "process_run", "", body)
        for future, name in [(near, "host_forward_denied"), (far, "host_approval_denied")]:
            with self.assertRaisesRegex(ValueError, name):
                future.result(timeout=5)

    def test_same_payload_wrong_action_refused_before_consumption(self):
        self.connect()
        uid, ticket = self.ticket(b"request", action="file_edit", relative="hc2-probe.txt")
        self.denied(ticket, b"request")
        self.assertFalse(list(self.state.iterdir()))

    def test_revocation_refuses_ticket_before_claim(self):
        self.connect()
        _, approved = self.ticket(b"request")
        self.revoked = True
        self.denied(approved, b"request")
        self.assertFalse(list(self.state.iterdir()))

    def test_client_pin_rejected_before_ticket_lookup(self):
        self.connect()
        self.client = replace(self.client, certificate_sha256=bytes(32))
        with self.assertRaisesRegex(ValueError, "host_approval_denied"):
            bridge.serve_windows_decision(self.down, peer=self.client, issuer=self.issuer,
                                           lookup_ticket=self.fail)
        self.assertEqual(self.down.fileno(), -1)

    def test_server_requires_client_authentication(self):
        self.connect(mutual=False)
        with self.assertRaisesRegex(ValueError, "host_approval_denied"):
            bridge.serve_windows_decision(self.down, peer=self.client, issuer=self.issuer,
                                           lookup_ticket=self.fail)

    def test_hc2_exact_marker_ticket_and_refusal_of_cross_action(self):
        device = "hc2-lin-" + uuid.uuid4().hex
        issuer = owner.NativeOwnerGrantIssuer(replace(self.cfg, device_id=device),
                                               is_device_revoked=lambda: False)
        uid, ticket = self.ticket(b"approved", action="file_edit", relative="hc2-probe.txt",
                                  device=device)
        for wrong in [(device, "hermes", "process_run", ""),
                      (device, "hermes", "file_edit", "wrong.txt"),
                      (self.device, "hermes", "file_edit", "hc2-probe.txt"),
                      (device, "other", "file_edit", "hc2-probe.txt")]:
            with self.assertRaises(owner.OwnerIssuerDenied):
                issuer.issue(ticket, b"approved", expected_scope=wrong)
        self.assertFalse(list(self.state.iterdir()))
        issuer.issue(ticket, b"approved",
                     expected_scope=(device, "hermes", "file_edit", "hc2-probe.txt"))
        self.assertEqual(inspect(self.state, uid), "completed")
