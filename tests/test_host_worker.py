"""Owner-bound host sessions with real admission, journal and Linux child."""
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import os
import socket
import time
import unittest
from unittest.mock import patch
import uuid

from device_fabric import host_worker as worker, host_protocol as protocol
from device_fabric import native_brc_enrollment as enrollment
from device_fabric import native_owner_issuer as owner
from device_fabric import native_effect_grants as grants
from device_fabric import windows_personal_commander_transport as transport
from device_fabric.linux_host_profile import PROBE, edit_payload
from tests import test_hc2_linux_host_profile as linux
from tests import test_h454_native_brc_enrollment as pairing
from tests.host_wire import call, link, result, wire
from tests.test_windows_personal_commander_transport import TOKEN
from tests import test_hc4_windows_host_session as windows

RUN = {"command": "hermes-test", "timeout_ms": 4000}
EDIT = {"file_path": PROBE, "old_string": "before", "new_string": "after"}


class HostEnrollmentTests(unittest.TestCase):
    def test_hc4_dedicated_loopback_no_personal_fallback(self):
        tls = worker.tls
        scm = tls.PrivateRelay("hc4", "a" * 40, tls.HC4_LOOPBACK, b"fixture")
        personal = replace(scm, target="windows", relay_ipv4=tls.WINDOWS_LOOPBACK)
        with patch.object(tls.socket, "create_connection", side_effect=ConnectionRefusedError) as dial:
            for config, port in ((scm, 38195), (personal, 38184)):
                with self.assertRaises(ConnectionRefusedError):
                    tls._raw_socket(config, 8)
                dial.assert_called_once_with(("127.0.0.1", port), timeout=8)
                dial.reset_mock()
            for invalid in (replace(scm, target="windows"), replace(scm, target="hermes-vps"),
                            replace(scm, relay_ipv4=tls.WINDOWS_LOOPBACK),
                            replace(scm, relay_ipv4="172.21.1.1"),
                            replace(scm, relay_ipv4=tls.UNIX_ENDPOINT)):
                with self.assertRaises(tls.PrivateTLSDenied):
                    tls._raw_socket(invalid, 8)
            dial.assert_not_called()

    def test_owner_bound_id_and_platform_no_legacy_credentials(self):
        for target, prefix in [("hc2", "hc2-lin-"), ("hc4", "hc4-win-")]:
            device = prefix + "7" * 32
            issued = {**pairing.grant("windows"), "device_id": device}
            post = lambda *_: (200, pairing.enc(pairing.pending()))
            with self.assertRaises(enrollment.EnrollmentDenied):
                enrollment.start(target, post=post)
            pending = protocol.start(target, post=post)

            def poll(path, body):
                self.assertEqual(path, "/device/poll")
                self.assertEqual(json.loads(body), {"name": protocol.PROFILES[target][1],
                    "platform": protocol.PROFILES[target][2], "device_code": pending.device_code})
                return 200, pairing.enc(issued)

            paired = protocol.poll(pending, post=poll, expected_ws_url=issued["ws_url"])
            self.assertEqual(paired.device_id, device)
            for wrong in ("windows", "hermes-vps"):
                with self.assertRaises(enrollment.EnrollmentDenied):
                    protocol.poll(pending, post=lambda *_: (200, pairing.enc(pairing.grant(wrong))),
                                    expected_ws_url=issued["ws_url"])

    def test_hosts_cannot_opt_in_to_personal_settings_or_unbound_clients(self):
        for target, prefix in [("hc2", "hc2-lin-"), ("hc4", "hc4-win-")]:
            for changes in ({"host_client": None}, {"config_roots": ("bad",)},
                            {"tools": protocol.tools("hc4" if target == "hc2" else "hc2")},):
                args = dict(device_id=prefix + "f" * 32, bearer=TOKEN, tools=protocol.tools(target),
                            target=target, host_client="fixture", claim_call=lambda _: True,
                            dispatch=lambda *_: {}, is_active=lambda: True)
                connected = []
                with self.assertRaises(transport.PersonalTransportDenied):
                    transport.run_session(connector=lambda *_a, **_kw: connected.append(1),
                                          **{**args, **changes})
                self.assertFalse(connected)


@unittest.skipUnless(linux.sys.platform == "linux" and os.geteuid() != 0
                     and linux.platform.machine().lower() in ("x86_64", "aarch64"),
                     "unprivileged Linux only")
class LinuxWireTests(unittest.TestCase):
    def setUp(self):
        fixture = linux.LinuxProfileTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.pin = replace(fixture.pin, tests=frozenset({fixture.test}))
        self.policy, self.marker, self.request = fixture.policy, fixture.marker, fixture.test
        self.config = replace(fixture.config, device_id="hc2-lin-" + uuid.uuid4().hex)
        worker.PersonalReplay(self.config.state_directory, create=True)
        client, self.server = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(self.server.close)
        self.link = link(self.config, client)
        self.configure_unit()

    def configure_unit(self):
        """Only the disposable systemd suite supplies a real service context."""
        mock = patch.object(worker, "_linux_unit", return_value=True)
        self.isolated = mock.start()
        self.addCleanup(mock.stop)

    def serve(self, frames, **kwargs):
        with wire(frames, **kwargs) as (ws, connect):
            self.assertEqual(worker.run_linux(self.link, pin=self.pin, gid=os.getegid(),
                                              policy=self.policy, connect=connect), "idle_timeout")
            self.assertEqual(ws.sent[0]["device"]["name"], protocol.PROFILES["hc2"][1])
            return [result(item) for item in ws.sent[1:]]

    def test_signed_owner_decisions_and_real_file_and_test_over_frames(self):
        state = self.config.state_directory.parent / "issuer"
        state.mkdir(mode=0o700)
        key = os.urandom(48)
        cfg = owner.LocalOwnerIssuerConfig(state, "owner-h454-test", self.config.device_id,
            self.config.projects, key, self.config.verifier_key)
        issuer = owner.NativeOwnerGrantIssuer(cfg, is_device_revoked=lambda: False)
        approved = []
        for action, path, payload in (("process_run", "", self.request),
                                      ("file_edit", PROBE, edit_payload(b"before", b"after")),
                                      ("process_run", "", self.request)):
            now = int(time.time())
            effect = grants.NativeEffect(grants.SCHEMA, cfg.device_id, "hermes", str(uuid.uuid4()),
                action, path, hashlib.sha256(payload).hexdigest(), now + 90)
            ticket = owner.seal_owner_decision(owner.OwnerDecision(owner.SCHEMA, cfg.owner_id, now,
                                                                   effect), authority_key=key)
            approved.append(((cfg.device_id, action, path, payload), ticket))

        def lookup(*key):
            expected, ticket = approved.pop(0)
            self.assertEqual(key, expected)
            return ticket

        def broker():
            for _ in range(3):
                protocol.serve_decision(self.server, device=cfg.device_id, issuer=issuer,
                                        lookup_ticket=lookup)

        frames = [call("get_file_info", {"path": PROBE}), call("read_file", {"path": PROBE}),
                  call("start_process", RUN), call("edit_block", EDIT),
                  call("start_search", {"path": ".", "pattern": "after", "searchType": "content"}),
                  call("start_process", RUN)]
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = pool.submit(broker)
            try:
                replies = self.serve(frames)
            finally:
                self.link.owner.channel.close()
            task.result(timeout=3)
        self.assertFalse(approved)
        actual = self.marker.parent.stat()
        expected = hashlib.sha256(f"hc2:{actual.st_dev}:{actual.st_ino}".encode("ascii")).hexdigest()
        self.assertEqual({reply["root_binding_sha256"] for reply in replies}, {expected})
        self.assertEqual(base64.b64decode(replies[1]["result"]["data"]), b"before")
        self.assertEqual((replies[2]["exit_code"], replies[3]["status"], replies[5]["exit_code"]),
                         (7, "replaced", 0))
        self.assertEqual(replies[4]["result"]["matches"], [{"path": PROBE, "line": 1}])
        self.assertEqual(self.marker.read_bytes(), b"after")
        with self.assertRaises(transport.PersonalTransportDenied):
            self.serve([frames[3]])

    def test_client_mismatch_and_unreviewed_arguments_never_request_approval(self):
        for msg in [call("edit_block", EDIT, client="foreign"),
                    call("edit_block", {**EDIT, "grant": "spoof"}),
                    call("start_process", {**RUN, "command": "other"}),
                    call("start_process", {**RUN, "timeout_ms": 3000}),
                    call("read_file", {"path": "../other"}),
                    call("get_file_info", {"path": PROBE, "deviceId": self.config.device_id})]:
            with patch.object(protocol.OwnerPipe, "request") as take:
                with self.assertRaises(transport.PersonalTransportDenied):
                    self.serve([msg])
                take.assert_not_called()
        self.assertEqual(self.marker.read_bytes(), b"before")

    def test_denial_latches_and_unverified_host_never_opens_connection(self):
        with patch.object(worker, "_query_status", side_effect=[None, True]) as status:
            live = worker._Live(self.link, "hc2")
            self.assertTrue(live.revoked())
            self.assertFalse(live.active())
            self.assertEqual(status.call_count, 1)
        self.isolated.return_value = False
        with self.assertRaisesRegex(ValueError, "host_unit_denied"):
            self.serve([])
        for relay in (replace(self.link.relay, relay_ipv4="127.0.0.1"),
                      replace(self.link.relay, target="yfc-vps")):
            with self.assertRaises(ValueError):
                worker._Live(replace(self.link, relay=relay), "hc2")

    def test_no_effect_if_device_revoked_during_approval(self):
        active = [True]

        def take(*_):
            active[0] = False
            return b"untrusted"

        with patch.object(protocol.OwnerPipe, "request", side_effect=take) as requested, \
                patch("device_fabric.linux_host_profile.LinuxHostProfile.edit_probe") as edit:
            with self.assertRaises(transport.PersonalTransportDenied):
                self.serve([call("edit_block", EDIT)], active=lambda *_: active[0])
            requested.assert_called_once()
            edit.assert_not_called()


class WindowsWireTests(windows.HostFixture):
    def test_hc4_rejects_legacy_personal_route_before_status_or_connect(self):
        host = link(self.config)
        for relay in (replace(host.relay, target="windows", relay_ipv4=worker.tls.WINDOWS_LOOPBACK),
                      replace(host.relay, target="windows"),
                      replace(host.relay, relay_ipv4=worker.tls.WINDOWS_LOOPBACK)):
            with self.assertRaises(ValueError):
                worker._Live(replace(host, relay=relay), "hc4")

    def setUp(self):
        super().setUp()
        worker.PersonalReplay(self.config.state_directory, create=True)
        info = self.root.stat()
        self.pin = windows.host.WindowsHostPin(self.root, info.st_dev, info.st_ino, 1,
            self.scratch, self.desktop, frozenset({("cmd", "echo allowed")}))
        self.jobs = []

        def start(*args, **kwargs):
            self.jobs.append(windows.Job(*args, **kwargs))
            return self.jobs[-1]

        for mock in (patch.object(windows.host, "restricted_service_token", return_value=True),
                     patch.object(windows.host, "_system_directory", return_value=self.scratch),
                     patch.object(windows.host, "AppContainerTerminal", side_effect=start),
                     patch.object(worker, "windows_acl_digest", return_value=b"x" * 32)):
            mock.start()
            self.addCleanup(mock.stop)
        self.start = call("start_process", {"shell": "cmd", "command": "echo allowed"})

    def serve(self, frames, verified=True):
        with wire(frames) as (ws, connect):
            worker.run_windows(link(self.config), connect=connect, pin=self.pin,
                               acl_pins=(b"x" * 32,) * 3, service_verified=lambda: verified)
            return ws

    def test_disconnect_and_foreign_client_close_job(self):
        def sign(device, action, relative, payload):
            return windows.grant(self.config, payload)

        with patch.object(protocol.OwnerPipe, "request", side_effect=sign) as take:
            ws = self.serve([self.start])
            self.assertEqual(result(ws.sent[1])["status"], "accepted")
            actual = self.root.stat()
            digest = hashlib.sha256(f"hc4:{actual.st_dev}:{actual.st_ino}".encode("ascii")).hexdigest()
            self.assertEqual(result(ws.sent[1])["root_binding_sha256"], digest)
            self.assertTrue(self.jobs[-1].closed.is_set())
            with self.assertRaises(transport.PersonalTransportDenied):
                self.serve([call("start_process", self.start["args"]),
                            call("interact_with_process", {"input": "blocked", "pid": 1}, "other")])
            self.assertEqual(take.call_count, 2)
            self.assertTrue(self.jobs[-1].closed.is_set())

    def test_refuse_acl_drift_and_spoofed_grant(self):
        with patch.object(worker, "windows_acl_digest", return_value=b"z" * 32):
            with self.assertRaisesRegex(ValueError, "host_service_denied"):
                self.serve([self.start])
        with self.assertRaisesRegex(ValueError, "host_service_denied"):
            self.serve([self.start], verified=False)
        with patch.object(protocol.OwnerPipe, "request") as take:
            with self.assertRaises(transport.PersonalTransportDenied):
                self.serve([call("start_process", {**self.start["args"], "local_grant": "forged"})])
            take.assert_not_called()


class StatusProxyTests(unittest.TestCase):
    def test_existing_scm_proxy_and_new_host_status(self):
        import shutil
        import subprocess
        import tempfile
        from pathlib import Path
        from scripts.h371_scm_proxy_candidate import build_hosts, build_rearmable
        node = shutil.which("node")
        if not node:
            self.skipTest("node is unavailable")
        scripts = Path(__file__).resolve().parents[1] / "scripts"
        source = (scripts / "h454_wss_relay_proxy.mjs").read_bytes().replace(b"\r\n", b"\n")
        original = build_rearmable(source)
        with tempfile.TemporaryDirectory() as working:
            target = Path(working) / "proxy.mjs"
            target.write_bytes(build_hosts(source))
            shutil.copyfile(scripts / "h371_scm_route.mjs", target.with_name("h371_scm_route.mjs"))
            outcome = subprocess.run([node, str(scripts / "h454_wss_personal_status_e2e.mjs"),
                                      str(target), "--hosts"], capture_output=True, timeout=20)
            self.assertEqual(outcome.returncode, 0, outcome.stderr)
            self.assertIn(b"HC2_HC4_PROXY_STATUS=PASS", outcome.stdout)
        self.assertEqual(build_rearmable(source), original)
        with self.assertRaises(ValueError):
            build_hosts(source + b"\n")
