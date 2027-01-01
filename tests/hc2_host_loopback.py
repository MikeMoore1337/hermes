"""Optional Linux private TLS rehearsal. Only disposable loopback ports and keys."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

from websockets.sync.client import connect
from websockets.sync.server import serve

from device_fabric.windows_personal_commander_transport import PersonalTransportDenied
from tests import test_host_worker as fixtures
from tests.host_wire import call, TOKEN, WELCOME, result
from device_fabric import host_worker, host_protocol, native_owner_issuer as owner
from device_fabric import native_effect_grants as grants


class LoopbackTests(unittest.TestCase):
    def test_tls_hello_read_owner_grant_process_and_revocation(self):
        case = fixtures.LinuxWireTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        subprocess.run(["sh", "scripts/h454_wss_fixture_certificates.sh", str(root)],
                       check=True, timeout=30)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "trusted.crt", root / "trusted.key")
        link = replace(case.link, relay=replace(case.link.relay, ca=(root / "ca.crt").read_bytes()))
        events = []
        check = self

        class Status(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                check.assertEqual(self.path, "/device/native-status")
                check.assertEqual(self.headers["Authorization"], "Bearer " + TOKEN)
                active = "revoke" not in events
                if not active:
                    events.append("revoked")
                body = dict(schema="h454-native-device-status-v1", device_id=link.admission.device_id,
                            active=active, owner_bound=True)
                raw = json.dumps(body, separators=(",", ":")).encode()
                self.send_response(200 if active else 403)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        def exchange(ws):
            hello = json.loads(ws.recv(timeout=5))
            self.assertEqual(ws.request.path, "/ws")
            self.assertEqual(ws.request.headers["Authorization"], "Bearer " + TOKEN)
            self.assertEqual(hello["device"]["deviceId"], link.admission.device_id)
            ws.send(json.dumps(WELCOME))
            for tool, args in [("read_file", {"path": fixtures.PROBE}), ("start_process", fixtures.RUN)]:
                msg = call(tool, args)
                ws.send(json.dumps(msg))
                response = json.loads(ws.recv(timeout=6))
                self.assertEqual(response["id"], msg["id"])
                self.assertNotIn(TOKEN, str(response))
                if tool == "start_process":
                    self.assertEqual(result(response)["exit_code"], 7)
                events.append(tool)
            events.append("revoke")
            ws.send(json.dumps(call("start_process", fixtures.RUN)))
            ws.close()

        key = os.urandom(48)
        cfg = owner.LocalOwnerIssuerConfig(root, "owner-h454-test", case.config.device_id,
            case.config.projects, key, case.config.verifier_key)
        issuer = owner.NativeOwnerGrantIssuer(cfg, is_device_revoked=lambda: False)
        now = int(time.time())
        effect = grants.NativeEffect(grants.SCHEMA, cfg.device_id, "hermes", str(uuid.uuid4()),
            "process_run", "", hashlib.sha256(case.request).hexdigest(), now + 90)
        approved = owner.seal_owner_decision(
            owner.OwnerDecision(owner.SCHEMA, cfg.owner_id, now, effect), authority_key=key)

        def lookup(device, action, relative, body):
            self.assertEqual((device, action, relative, body), (cfg.device_id, "process_run", "", case.request))
            events.append("decision")
            return approved

        with ThreadingHTTPServer(("127.0.0.1", 0), Status) as http, \
                serve(exchange, "127.0.0.1", 0, ssl=context) as wss:
            http.socket = context.wrap_socket(http.socket, server_side=True)
            threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (http, wss)]
            for thread in threads:
                thread.start()

            def local_socket(relay, timeout):
                self.assertEqual(relay, link.relay)
                self.assertIn(timeout, (1, 8))
                address = http.server_address if timeout == 1 else wss.socket.getsockname()
                return socket.create_connection(address, timeout=timeout)

            with patch.object(host_worker.tls, "_raw_socket", side_effect=local_socket), \
                    ThreadPoolExecutor(max_workers=1) as pool:
                decision = pool.submit(host_protocol.serve_decision, case.server, device=cfg.device_id,
                                       lookup_ticket=lookup, issuer=issuer)
                try:
                    with self.assertRaises(PersonalTransportDenied):
                        host_worker.run_linux(link, connect=connect, pin=case.pin,
                                              gid=os.getegid(), policy=case.policy)
                finally:
                    link.owner.channel.close()
                    http.shutdown()
                    wss.shutdown()
                    for thread in threads:
                        thread.join(timeout=3)
                decision.result(timeout=3)
                self.assertEqual(events, ["read_file", "decision", "start_process", "revoke", "revoked"])
