"""Control Center side of the optional #1134 owner-only relay."""
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from control_center import diagnostic_socket as bridge
from control_center.operator_inbox import read_owner_inbox
from tests.diagnostics_cases import CASES, NOW, write_case


def pairing(relay):
    return sha256(f"71:{relay}".encode()).hexdigest()


def frame(client="chatgpt", op="call", seconds=90):
    return f"{client} {'a'*64} {bridge.SCOPE} {int(NOW.timestamp())+seconds} {op}\n".encode()


class BridgeTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, HERMES_CC_MCP_BINDING=pairing("a"*64), HERMES_CC_DIAGNOSTICS="1")
        env.start()
        self.addCleanup(env.stop)
        self.config = SimpleNamespace(mode="github", owner_id=71)
        self.read = Mock(return_value={"diagnostics": {"actions_enabled": False}})

    def answer(self, data):
        return json.loads(bridge.respond(data, self.config, read=self.read, clock=lambda: NOW))["result"]

    def test_only_exact_frame_without_token_path_or_arguments(self):
        valid = frame()
        for bad in (b"", valid[:-1], valid * 2, valid + b"/tmp", valid + b"\x00",
                    frame(client="api"), frame(op="call {}"), frame(op="shell"),
                    valid.replace(b"read", b"write"), valid.replace(b"a"*64, b"b"*64),
                    frame(seconds=0), frame(seconds=3601), valid + b"token"):
            with self.subTest(data=bad), self.assertRaises((ValueError, PermissionError)):
                self.answer(bad)
        self.read.assert_not_called()
        for client in ("chatgpt", "codex"):
            tools = self.answer(frame(client, op="list"))["tools"]
            self.assertEqual([tool["name"] for tool in tools], ["hermes_diagnostics"])
            self.assertTrue(tools[0]["annotations"]["readOnlyHint"])
        self.read.assert_not_called()

    def test_no_read_if_owner_mode_pair_or_gate_changes(self):
        for config in (dict(mode="proxy"), dict(owner_id=72), dict(owner_id=True)):
            with patch.dict(vars(self.config), config), self.assertRaises(PermissionError):
                self.answer(frame())
        for env in ({"HERMES_CC_MCP_BINDING": ""}, {"HERMES_CC_DIAGNOSTICS": "0"}):
            with patch.dict(os.environ, env), self.assertRaises(PermissionError):
                self.answer(frame())
        self.read.assert_not_called()

        def revoke(now):
            self.config.owner_id = 72
            return {"diagnostics": {"private": True}}

        self.read.side_effect = revoke
        with self.assertRaises(PermissionError):
            self.answer(frame())
        self.read.assert_called_once()

    def test_never_creates_socket_on_its_own_or_uses_foreign_descriptor(self):
        activation = dict(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1", LISTEN_FDNAMES="hermes-diagnostics")
        with patch.dict(os.environ, activation), patch.object(bridge, "Thread") as thread, \
                patch.object(bridge.os, "dup") as dup, patch.object(bridge.socket, "socket") as opened, \
                patch.object(socket, "SO_PEERCRED", 17, create=True), \
                patch.object(bridge, "relay_uid", return_value=1234):
            for wrong in (dict(LISTEN_PID="0"), dict(LISTEN_FDS="2"), dict(LISTEN_FDNAMES="other"),
                          dict(HERMES_CC_MCP_BINDING=""), dict(HERMES_CC_DIAGNOSTICS="0")):
                with patch.dict(os.environ, wrong):
                    bridge.start_if_enabled(self.config)
            dup.assert_not_called()
            opened.assert_not_called()
            listener = opened.return_value
            listener.family = socket.AF_UNIX
            listener.type = socket.SOCK_STREAM
            listener.getsockname.return_value = "/other"
            bridge.start_if_enabled(self.config)
            thread.assert_not_called()
            listener.close.assert_called_once()
            listener.getsockname.return_value = bridge.LISTENER
            listener.getsockopt.return_value = 1
            bridge.start_if_enabled(self.config)
            thread.return_value.start.assert_called_once()

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux socket credentials")
    def test_uid_follows_owner_launcher_and_never_uses_image_default(self):
        with patch("pwd.getpwnam") as account:
            for value in (0, 65534, 1234):
                account.return_value.pw_uid = value
                self.assertEqual(bridge.relay_uid(), 1234 if value == 1234 else None)
                account.assert_called_with("hermes-brc-relay")
            account.side_effect = KeyError
            self.assertIsNone(bridge.relay_uid())

    @unittest.skipUnless(hasattr(socket, "SO_PEERCRED"), "Linux socket credentials")
    def test_linux_peer_credentials_real_socket_and_byte_cap(self):
        real_response = partial(bridge.respond, clock=lambda: NOW, read=self.read)
        for uid, data, error in ((os.getuid()+1, frame(), PermissionError),
                                 (os.getuid(), b"x" * (bridge.MAX_FRAME+1), ValueError),
                                 (os.getuid(), frame(), None)):
            peer, conn = socket.socketpair()
            with peer, conn, patch.object(bridge, "relay_uid", return_value=uid), \
                    patch.object(bridge, "respond", real_response):
                peer.settimeout(1)
                peer.sendall(data)
                peer.shutdown(socket.SHUT_WR)
                if error:
                    with self.assertRaises(error):
                        bridge.exchange(conn, self.config)
                    self.read.assert_not_called()
                else:
                    bridge.exchange(conn, self.config)
                    report = json.loads(peer.recv(500))["result"]["structuredContent"]
                    self.assertFalse(report["actions_enabled"])
                    self.read.assert_called_once()


class PinnedSourceTests(unittest.TestCase):
    def test_both_host_identities_require_paired_and_revocable_routes(self):
        from scripts.h15_brc_diagnostics_gateway import patch_host_profiles, AuditError
        from scripts.h454_native_pair_relay_patch import BLOCK
        from scripts.h454_native_brc_status_patch import ROUTE
        patched = patch_host_profiles(BLOCK + ROUTE)
        for label in ("HC-2 Hermes VPS host", "HC-4 Windows host", "hc2-lin-", "hc4-win-"):
            self.assertEqual(patched.count(label), 2)
        self.assertIn("row.device_id ?? ''", patched)
        self.assertIn("typeof device_id === 'string' && /^(?:hc2-|hc4-)/", patched)
        for bad in (patched, BLOCK, ROUTE, BLOCK + ROUTE + ROUTE,
                    BLOCK.replace("!!nativeProfile", "false") + ROUTE):
            with self.assertRaises(AuditError):
                patch_host_profiles(bad)

    def test_patch_refuses_foreign_sha_and_drift_before_writing(self):
        from scripts import h15_brc_diagnostics_gateway as gateway
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(gateway.AuditError, "unreviewed_upstream_sha"):
                gateway.apply(root, sha="0"*40)
            app = root / gateway.PREFIX / "app.ts"
            app.parent.mkdir(parents=True)
            app.write_text("changed")
            with patch.object(gateway, "evaluate"), self.assertRaisesRegex(gateway.AuditError, "input_drift"):
                gateway.apply(root)
            self.assertEqual(app.read_text(), "changed")
            self.assertFalse((root / gateway.TARGET).exists())
            (root / gateway.TARGET).write_text("owned")
            with patch.object(gateway, "evaluate"), self.assertRaisesRegex(gateway.AuditError, "target_exists"):
                gateway.apply(root)
            self.assertEqual((root / gateway.TARGET).read_text(), "owned")


def relay_fixture():
    """Execute the production frame parser against only the shared synthetic snapshots."""
    import sys
    case, owner_hash = sys.argv[1:]
    if case not in CASES:
        raise ValueError
    with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, HERMES_CC_MCP_BINDING=pairing(owner_hash)):
        root = Path(tmp)
        write_case(root, case)

        def read(*, now):
            return read_owner_inbox(snapshot_path=root / "overview.json", brc_snapshot_path=root / "brc.json",
                                    infrastructure_dir=root, now=NOW)

        config = SimpleNamespace(mode="github", owner_id=71)
        reply = bridge.respond(sys.stdin.buffer.read(), config, read=read)
        print(json.dumps({"expected": read(now=NOW)["diagnostics"], "reply": json.loads(reply)}))


if __name__ == "__main__":
    relay_fixture()
