"""Hermes #297 owner client. Synthetic SSH arguments and MCP frames only."""
import base64
import contextlib
import io
import json
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from scripts import h297_owner_client as client

RELEASE = "f" * 40


def sample():
    return [dict(deviceId=f"TEST-DEVICE-{i:02d}", name="private", online=i < 9,
                 paused=i == 9, extra="never-send") for i in range(11)]


class FakePipe:
    def __init__(self):
        self.sent = []
        self.device_list = sample()
        self.reg = dict(name="hermes", httpOrigin="https://mcp.mikemoore.top", tools={"list_devices": {}})
        self.calls = 0
        self.text = False

    def write(self, obj):
        self.sent.append(obj)

    def recv(self, deadline):
        q = self.sent[-1]
        method = q["method"]
        if method == "initialize":
            result = {}
        elif method == "thread/start":
            assert q["params"] == dict(ephemeral=True, approvalPolicy="never", sandbox="read-only")
            result = {"thread": {"id": "test"}}
        elif method == "mcpServerStatus/list":
            result = {"data": [self.reg]}
        elif method == "mcpServer/tool/call":
            assert q["params"] == dict(server="hermes", threadId="test", tool="list_devices", arguments={})
            self.calls += 1
            resp = {"devices": self.device_list}
            result = {"structuredContent": resp} if not self.text else {
                "content": [{"type": "text", "text": json.dumps(resp)}]}
        else:
            raise AssertionError
        return json.dumps({"id": q["id"], "result": result})


class OwnerTransport(unittest.TestCase):
    def setUp(self):
        self.pub = "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + b"X"*32).decode()
        self.ssh = self.enterContext(client.pinned_ssh("test-ssh", self.pub, 22))
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))

    def test_strict_host_key_and_tty_scope(self):
        for mode in ("--authorize", "--switch", "--recover", "--plan", "--audit"):
            command = client.remote_args(self.ssh, "synthetic.invalid", RELEASE, mode)
            self.assertEqual("-tt" in command, mode == "--authorize")
            self.assertEqual("-T" in command, mode != "--authorize")
            for flag in ("HostKeyAlias=hermes-297", "GlobalKnownHostsFile=none", "VerifyHostKeyDNS=no",
                         "HostKeyAlgorithms=ssh-ed25519", "StrictHostKeyChecking=yes", "UpdateHostKeys=no",
                         "ClearAllForwardings=yes", "ForwardAgent=no", "BatchMode=yes", "PermitLocalCommand=no"):
                self.assertIn(flag, command)
            self.assertEqual(command[-1], f"cd /opt/hermes-agent-owner/releases/main-{RELEASE} && "
                             f"exec /usr/bin/python3 -B -u -m scripts.h297_staged_window {mode} {RELEASE}")

    def test_temporary_pin_removal_and_malformed_keys(self):
        with client.pinned_ssh("test-ssh", self.pub, 2222) as flags:
            pin = Path(next(x for x in flags if x.startswith("UserKnownHostsFile=")).split('"')[1])
            self.assertEqual(pin.read_text().strip(), "hermes-297 " + self.pub)
        self.assertFalse(pin.exists())
        for key in ("ssh-ed25519 bad", self.pub+" bad", self.pub.replace("ssh-ed25519", "ssh-rsa"),
                    "ssh-ed25519 "+"x"*68):
            with self.assertRaises(RuntimeError), client.pinned_ssh("test-ssh", key, 22):
                pass

    def test_target_release_and_program_are_not_shell_input(self):
        for target in ("-oProxyCommand", "x y", "x\n", "a;exit", "a/b", "a@b", ""):
            with self.assertRaises(RuntimeError):
                client.remote_args(self.ssh, target, RELEASE, "--plan")
        for release, mode in ((RELEASE, "--apply"), (RELEASE, "--switch;"), ("main", "--plan"),
                              ("f"*39, "--plan"), (RELEASE+" ", "--audit")):
            with self.assertRaises(RuntimeError):
                client.remote_args(self.ssh, "test", release, mode)

    def test_origin_missing_or_foreign_must_not_get_a_call(self):
        for fields in ({"httpOrigin": None}, {"httpOrigin": "https://example.invalid"}, {"name": "other"}):
            pipe = FakePipe()
            pipe.reg.update(fields)
            with self.assertRaises((ValueError, RuntimeError)):
                client.Client(pipe)
            self.assertEqual(pipe.calls, 0)

    def test_fresh_mcp_only_and_clean_fields(self):
        for text_mode in (True, False):
            pipe = FakePipe()
            pipe.text = text_mode
            c = client.Client(pipe)
            client.preflight(c)
            result = c.sample()
            self.assertEqual(pipe.calls, 3)
            self.assertEqual(len(result), 11)
            self.assertTrue(all(set(r) == {"deviceId", "online", "paused"} for r in result))
            self.assertNotIn("turn/start", [msg["method"] for msg in pipe.sent])

    def test_duplicate_invalid_or_offline_before_switch(self):
        for delta in ({"deviceId": "TEST-DEVICE-04"}, {"online": 1}, {"paused": True},
                      {"online": False}, {"deviceId": "x\n"}):
            pipe = FakePipe()
            pipe.device_list[0].update(delta)
            with (patch.object(client.time, "monotonic", side_effect=range(0, 1000, 10)),
                  patch.object(client.time, "sleep"), self.assertRaises(RuntimeError)):
                client.preflight(client.Client(pipe))

    def test_challenges_receive_new_samples_and_filtered_output(self):
        pipe, wire = FakePipe(), Mock()
        wire.recv.side_effect = ["LIST_DEVICES "+v*32 for v in "abcd"] + [
            json.dumps(dict(status="H297_COMMITTED", observations=[910, 940], private="never-send"))]
        wire.proc.wait.return_value = 0
        self.assertEqual(client.serve(wire, client.Client(pipe), "--switch"), "H297_COMMITTED")
        self.assertEqual(wire.write.call_count, 4)
        self.assertEqual(pipe.calls, 4)
        for arg, n in zip(wire.write.call_args_list, "abcd"):
            self.assertEqual(arg.args[0]["nonce"], n*32)
            self.assertNotIn("private", str(arg))
        self.assertNotIn("never-send", self.output.getvalue())
        self.assertNotIn("TEST-DEVICE", self.output.getvalue())

    def test_replay_truncated_ack_and_unexpected_client_requests(self):
        for tail in ("LIST_DEVICES "+"a"*32 , '{"status":"H297_COMMITTED"}', "H297_HOLD INTERRUPTED"):
            wire = Mock()
            wire.recv.side_effect = ["LIST_DEVICES "+"a"*32, tail]
            wire.proc.wait.return_value = 0
            with self.assertRaises(RuntimeError):
                client.serve(wire, client.Client(FakePipe()), "--switch")
            self.assertEqual(wire.write.call_count, 1)
        for mode in ("--plan", "--audit"):
            wire = Mock()
            wire.recv.return_value = "LIST_DEVICES "+"a"*32
            with self.assertRaises(RuntimeError):
                client.serve(wire, client.Client(FakePipe()), mode)
            wire.write.assert_not_called()

    def test_require_two_consecutive_stable_results_after_one_disconnect(self):
        c = Mock()
        partial = sample()
        partial[1]["online"] = False
        c.sample.side_effect = [sample(), partial, sample(), sample()]
        with patch.object(client.time, "sleep"):
            client.preflight(c)
        self.assertEqual(c.sample.call_count, 4)

    def test_rpc_error_is_retried_only_on_a_read(self):
        c = client.Client(FakePipe())
        with patch.object(c, "ask", side_effect=[RuntimeError("RPC_ERROR"), {"structuredContent": sample()}]) as ask:
            self.assertEqual(len(c.sample()), 11)
            self.assertEqual([x.args[0] for x in ask.call_args_list], ["mcpServer/tool/call"] * 2)
        with patch.object(c, "ask", side_effect=TimeoutError) as ask, self.assertRaises(TimeoutError):
            c.sample()
        ask.assert_called_once()

    def test_recover_starts_ssh_before_mcp_and_never_switches(self):
        seen = []
        pipe = FakePipe()
        wire = Mock()
        wire.recv.side_effect = ["H297_CONNECT_MCP", "LIST_DEVICES " + "a"*32, '{"status":"H297_RESTORED"}']
        wire.proc.wait.return_value = 0

        def channel(mode):
            seen.append(mode)
            if mode == "--audit":
                check = Mock()
                check.recv.return_value = '{"status":"H297_PREPARED"}'
                check.proc.wait.return_value = 0
                return contextlib.nullcontext(check)
            if mode == "codex":
                self.assertEqual(wire.recv.call_count, 1)
                return contextlib.nullcontext(pipe)
            self.assertEqual(mode, "--recover")
            return contextlib.nullcontext(wire)

        args = SimpleNamespace(audit=False, recover=True)
        with (patch.object(client, "local_channel", side_effect=channel),
              patch.object(client, "codex_command", return_value="codex"),
              patch("builtins.input", return_value="RECOVER H297")):
            self.assertEqual(client.operate(args, str), "H297_RESTORED")
        self.assertEqual(seen, ["--audit", "--recover", "codex"])
        self.assertEqual(wire.write.call_args_list[0].args, ("READY",))
        self.assertEqual(pipe.calls, 1)

    def test_audit_and_rejected_recovery_need_no_codex(self):
        wire = Mock()
        wire.proc.wait.return_value = 0
        wire.recv.return_value = '{"status":"H297_DECISION_ONLY"}'
        args = SimpleNamespace(audit=True, recover=False)
        with (patch.object(client, "codex_command") as cli, patch("builtins.input") as prompt,
              patch.object(client, "local_channel", return_value=contextlib.nullcontext(wire))):
            self.assertEqual(client.operate(args, str), "H297_DECISION_ONLY")
            args.audit, args.recover = False, True
            with self.assertRaisesRegex(RuntimeError, "NOT_PENDING"):
                client.operate(args, str)
            cli.assert_not_called()
            prompt.assert_not_called()

    def test_resume_only_for_unused_decision_and_with_confirmation(self):
        args = SimpleNamespace(audit=False, recover=False, resume=True)
        with (patch.object(client, "codex_command", return_value="codex"),
              patch.object(client, "local_channel", side_effect=lambda mode: contextlib.nullcontext(FakePipe())),
              patch.object(client, "serve", side_effect=["H297_PREPARED", "H297_DECISION_ONLY", "H297_COMMITTED"]),
              patch("builtins.input", return_value="RESUME H297") as prompt, patch.object(client.sp, "run") as auth):
            command = Mock(side_effect=str)
            with self.assertRaisesRegex(RuntimeError, "NO_RESUMABLE_DECISION"):
                client.operate(args, command)
            prompt.assert_not_called()
            self.assertEqual(client.operate(args, command), "H297_COMMITTED")
            self.assertEqual([q.args[0] for q in command.call_args_list], ["--audit", "--audit", "--switch"])
            auth.assert_not_called()
