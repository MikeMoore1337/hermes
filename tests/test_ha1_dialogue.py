"""The offline oracle must reject a plausible reply without wire evidence."""

import signal
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from scripts import ha1_probe as probe


def body(*turns):
    return {"model": probe.MODEL, "stream": True,
            "messages": [{"role": role, "content": value} for role, value in turns]}


class DialogueTest(unittest.TestCase):
    def setUp(self):
        self.pair = [("user", "store-X"), ("assistant", "stored-X")]
        self.question = ("user", "recall")

    def test_second_and_restarted_turn_need_both_roles_in_order(self):
        second = [*self.pair, self.question]
        after = [*second, ("assistant", "seen-X"), ("user", "continue")]
        self.assertEqual(probe.answer(body(*second), "recall", "X"), "seen-X")
        self.assertEqual(probe.answer(body(*after), "restart", "X"), "continued-X")
        for missing in range(len(after)):
            with self.subTest(missing=missing), self.assertRaises(ValueError):
                probe.answer(body(*after[:missing], *after[missing + 1:]), "restart", "X")
        with self.assertRaises(ValueError):
            probe.answer(body(*reversed(self.pair), self.question), "recall", "X")

    def test_clean_profile_cannot_hide_seed_in_system_prompt(self):
        self.assertEqual(probe.answer(body(self.question), "clean", "X"), "empty")
        with self.assertRaisesRegex(ValueError, "profile_leak"):
            probe.answer(body(("system", "stored-X"), self.question), "clean", "X")

    def test_tool_or_other_model_is_rejected(self):
        wire = body(self.question)
        for extra in ({"tools": ["read"]}, {"model": "other"}, {"stream": False},
                      {"messages": [{"role": "tool", "content": "recall"}]}):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                probe.answer(wire | extra, "clean", "X")

    def test_correct_text_cannot_mask_an_assistant_tool_call(self):
        for key in ("tool_calls", "function_call", "tool_call_id"):
            wire = body(*self.pair, self.question)
            wire["messages"][1][key] = "unexpected"
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "tool_history"):
                probe.answer(wire, "recall", "X")

    @patch.object(probe, "identify", return_value={"instance_id": "original"})
    @patch.object(probe, "client")
    def test_cli_failure_alone_does_not_prove_rate_limiting(self, client, _):
        for count, text in [(0, "rate-limiting"), (4, "rate-limiting"), (1, "connection broken")]:
            server = SimpleNamespace(calls=[], invalid=False, turns={})

            def reply(*args):
                server.calls.extend([("rate", 10)] * count)
                return SimpleNamespace(returncode=1, stdout=text, stderr="session_id: test")

            client.side_effect = reply
            with self.subTest(count=count), self.assertRaises(ValueError):
                probe.turn(server, {}, "original", "rate", "rate", sid="test")


class ObservationTest(unittest.TestCase):
    @patch.object(probe, "wait_ready", return_value="instance")
    @patch.object(probe, "identify", return_value={"instance_id": "instance"})
    @patch.object(probe.subprocess, "Popen")
    def test_gateway_crash_at_stop_is_not_a_pass(self, spawn, *_):
        proc = spawn.return_value
        proc.poll.return_value = None
        proc.returncode = 1
        with tempfile.TemporaryDirectory() as home:
            with self.assertRaisesRegex(ValueError, "gateway_shutdown"):
                with probe.gateway({"HERMES_HOME": home}, []):
                    pass
        proc.send_signal.assert_called_once_with(signal.SIGINT)
        proc.wait.assert_called_once_with(timeout=12)

    def test_sampler_must_collect_a_series_and_propagate_errors(self):
        stop = Mock()
        stop.wait.return_value = True
        with patch.object(probe, "used_bytes", return_value=1):
            with self.assertRaisesRegex(ValueError, "missing_samples"):
                probe.sample_storage(stop)
        stop.wait.side_effect = [False, True]
        with patch.object(probe, "used_bytes", side_effect=[1, OSError("unavailable")]):
            with self.assertRaises(OSError):
                probe.sample_storage(stop)
        stop.wait.side_effect = [False, False, True]
        with patch.object(probe, "used_bytes", side_effect=[1, 4, 2]):
            self.assertEqual(probe.sample_storage(stop), (4, 2))
