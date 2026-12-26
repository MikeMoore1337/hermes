"""Only mocked sockets here. Real receiver checks are explicit local experiments."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from threading import Event
import unittest
from unittest.mock import Mock, patch

from tests.h25_lab import CAPACITY, Lab, OUTCOMES, pair, post

ROW = ("success", "denied", "exceeded")


class Experiment(unittest.TestCase):
    def test_relationship_units_status_and_counts(self):
        for outcome in OUTCOMES:
            bodies = pair("success", outcome, "exceeded")
            a, b = json.loads(bodies["traces"])["resourceSpans"][0]["scopeSpans"][0]["spans"]
            self.assertEqual(a["spanId"], b["parentSpanId"])
            self.assertEqual(a["traceId"], b["traceId"])
            self.assertLess(int(b["endTimeUnixNano"]), int(a["endTimeUnixNano"]))
            duration, calls = json.loads(bodies["metrics"])["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
            self.assertEqual(("ms", "1"), (duration["unit"], calls["unit"]))
            for span, point in zip((a, b), duration["gauge"]["dataPoints"], strict=True):
                self.assertEqual(span["endTimeUnixNano"], point["timeUnixNano"])
                self.assertEqual(int(point["asInt"]) * 1000000,
                                 int(span["endTimeUnixNano"]) - int(span["startTimeUnixNano"]))
            self.assertEqual(0 if outcome == "success" else 2, b["status"]["code"])
            points = calls["gauge"]["dataPoints"]
            self.assertEqual(["1", "1"], [p["asInt"] for p in points])
            labels = {attr["key"]: attr["value"]["stringValue"] for attr in points[1]["attributes"]}
            self.assertEqual(outcome, labels["hermes.outcome"])
            self.assertEqual("exceeded", labels["hermes.budget.state"])
            self.assertEqual(None if outcome == "success" else outcome, labels.get("error.type"))

    def test_disabled_invalid_config_and_reinitialization(self):
        for lab in Lab(), Lab(enabled=True, stride=True), Lab(enabled=True, stride=17):
            lab.offer(*ROW)
            self.assertFalse(lab.stats)
            lab.close()
            lab.close()

    def test_sensitive_data_never_buffered_or_logged(self):
        lab = Lab(enabled=True, stride=2)
        out = io.StringIO()
        wire = []
        markers = ["prompt", "system", "answer", "args", "file", "document", "api_key",
                   "oauth", "access", "refresh", "cookie", "session", "user", "/private",
                   "env", "exception", "https://invalid/?query"]
        with redirect_stdout(out), redirect_stderr(out), patch("builtins.open") as files:
            for marker in markers:
                for i in range(3):
                    row = list(ROW)
                    row[i] = marker + "CANARY"
                    lab.offer(*row)
            self.assertFalse(lab.queue)
            lab.offer(*ROW)
            lab.offer(*ROW)
            lab.drain_one(lambda _, body, deadline: wire.append(body))
            files.assert_not_called()
        self.assertEqual(len(markers) * 3, lab.stats["invalid"])
        self.assertEqual(1, lab.stats["sampled_out"])
        self.assertEqual(2, len(wire))
        self.assertNotIn(b"CANARY", b"".join(wire))
        self.assertEqual("", out.getvalue())

    def test_forged_enum_refused_before_serialization(self):
        class Forged(str):
            def __eq__(self, value):
                return True

        with patch("tests.h25_lab.json.dumps") as serialize:
            with self.assertRaisesRegex(ValueError, "invalid fixture"):
                pair(Forged("CANARY"), "success", "within_limit")
            serialize.assert_not_called()

    def test_failures_and_recovery(self):
        lab = Lab(enabled=True)
        for error in TimeoutError, ConnectionResetError, ConnectionRefusedError, ValueError:
            lab.offer(*ROW)
            def fail(*args):
                raise error("CANARY")
            lab.drain_one(fail)
        for path in ("tests.h25_lab.offline_otlp_json_requests", "tests.h25_lab.json.dumps"):
            with patch(path, side_effect=ValueError("CANARY")):
                lab.offer(*ROW)
                send = Mock()
                lab.drain_one(send)
                send.assert_not_called()
        lab.offer(*ROW)
        lab.drain_one(lambda *args: None)
        self.assertEqual((6, 3, 3, 1), tuple(lab.stats[k] for k in
                         ("dropped", "unavailable", "export_error", "sent")))
        self.assertNotIn("CANARY", str(lab.stats))

    def test_slow_consumer_parallel_overflow_shutdown(self):
        lab = Lab(enabled=True)
        lab.offer(*ROW)
        entered, release = Event(), Event()

        def slow(*args):
            entered.set()
            if not release.wait(3):
                raise TimeoutError

        with ThreadPoolExecutor(5) as pool:
            worker = pool.submit(lab.drain_one, slow)
            self.assertTrue(entered.wait(2))
            try:
                list(pool.map(lambda _: lab.offer(*ROW), range(100)))
                self.assertEqual(CAPACITY, len(lab.queue))
                self.assertEqual(100 - CAPACITY, lab.stats["overflow"])
                lab.close()
                self.assertFalse(lab.queue)
            finally:
                release.set()
            worker.result()
        self.assertEqual((100, 1), (lab.stats["dropped"], lab.stats["sent"]))

    def test_http_refusals_partial_success_and_deadline(self):
        with patch("tests.h25_lab.socket.socket") as factory:
            sock = factory.return_value.__enter__.return_value
            for status, body in [(n, b"{}") for n in (413, 429, 500)] + [
                    (200, b"invalid"), (200, b'{"partialSuccess":{"rejectedSpans":"1"}}')]:
                sock.recv.side_effect = [
                    b"HTTP/1.1 %d OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" %
                    (status, len(body)) + body, b""]
                with self.assertRaisesRegex(ValueError, "unconfirmed"):
                    post("metrics", b"{}", float_deadline())
            with self.assertRaises(TimeoutError):
                post("traces", b"{}", 0)
            self.assertEqual(5, sock.connect.call_count)


def float_deadline():
    from time import monotonic
    return monotonic() + 1
