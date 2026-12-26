"""Synthetic pair experiment only. No Agent hooks, endpoint configuration or worker."""
from collections import Counter, deque
import json
import socket
from threading import Lock
from time import monotonic

from eval_lane.offline_otel_projection import offline_otlp_json_requests, _string_attr
from tests.test_h25_otel_offline import event, payload

OUTCOMES = ("success", "timeout", "execution_error", "denied", "cancelled")
CAPACITY = 8


def valid(turn, tool, budget):
    return (type(turn) is str and type(tool) is str and type(budget) is str
            and turn in OUTCOMES and tool in OUTCOMES
            and budget in ("within_limit", "exceeded"))


def pair(turn, tool, budget):
    if not valid(turn, tool, budget):
        raise ValueError("invalid fixture")

    # Only a generated pair has a known relationship and explicit outcomes.
    def fixture(kind, outcome, duration):
        return event(kind=kind, tool=None if kind == "turn" else "ops_watch",
                     duration_ms=duration, budget_state=budget,
                     error_kind="none" if outcome == "success" else outcome)

    bodies = offline_otlp_json_requests(payload(
        fixture("turn", turn, 20), fixture("tool", tool, 13)))
    parent, child = bodies["traces"]["resourceSpans"][0]["scopeSpans"][0]["spans"]
    child.update(traceId=parent["traceId"], parentSpanId=parent["spanId"],
                 startTimeUnixNano=str(int(parent["startTimeUnixNano"]) + 1000000),
                 endTimeUnixNano=str(int(parent["startTimeUnixNano"]) + 14000000))
    metrics = bodies["metrics"]["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
    counts = []
    for span, outcome, point in zip((parent, child), (turn, tool),
                                    metrics[0]["gauge"]["dataPoints"], strict=True):
        labels = [_string_attr("hermes.outcome", outcome),
                  _string_attr("hermes.budget.state", budget)]
        span["attributes"].append(labels[0])
        point["timeUnixNano"] = span["endTimeUnixNano"]
        point["attributes"].extend(labels)
        if outcome != "success":
            point["attributes"].append(_string_attr("error.type", outcome))
        counts.append(dict(point, asInt="1"))
    # Per-fixture counts replace the less specific aggregate in this lab only.
    metrics[1:] = [{"name": "hermes.synthetic.calls", "unit": "1",
                    "gauge": {"dataPoints": counts}}]
    return {key: json.dumps(body, separators=(",", ":")).encode()
            for key, body in bodies.items()}


def post(signal, body, deadline):
    """Fixed isolated lab loopback. No redirects, retries, proxy or response logging."""
    if type(signal) is not str or signal not in ("traces", "metrics"):
        raise ValueError("signal")

    def remaining():
        left = deadline - monotonic()
        if left <= 0:
            raise TimeoutError
        return left

    request = (f"POST /v1/{signal} HTTP/1.1\r\nHost: 127.0.0.1:4318\r\n"
               f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n"
               "Connection: close\r\n\r\n").encode() + body
    with socket.socket() as sock:
        sock.settimeout(remaining())
        sock.connect(("127.0.0.1", 4318))
        sock.settimeout(remaining())
        sock.sendall(request)
        reply = bytearray()
        while len(reply) < 4096:
            sock.settimeout(remaining())
            chunk = sock.recv(4096 - len(reply))
            if not chunk:
                break
            reply.extend(chunk)
    headers, _, data = bytes(reply).partition(b"\r\n\r\n")
    lines = headers.lower().split(b"\r\n")
    if (len(reply) >= 4096 or lines[0] != b"http/1.1 200 ok"
            or any(x.startswith(b"transfer-encoding:") for x in lines)
            or [x for x in lines if x.startswith(b"content-type:")] !=
            [b"content-type: application/json"]
            or [x for x in lines if x.startswith(b"content-length:")] !=
            [b"content-length: %d" % len(data)]
            or data.strip() not in (b"{}", b'{"partialSuccess":{}}')):
        raise ValueError("unconfirmed")


class Lab:
    """Many producers, one explicit consumer. Counters in pairs, not spans."""

    def __init__(self, *, enabled=False, stride=1):
        self.active = enabled is True and type(stride) is int and 1 <= stride <= 16
        self.stride = stride if self.active else 1
        self.queue = deque(maxlen=CAPACITY)
        self.stats = Counter()
        self.lock = Lock()
        self.consumer = Lock()

    def offer(self, turn, tool, budget):
        with self.lock:
            if not self.active:
                return
            s = self.stats
            s["generated"] += 1
            if not valid(turn, tool, budget):
                s["invalid"] += 1
                s["dropped"] += 1
                return
            if (s["generated"] - 1) % self.stride:
                s["sampled_out"] += 1
                return
            if len(self.queue) == CAPACITY:
                s["overflow"] += 1
                s["dropped"] += 1
                return
            self.queue.append((turn, tool, budget))
            s["peak"] = max(s["peak"], len(self.queue))

    def drain_one(self, send=post):
        if not self.consumer.acquire(False):
            return
        try:
            with self.lock:
                if not self.queue:
                    return
                item = self.queue.popleft()
            result = "sent"
            try:
                bodies = pair(*item)
                deadline = monotonic() + 0.25
                for signal, body in bodies.items():
                    send(signal, body, deadline)
            except OSError:
                result = "unavailable"
            except Exception:
                result = "export_error"
            with self.lock:
                self.stats[result] += 1
                if result != "sent":
                    self.stats["dropped"] += 1
        finally:
            self.consumer.release()

    def close(self):
        with self.lock:
            self.active = False
            self.stats["dropped"] += len(self.queue)
            self.queue.clear()
