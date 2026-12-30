"""HA-1 worker supplied over stdin to the verified offline container only."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time

ROOT = Path("/opt/hermes")
CLI = str(ROOT / ".venv/bin/hermes")
CGROUP = Path("/sys/fs/cgroup")
MODEL = "ha1-loopback"
COMMIT = "d8778557d325ba4ad5c7da02ec9717c7e7b72e66"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def milliseconds(start):
    return round((time.monotonic() - start) * 1000)


def sandbox(*, pids=160):
    check(os.getuid() == os.getgid() == 10000 and not Path("/var/run/docker.sock").exists(), "identity")
    check([name for _, name in socket.if_nameindex()] == ["lo"], "network")
    check(os.statvfs("/").f_flag & os.ST_RDONLY, "writable_root")
    check("NoNewPrivs:\t1" in Path("/proc/self/status").read_text(), "privilege")
    check((CGROUP / "memory.max").read_text().strip() == "1610612736"
          and pids in (160, 320) and (CGROUP / "pids.max").read_text().strip() == str(pids)
          and (CGROUP / "cpu.max").read_text().strip() == "200000 100000", "limits")
    check(sys.version_info[:2] == (3, 14), "python")
    from hermes_cli.version_info import get_version_info

    info = get_version_info()
    check(info.commit == COMMIT and info.derived_version == "1.1.2"
          and info.source == "ci" and info.distribution == "docker" and not info.dirty, "version")
    web = ROOT / "apps/desktop/dist-webapp"
    assets = re.findall(r'src="\./(assets/[^"]+\.js)"', (web / "index.html").read_text())
    check(assets and all((web / file).stat().st_size for file in assets)
          and (ROOT / "gateway/webapp_listener.py").is_file(), "webapp")
    return {"uid": os.getuid(), "interfaces": ["lo"], "python": sys.version.split()[0],
            "webapp_js_entries": len(assets), "version": info.derived_version}


def profile(name, url):
    home = Path("/tmp") / name
    home.mkdir(mode=0o700)
    user = home / "user"
    user.mkdir(mode=0o700)
    config = {
        "model": {"provider": "custom", "default": MODEL, "base_url": url, "context_length": 128000},
        "providers": {"custom": {"request_timeout_seconds": 2}},
        "platform_toolsets": {"cli": []},
        "agent": {"api_max_retries": 1, "auto_recovery_cycles": 0, "offline_wait_minutes": 0,
                  "disabled_toolsets": ["hermes-cli"], "max_turns": 2},
        "plugins": {"auto_update_check_hours": 0, "auto_apply": False},
        "auxiliary": {"title_generation": {"enabled": False}},
        "memory": {"memory_enabled": False, "user_profile_enabled": False},
        "telemetry": {"shared_metrics": {"enabled": False, "send": False}},
    }
    (home / "config.yaml").write_text(json.dumps(config))
    (home / "models_dev_cache.json").write_text(json.dumps({MODEL: {"id": MODEL, "env": [], "models": {}}}))
    env = {"HOME": str(user), "HERMES_HOME": str(home), "PATH": os.environ["PATH"],
           "HERMES_GATEWAY_NO_SUPERVISE": "1", "PYTHONDONTWRITEBYTECODE": "1",
           "OPENAI_BASE_URL": url, "OPENAI_API_KEY": "loopback-only",
           "XDG_RUNTIME_DIR": str(user), "LANG": "C.UTF-8"}
    return env


def identify(env):
    home = Path(env["HERMES_HOME"])
    pointer = home / "gateway.sock.path"
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(1)
        peer.connect(pointer.read_text().strip() if pointer.exists() else str(home / "gateway.sock"))
        peer.sendall(b'{"protocol":1,"id":1,"verb":"identify","params":{}}\n')
        with peer.makefile("rb") as stream:
            reply = json.loads(stream.readline(65536))
    check(reply.get("ok"), "identify")
    return reply["result"]


def wait_ready(proc, env, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        check(proc.poll() is None, "gateway_exit")
        try:
            desc = identify(env)
        except OSError:
            time.sleep(.05)
            continue
        if desc["state"] == "ready":
            check(desc["instance_id"] and desc["api_origin"].startswith("http://127.0.0.1:"), "origin")
            return desc["instance_id"]
        time.sleep(.05)
    raise TimeoutError("readiness")


@contextmanager
def gateway(env, runs, *, owner_tty=None):
    if owner_tty is not None:
        check(owner_tty >= 3 and os.isatty(owner_tty), "owner_terminal")
    start = time.monotonic()
    with (Path(env["HERMES_HOME"]) / "lab.log").open("w") as log:
        proc = subprocess.Popen([sys.executable, "-m", "gateway.run"], env=env, cwd=ROOT,
                                pass_fds=() if owner_tty is None else (owner_tty,),
                                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            instance = wait_ready(proc, env, 35)
            receipt = {"ready_ms": milliseconds(start)}
            runs.append(receipt)
            yield instance
            check(identify(env)["instance_id"] == instance and proc.poll() is None, "gateway_replaced")
        finally:
            if proc.poll() is None:
                # v1.1.2 treats bare SIGTERM as an unplanned shutdown (exit 1).
                proc.send_signal(signal.SIGINT)
                try:
                    proc.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                    raise
        # A readable database after a crash is not a successful shutdown.
        check(proc.returncode == 0, "gateway_shutdown")
        receipt["exit"] = proc.returncode


def client(env, *args):
    return subprocess.run([CLI, *args], env=env, cwd=env["HOME"], capture_output=True,
                          stdin=subprocess.DEVNULL, text=True, timeout=35)


def lifecycle(env, neighbor):
    version = client(env, "--version")
    check(version.returncode == 0 and "Hermes Agent v1.1.2 " in version.stdout
          and "upstream d8778557" in version.stdout, "cli")
    bad = client(env, "gateway", "run", "--listen", "127.0.0.1:65536")
    check(bad.returncode == 2 and "invalid port" in bad.stderr, "bad_config")
    # Freeze a real startup before it can advertise readiness, then interrupt it.
    with subprocess.Popen([sys.executable, "-m", "gateway.run"], env=env, cwd=ROOT,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as child:
        try:
            child.send_signal(signal.SIGSTOP)
            wait_ready(child, env, .3)
            raise ValueError("unexpected_readiness")
        except TimeoutError:
            check(child.poll() is None, "early_exit")
        finally:
            child.kill()
            child.wait(timeout=3)
    check(child.returncode == -signal.SIGKILL, "interruption")
    check(identify(neighbor[0])["instance_id"] == neighbor[1], "neighbor")
    return {"bad_listen_exit": bad.returncode, "readiness_timeout": True, "interrupted": True}


ERROR_TEXT = {
    "rate": "rate-limiting",
    "invalid": "didn't answer",
    "timeout": "didn't respond in time",
}


def answer(body, case, seed):
    """Validate the actual wire history. The caller only sends the current question."""
    check(body["model"] == MODEL and body["stream"] is True, "model_route")
    check(not body.get("tools") and not body.get("functions"), "offered_tools")
    for msg in body["messages"]:
        check(msg["role"] in ("system", "assistant", "user") and
              not any(msg.get(key) for key in ("tool_calls", "function_call", "tool_call_id")),
              "tool_history")
    turns = [(msg["role"], msg["content"]) for msg in body["messages"] if msg["role"] != "system"]
    first = ("user", "store-" + seed)
    ack = ("assistant", "stored-" + seed)
    question = ("user", "recall")
    if case == "seed":
        check(turns == [first], "first_turn")
        return "stored-" + turns[0][1].removeprefix("store-")
    if case == "recall":
        check(turns == [first, ack, question], "missing_context")
        return "seen-" + turns[1][1].removeprefix("stored-")
    if case == "restart":
        check(turns == [first, ack, question, ("assistant", "seen-" + seed), ("user", "continue")],
              "missing_persistence")
        return "continued-" + turns[3][1].removeprefix("seen-")
    if case == "clean":
        check(turns == [question] and seed not in json.dumps(body), "profile_leak")
        return "empty"
    check(turns[:2] == [first, ack] and turns[-1] == ("user", case.removeprefix("retry_")),
          "wrong_retry_context")
    return "recovered-" + case


class Model(http.server.ThreadingHTTPServer):
    daemon_threads = False
    case = None
    invalid = None

    def handle_error(self, *_):
        error = sys.exc_info()[1]
        self.invalid = (str(error) if isinstance(error, ValueError) and re.fullmatch("[a-z_]+", str(error))
                        else "bad_model_request")


class Peer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        # agent/model_metadata.py tries multiple local backends before generic OpenAI.
        check(self.path in ("/api/v1/models", "/api/tags", "/v1/props", "/props",
                            "/version", "/models", "/v1/models"), "unexpected_catalog")
        self.server.catalog.append(self.path)
        check(len(self.server.catalog) <= 128, "catalog_limit")
        if self.path != "/v1/models":
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps({"object": "list", "data": [{"id": MODEL, "object": "model",
                                                       "context_length": 128000}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_error(self, *args, **kwargs):
        self.server.invalid = "unexpected_method"
        super().send_error(*args, **kwargs)

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        check(self.path == "/v1/chat/completions" and 0 < size <= 2_000_000, "model_path")
        body = json.loads(self.rfile.read(size))
        server = self.server
        case = server.case
        check(case is not None, "unsolicited_call")
        reply = answer(body, case, server.seed)
        server.calls.append((case, size))
        check(sum(item[0] == case for item in server.calls) <= 3, "attempt_limit")
        if case == "timeout":
            # Stay silent beyond the configured read timeout.
            time.sleep(8)
            return
        if case == "rate":
            data = b'{"error":{"message":"HA1_LIMIT","type":"rate_limit_error","code":"rate_limit_exceeded"}}'
        elif case == "invalid":
            data = b'not-json'
        else:
            delta = {"role": "assistant", "content": reply}
            event = {"id": "ha1", "choices": [{"index": 0, "delta": delta, "finish_reason": "stop"}]}
            data = b"data: " + json.dumps(event).encode() + b"\n\ndata: [DONE]\n\n"
        self.send_response(429 if case == "rate" else 200)
        if case == "rate":
            self.send_header("Retry-After", "1")
        media = "application/json" if case in ERROR_TEXT else "text/event-stream"
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def turn(server, env, instance, case, question, expected=None, sid=None):
    before = len(server.calls)
    server.case = case
    start = time.monotonic()
    resume = ["--resume", sid] if sid else []
    reply = client(env, "chat", "-Q", "-q", question, *resume)
    elapsed = milliseconds(start)
    server.case = None
    match = re.search(r"(?im)^(?:session_id|session):\s*(\S+)", reply.stderr)
    check(not server.invalid, case + "_" + (server.invalid or "invalid"))
    check(match and (sid is None or sid == match[1]), case + "_session_changed")
    check(identify(env)["instance_id"] == instance, "instance_changed")
    calls = server.calls[before:]
    check(calls and all(name == case for name, _ in calls), case + "_model_receipt")
    if case in ERROR_TEXT:
        check(reply.returncode == 1 and ERROR_TEXT[case] in reply.stdout and len(calls) <= 3, case + "_wrong_error")
    else:
        check(reply.returncode == 0 and reply.stdout.strip() == expected and len(calls) == 1, case + "_wrong_reply")
    server.turns[case] = {"client_exit": reply.returncode, "http_attempts": len(calls), "ms": elapsed}
    return match[1]


def verify_storage(env, sid, expected):
    path = Path(env["HERMES_HOME"]) / "state.db"
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
        rows = db.execute("SELECT session_id,role,tool_call_id,tool_calls,tool_name FROM messages ORDER BY id").fetchall()
    check(rows and all(row[0] == sid and row[1] in ("user", "assistant") and not any(row[2:])
                       for row in rows), "unexpected_storage")
    check([row[1] for row in rows] == ["user", "assistant"] * expected, "message_count")
    return len(rows)


def dialogue(server, runs):
    url = f"http://127.0.0.1:{server.server_port}/v1"
    main, other = profile("ha1", url), profile("other", url)
    seed = server.seed
    with gateway(other, runs) as neighbor:
        result = lifecycle(main, (other, neighbor))
        with gateway(main, runs) as first:
            sid = turn(server, main, first, "seed", "store-" + seed, "stored-" + seed)
            turn(server, main, first, "recall", "recall", "seen-" + seed, sid)
        with gateway(main, runs) as second:
            check(second != first, "same_instance")
            turn(server, main, second, "restart", "continue", "continued-" + seed, sid)
            before_refusal = len(server.calls)
            refused = client(other, "chat", "-Q", "-q", "recall", "--resume", sid)
            check(refused.returncode == 1 and f"Session not found: {sid}" in refused.stderr
                  and len(server.calls) == before_refusal and not server.invalid, "cross_profile")
            fresh = turn(server, other, neighbor, "clean", "recall", "empty")
            check(sid != fresh, "shared_session")
            for failure in ERROR_TEXT:
                turn(server, main, second, failure, failure, sid=sid)
                retry = "retry_" + failure
                turn(server, main, second, retry, failure, "recovered-" + retry, sid)
    result["main_messages"] = verify_storage(main, sid, 9)
    result["clean_messages"] = verify_storage(other, fresh, 1)
    result.update(neighbor_unchanged=True, cross_profile_refused=True, tool_rows=0)
    return result


def used_bytes():
    return sum((fs.f_blocks - fs.f_bfree) * fs.f_frsize
               for fs in map(os.statvfs, ["/tmp", "/opt/data", "/dev/shm"]))


def sample_storage(stop):
    peak = used_bytes()
    samples = 0
    while not stop.wait(.1):
        peak = max(peak, used_bytes())
        samples += 1
    check(samples > 0, "missing_samples")
    return peak, samples


def run():
    signal.alarm(220)
    result = sandbox()
    runs = []
    stop = threading.Event()
    with Model(("127.0.0.1", 0), Peer) as server, ThreadPoolExecutor(max_workers=1) as pool:
        server.seed = secrets.token_hex(8)
        server.calls = []
        server.catalog = []
        server.turns = {}
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        sampler = pool.submit(sample_storage, stop)
        try:
            result.update(dialogue(server, runs))
        finally:
            server.shutdown()
            thread.join(2)
            stop.set()
        peak, samples = sampler.result(timeout=2)
    check(not server.invalid and len(server.calls) == sum(t["http_attempts"] for t in server.turns.values()),
          "unaccounted_call")
    check(not thread.is_alive(), "thread_leak")
    check(not [p for p in Path("/proc").glob("[0-9]*") if int(p.name) not in (1, os.getpid())], "process_leak")
    cpu = dict(line.split() for line in (CGROUP / "cpu.stat").read_text().splitlines())
    result.update(gateways=runs, storage_samples=samples, turns=server.turns, model_requests=len(server.calls),
                  catalog_gets=Counter(server.catalog),
                  client_queries=len(server.turns) + 1, children_remaining=0,
                  request_bytes=sum(size for _, size in server.calls),
                  cpu_usec=int(cpu["usage_usec"]), memory_peak_bytes=int((CGROUP / "memory.peak").read_text()),
                  tmpfs_peak_bytes=max(peak, used_bytes()), tmpfs_end_bytes=used_bytes())
    return result


if __name__ == "__main__":
    try:
        print(json.dumps(run()))
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch("[a-z_]+", str(exc)) else "probe"
        sys.exit("HA1: " + reason + " " + type(exc).__name__.lower())
