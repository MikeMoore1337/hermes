"""HA-1 worker supplied over stdin to the verified offline container only."""

from contextlib import contextmanager
import http.server
import json
import os
from pathlib import Path
import re
import signal
import socket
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


def sandbox():
    check(os.getuid() == os.getgid() == 10000 and not Path("/var/run/docker.sock").exists(), "identity")
    check([name for _, name in socket.if_nameindex()] == ["lo"], "network")
    check(os.statvfs("/").f_flag & os.ST_RDONLY, "writable_root")
    check("NoNewPrivs:\t1" in Path("/proc/self/status").read_text(), "privilege")
    check((CGROUP / "memory.max").read_text().strip() == "1610612736"
          and (CGROUP / "pids.max").read_text().strip() == "160"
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
        "gateway": {"multiplex_profiles": False},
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
def gateway(env, ready):
    start = time.monotonic()
    with (Path(env["HERMES_HOME"]) / "lab.log").open("w") as log:
        proc = subprocess.Popen([sys.executable, "-m", "gateway.run"], env=env, cwd=ROOT,
                                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            instance = wait_ready(proc, env, 35)
            ready.append(milliseconds(start))
            yield instance
            check(identify(env)["instance_id"] == instance and proc.poll() is None, "gateway_replaced")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)
                    raise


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


class Peer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append(body)
        message = {"role": "assistant", "content": "HA1_ACK"}
        field = "delta" if body.get("stream") else "message"
        data = json.dumps({"id": "ha1", "choices": [{"index": 0, field: message,
                                                    "finish_reason": "stop"}]}).encode()
        media = "application/json"
        if body.get("stream"):
            data = b"data: " + data + b"\n\ndata: [DONE]\n\n"
            media = "text/event-stream"
        self.send_response(200)
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def run():
    signal.alarm(220)
    result = sandbox()
    ready = []
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Peer) as server:
        server.calls = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/v1"
        main, other = profile("ha1", url), profile("other", url)
        try:
            with gateway(other, ready) as neighbor:
                result.update(lifecycle(main, (other, neighbor)))
                with gateway(main, ready) as first:
                    reply = client(main, "chat", "-Q", "-q", "hello-lab")
                    check(reply.returncode == 0 and reply.stdout.strip() == "HA1_ACK", "reply")
                    check(len(server.calls) == 1 and not server.calls[0].get("tools"), "unexpected_calls")
                with gateway(main, ready) as second:
                    check(second != first, "same_instance")
            result["ready_ms"] = ready
            result["neighbor_unchanged"] = True
        finally:
            server.shutdown()
            thread.join(2)
    return result


if __name__ == "__main__":
    try:
        print(json.dumps(run()))
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch("[a-z_]+", str(exc)) else "probe"
        sys.exit("HA1: " + reason + " " + type(exc).__name__.lower())
