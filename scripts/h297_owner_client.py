"""Owner-run Windows client for #297. Only fresh MCP list_devices over pinned SSH.

No model turn, token access, login, configuration edit, or persistent host key.
Use --probe to check the existing local Hermes MCP connection in isolation.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import subprocess as sp
import sys
import tempfile
import threading
import time


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


@contextlib.contextmanager
def pinned_ssh(executable, host_public_key, port):
    # The owner pastes only the public key from a separately trusted console.
    # No discovery, keyscan, modification of known_hosts or stored credential.
    require(type(port) is int and 1 <= port <= 65535, "SSH_PORT")
    require(re.fullmatch(r"ssh-ed25519 [a-zA-Z0-9+/]{68}", host_public_key), "PUBLIC_HOST_KEY")
    wire = base64.b64decode(host_public_key.split()[1], validate=True)
    require(len(wire) == 51 and wire[:19] == b"\0\0\0\x0bssh-ed25519\0\0\0\x20", "ED25519_PUBLIC_KEY")
    with tempfile.TemporaryDirectory(prefix="hermes297-") as directory:
        pin = Path(directory).resolve() / "hermes.pub"
        require(not set('"%$\r\n').intersection(str(pin)), "PIN_PATH")
        with pin.open("x", encoding="ascii", newline="\n") as out:
            out.write("hermes-297 " + host_public_key + "\n")
        yield (executable, "-F", "none", "-p", str(port),
               "-o", "HostKeyAlias=hermes-297", "-o", "HostKeyAlgorithms=ssh-ed25519",
               "-o", "GlobalKnownHostsFile=none", "-o", 'UserKnownHostsFile="'+pin.as_posix()+'"',
               "-o", "VerifyHostKeyDNS=no")


def remote_args(ssh, target, release, mode, identity=""):
    require(isinstance(ssh, tuple) and len(ssh) == 15
            and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,180}", target), "SSH_TARGET")
    require(re.fullmatch("[a-f0-9]{40}", release) and
            mode in ("--plan", "--authorize", "--switch", "--recover", "--audit"), "REMOTE_SCOPE")
    command = (f"cd /opt/hermes-agent-owner/releases/main-{release} && "
               f"exec /usr/bin/python3 -B -u -m scripts.h297_staged_window {mode} {release}")
    extra = []
    if identity:
        require(Path(identity).is_absolute() and not set('%$\r\n"').intersection(identity), "IDENTITY_PATH")
        extra = ["-o", "IdentitiesOnly=yes", "-i", identity]
    return [*ssh, *extra, "-tt" if mode == "--authorize" else "-T", "-x", "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
            "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "PermitLocalCommand=no",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=12",
            "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=5", "-l", "root", target, command]


class Channel:
    def __init__(self, process):
        self.proc = process
        self.q = queue.Queue(maxsize=256)
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        try:
            while True:
                data = self.proc.stdout.readline(2**20+1)
                if not data or len(data) > 2**20:
                    break
                self.q.put(data)
        finally:
            self.q.put(None)

    def recv(self, deadline):
        line = self.q.get(timeout=max(0, deadline - time.monotonic()))
        require(line and line.endswith(b"\n"), "END_CHANNEL")
        return line.decode("utf8").strip()

    def write(self, obj):
        raw = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode() + b"\n"
        require(len(raw) < 8192, "SIZE")
        self.proc.stdin.write(raw)
        self.proc.stdin.flush()


@contextlib.contextmanager
def local_channel(argv):
    proc = sp.Popen(argv, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL)
    try:
        yield Channel(proc)
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=6)
        except sp.TimeoutExpired:
            proc.terminate()
            proc.wait(timeout=6)
        finally:
            proc.stdout.close()


class Client:
    def __init__(self, pipe):
        self.pipe, self.i = pipe, 0
        self.ask("initialize", {"clientInfo": {"name": "hermes297", "version": "1.0.0"},
                                "capabilities": {"experimentalApi": True}})
        pipe.write({"method": "initialized"})
        self.thread = self.ask("thread/start", {
            "ephemeral": True, "sandbox": "read-only", "approvalPolicy": "never"
        })["thread"]["id"]
        servers = self.ask("mcpServerStatus/list", {
            "serverName": "hermes", "threadId": self.thread
        })["data"]
        one, = [s for s in servers if s.get("name") == "hermes"]
        require(one.get("httpOrigin") == "https://mcp.mikemoore.top"
                and "list_devices" in one.get("tools", {}), "MCP_SCOPE")

    def ask(self, method, params, timeout=40):
        self.i += 1
        self.pipe.write(dict(method=method, id=self.i, params=params))
        deadline = time.monotonic() + timeout
        while True:
            msg = json.loads(self.pipe.recv(deadline))
            if "id" not in msg:
                continue
            require(msg["id"] == self.i and "method" not in msg, "RPC")
            require("error" not in msg, "RPC_ERROR")
            return msg["result"]

    def sample(self):
        params = dict(server="hermes", threadId=self.thread, tool="list_devices", arguments={})
        # Only retry a returned RPC error on this read. Never replay a timeout or SSH action.
        deadline = time.monotonic() + 7
        try:
            r = self.ask("mcpServer/tool/call", params, timeout=7)
        except RuntimeError as error:
            left = deadline - time.monotonic()
            if error.args != ("RPC_ERROR",) or left <= 0.5:
                raise
            r = self.ask("mcpServer/tool/call", params, timeout=left)
        require(not r.get("isError"), "MCP_DENIED")
        body = r.get("structuredContent")
        if body is None:
            row, = r["content"]
            require(row.get("type") == "text", "CONTENT")
            body = json.loads(row["text"])
        devices = body["devices"] if isinstance(body, dict) else body
        require(isinstance(devices, list) and len(devices) == 11, "DEVICE_COUNT")
        seen, clean = set(), []
        for o in devices:
            key, on, paused = o["deviceId"], o["online"], o["paused"]
            require(isinstance(key, str) and re.fullmatch(r"[a-zA-Z0-9_-]{8,128}", key)
                    and key not in seen and type(on) is bool and type(paused) is bool
                    and not (on and paused), "DEVICE_FORMAT")
            seen.add(key)
            clean.append(dict(deviceId=key, online=on, paused=paused))
        require(sum(o["paused"] for o in clean) == 1, "PAUSE_DRIFT")
        return clean


def preflight(client):
    end = time.monotonic() + 30
    previous = None
    while True:
        online = frozenset(row["deviceId"] for row in client.sample() if row["online"])
        if len(online) == 9 and online == previous:
            break
        require(len(online) in (8, 9) and time.monotonic() < end, "WAIT_FOR_NINE")
        previous = online
        if len(online) == 8:
            time.sleep(2)
    print("MCP_READY=9/11", flush=True)


def serve(channel, client, mode, connect=None):
    deadline = time.monotonic() + 3000
    nonces = set()
    while True:
        line = channel.recv(deadline)
        if line == "H297_CONNECT_MCP":
            require(mode == "--recover" and client is None and not nonces and connect, "UNEXPECTED_START")
            client = connect()
            channel.write("READY")
            continue
        match = re.fullmatch("LIST_DEVICES ([a-f0-9]{32})", line)
        if not match:
            if re.fullmatch(r"H297_HOLD [A-Za-z0-9_]{1,60}", line):
                print(line)
                raise RuntimeError("VERIFY_JOURNAL")
            result = json.loads(line)
            status = result["status"]
            require(status in ("H297_READY", "H297_COMMITTED", "H297_RESTORED", "H297_UNUSED",
                               "H297_DECISION_ONLY", "H297_PREPARED") and
                    channel.proc.wait(timeout=12) == 0, "NO_TERMINAL_STATUS")
            if mode == "--plan":
                require(status == "H297_READY" and not nonces, "PLAN")
            elif mode == "--switch":
                require(status in ("H297_COMMITTED", "H297_RESTORED") and
                        len(nonces) >= (4 if status == "H297_COMMITTED" else 3), "RECEIPT")
            elif mode == "--recover":
                require(status == "H297_RESTORED" and nonces, "RETURN")
            else:
                require(mode == "--audit" and not nonces and status != "H297_READY", "AUDIT")
            keys = ("free_bytes", "devices", "profiles", "projects", "panel_stamp", "rollback", "wss")
            public = {k: result[k] for k in keys if type(result.get(k)) in (bool, int, float)}
            stamps = result.get("observations")
            if isinstance(stamps, list) and len(stamps) == 2 and all(type(t) in (float, int) for t in stamps):
                require(stamps[0] < stamps[1], "OBSERVATION_ORDER")
                public["observations"] = stamps
            if mode == "--switch" and status == "H297_COMMITTED":
                require("observations" in public, "FRESHNESS")
            print(status, json.dumps(public, allow_nan=False), flush=True)
            return status
        require(client is not None and mode in ("--switch", "--recover") and match[1] not in nonces and len(nonces) < 1024,
                "CHALLENGE")
        nonces.add(match[1])
        channel.write({"nonce": match[1], "devices": client.sample()})


def codex_command():
    direct = shutil.which("codex.exe")
    if direct and Path(direct).is_absolute():
        return [direct, "app-server"]
    shim, node = shutil.which("codex.cmd"), shutil.which("node.exe")
    require(shim and node and Path(shim).is_absolute() and Path(node).is_absolute(), "CODEX_MISSING")
    script = Path(shim).parent / "node_modules/@openai/codex/bin/codex.js"
    require(script.is_file(), "CLI_LOCATION")
    return [node, str(script), "app-server"]


def operate(args, command):
    with contextlib.ExitStack() as stack:
        def connect():
            return Client(stack.enter_context(local_channel(codex_command())))

        def execute(mode, owner=None):
            with local_channel(command(mode)) as channel:
                return serve(channel, owner, mode, connect)

        if args.audit:
            return execute("--audit")
        if args.recover:
            require(execute("--audit") == "H297_PREPARED", "NOT_PENDING")
            require(input("Type RECOVER H297: ") == "RECOVER H297", "OWNER")
            # No running relay, CLI, or MCP authentication is required to start a return.
            return execute("--recover")
        owner = connect()
        preflight(owner)
        if args.resume:
            require(execute("--audit") == "H297_DECISION_ONLY", "NO_RESUMABLE_DECISION")
            require(input("Type RESUME H297: ") == "RESUME H297", "OWNER")
        else:
            execute("--plan")
            if not args.switch:
                return
            # Only the owner's separate SSH TTY can create the new decision.
            require(sp.run(command("--authorize"), timeout=180).returncode == 0, "OWNER_DECISION")
        preflight(owner)
        return execute("--switch", owner)


def run(args):
    if args.probe:
        with local_channel(codex_command()) as pipe:
            preflight(Client(pipe))
        return
    executable = Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh.exe"
    require(executable.is_absolute() and executable.is_file(), "SSH_MISSING")
    target = input("Hermes VPS hostname or IPv4 (private): ").strip()
    port = int(input("SSH port [22]: ").strip() or "22")
    key = input("Verified Hermes public host key (type and base64 only): ").strip()
    identity = input("SSH identity file [Enter for default or ssh-agent]: ").strip()
    with pinned_ssh(str(executable), key, port) as pinned:
        operate(args, lambda mode: remote_args(pinned, target, args.release, mode, identity))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("probe", "plan", "switch", "resume", "recover", "audit"):
        mode.add_argument("--" + name, action="store_true")
    parser.add_argument("--release")
    args = parser.parse_args()
    require(os.name == "nt" and sys.stdin.isatty() and sys.stdout.isatty(), "PRIVATE_WINDOWS_TERMINAL")
    require(args.probe or re.fullmatch("[0-9a-f]{40}", args.release or ""), "RELEASE_REQUIRED")
    run(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("H297_CLIENT_HOLD", str(exc) if type(exc) is RuntimeError and
              re.fullmatch("[A-Z_]{1,40}", str(exc)) else type(exc).__name__)
        sys.exit(2)
