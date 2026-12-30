"""Opt-in HA-1 lab. python3 -m scripts.ha1_lab {prepare,verify,run}"""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import time

from scripts import ha1_candidate as pin

LIMIT = 1536 * 1024**2
PYTHON = pin.ROOT + ".venv/bin/python"
LABEL = "hermes.ha1.run"


def docker(*args, timeout=30, data=None):
    result = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=timeout)
    if result.returncode:
        # The probe writes only bounded reason codes to stderr.
        message = result.stderr.decode(errors="replace").strip()
        if args[0] == "start" and re.fullmatch(r"HA1: [a-z0-9_ .:-]{1,160}", message):
            raise RuntimeError(message)
        raise RuntimeError(f"docker {args[0]} failed ({result.returncode})")
    return result.stdout


def local_engine():
    endpoint = docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").decode().strip()
    for url in (endpoint, os.environ.get("DOCKER_HOST", endpoint)):
        pin.require(url.startswith(("unix:///", "npipe:////./pipe/")), "local Docker required")


def create_args(run_id, *, pids=160, mirror=False, artifact=pin):
    pin.require(pids in (160, 320), "unsupported task limit")
    return [
        "create", "-i", "--init", "--label", f"{LABEL}={run_id}",
        "--platform", "linux/amd64", "--pull=never", "--network", "none", "--read-only",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10000:10000",
        "--cpus", "2", "--memory", str(LIMIT), "--memory-swap", str(LIMIT), "--pids-limit", str(pids),
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m,uid=10000,gid=10000",
        "--tmpfs", "/opt/data:rw,noexec,nosuid,nodev,size=16m,uid=10000,gid=10000",
        "--env", "HOME=/tmp/user", "--env", "HERMES_HOME=/tmp/ha1",
        "--env", "HERMES_WRITE_SAFE_ROOT=/tmp", "--entrypoint", PYTHON,
        artifact.image_ref(mirror), "-I", "-B", "-",
    ]


def check_created(container, image_id, run_id, *, pids=160, mirror=False, artifact=pin):
    config, host = container["Config"], container["HostConfig"]
    pin.require(container["State"]["Status"] == "created" and container["Image"] == image_id
                and config["Image"] == artifact.image_ref(mirror) and config["Labels"][LABEL] == run_id,
                "unexpected container")
    pin.require(config["User"] == "10000:10000" and config["Entrypoint"] == [PYTHON]
                and config["Cmd"] == ["-I", "-B", "-"] and not host["Privileged"]
                and host["ReadonlyRootfs"] and not host["CapAdd"] and host["CapDrop"] == ["ALL"]
                and "no-new-privileges" in host["SecurityOpt"], "unsafe execution")
    pin.require(not container["Mounts"] and not host["Binds"] and not host["Devices"]
                and set(host["Tmpfs"]) == {"/tmp", "/opt/data"}
                and host["NetworkMode"] == "none" and not host["PortBindings"]
                and not host["PublishAllPorts"], "unexpected connection")
    pin.require(host["Memory"] == host["MemorySwap"] == LIMIT and host["NanoCpus"] == 2_000_000_000
                and pids in (160, 320) and host["PidsLimit"] == pids, "unbounded execution")
    # Refuse Docker client-injected proxy credentials, even without a route.
    pin.require(not any("_PROXY=" in item.upper() for item in config["Env"]), "proxy in container")


def owned(run_id):
    rows = docker("ps", "-aq", "--no-trunc", "--filter", f"label={LABEL}={run_id}").decode().splitlines()
    pin.require(len(rows) <= 1 and all(re.fullmatch("[0-9a-f]{64}", row) for row in rows),
                "ambiguous container ownership")
    return rows


def exercise(start, *, probe=None, pids=160, mirror=False):
    if start and probe is None:
        probe = Path(__file__).with_name("ha1_probe.py").read_bytes()
    return _exercise(pin, start, probe=probe, pids=pids, mirror=mirror)


def _exercise(artifact, start, *, probe, pids=160, mirror=False):
    """Same isolation for both lab builds. Artifact modules are fixed by the caller."""
    ref = artifact.image_ref(mirror)
    image, = json.loads(docker("image", "inspect", ref))
    artifact.verify_image(image, mirror=mirror)
    report = {"image": ref, "id": image["Id"], "image_bytes": image["Size"],
              "engine": artifact.COMMIT, "platform": "linux/amd64"}
    run_id = secrets.token_hex(16)
    cid = None
    try:
        cid = docker(*create_args(run_id, pids=pids, mirror=mirror, artifact=artifact)).decode().strip()
        pin.require(re.fullmatch("[0-9a-f]{64}", cid), "invalid container id")
        container, = json.loads(docker("inspect", cid))
        check_created(container, image["Id"], run_id, pids=pids, mirror=mirror, artifact=artifact)
        artifact.verify_files(lambda path: pin.read_file(docker("cp", cid + ":" + path, "-"), path))
        report["verified"] = True
        if start:
            report["probe"] = json.loads(docker("start", "-ai", cid, data=probe, timeout=240))
            state, = json.loads(docker("inspect", "--size", cid))
            pin.require(state["State"]["Status"] == "exited" and state["State"]["ExitCode"] == 0
                        and not state["State"]["OOMKilled"], "abnormal exit")
            report["writable_layer_bytes"] = state["SizeRw"]
    finally:
        # Also find a create whose stdout was interrupted. Never address a shared name.
        for found in owned(run_id):
            pin.require(cid is None or cid == found, "foreign container")
            docker("rm", "-fv", found)
        pin.require(not owned(run_id), "container cleanup failed")
    report["containers_remaining"] = 0
    return report


def checkout():
    root = Path(__file__).resolve().parents[1]
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True, timeout=10)
    changes = subprocess.check_output(["git", "status", "--porcelain"], cwd=root, timeout=10)
    return revision.strip(), bool(changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "verify", "run"])
    action = parser.parse_args().action
    revision, dirty = checkout()
    started = time.monotonic()
    local_engine()
    if action == "prepare":
        tag = "refs/tags/" + pin.TAG
        refs = subprocess.check_output(["git", "ls-remote", pin.UPSTREAM, tag, tag + "^{}"],
                                       text=True, timeout=60)
        pin.verify_tag(refs)
        docker("pull", "--platform", "linux/amd64", pin.IMAGE, timeout=1200)
    report = exercise(action == "run")
    pin.require(checkout() == (revision, dirty), "checkout changed during lab")
    report.update(action=action, project_sha=revision, dirty=dirty,
                  elapsed_s=round(time.monotonic() - started, 3))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    main()
