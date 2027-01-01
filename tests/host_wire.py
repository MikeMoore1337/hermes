"""Disposable relay frames. Exercise the real protocol without contacting a device."""
from contextlib import contextmanager
import json
from unittest.mock import patch
from uuid import uuid4

from device_fabric import host_worker as worker
from device_fabric.host_protocol import OwnerPipe
from tests.test_windows_personal_commander_transport import Socket, TOKEN, WELCOME


def call(tool, args, client="fixture"):
    return {"type": "call", "id": uuid4().hex, "tool": tool, "args": args,
            "client": {"name": client}}


def result(frame):
    return json.loads(frame["result"]["content"][0]["text"])


def link(config, channel=None):
    target, address = (("windows", worker.tls.WINDOWS_LOOPBACK)
                       if config.device_id.startswith("hc4-") else ("hermes-vps", "172.20.0.3"))
    relay = worker.tls.PrivateRelay(target, "a" * 40, address, b"fixture")
    return worker.HostLink(relay, "fixture", TOKEN, config, OwnerPipe(channel))


@contextmanager
def wire(frames, *, active=lambda *_args: True, socket_type=Socket):
    ws = socket_type([WELCOME, *frames])

    def connect(url, **opts):
        if (url != worker.tls.WS_URI or opts["server_hostname"] != worker.tls.HOST
                or opts["additional_headers"]["Authorization"] != "Bearer " + TOKEN
                or opts["proxy"] is not None or not opts["ssl"]):
            raise ValueError()
        return ws

    with patch.object(worker.tls, "_raw_socket"), patch.object(worker.tls, "_context"), \
            patch.object(worker, "_query_status", side_effect=active):
        yield ws, connect
