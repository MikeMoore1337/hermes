"""SCM only. The owner-facing caller owns the console and DPAPI transaction."""
from __future__ import annotations

import hashlib
import http.client
from typing import Callable

from device_fabric import h371_scm_enrollment as scm
from device_fabric import native_private_tls as tls

TARGET = "windows-scm"
EXPECTED_WS = "wss://mcp.mikemoore.top/ws"


def _post(relay, path: str, data: bytes) -> tuple[int, bytes]:
    if (path not in ("/device/start", "/device/poll")
            or type(data) is not bytes or not 0 < len(data) <= scm.MAX_BODY
            or relay.target != "windows" or relay.relay_ipv4 != tls.WINDOWS_LOOPBACK):
        raise scm.EnrollmentDenied()
    # HTTPResponse consumes only this authenticated socket. No reconnect,
    # environment proxy, redirect, or fallback to the public control center.
    with tls._connection(relay, 6.0) as sock:
        sock.settimeout(6.0)
        sock.sendall((
            f"POST {path} HTTP/1.1\r\nHost: {tls.HOST}:{tls.PORT}\r\n"
            "Accept: application/json\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
        ).encode("ascii") + data)
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            if (response.status not in (200, 400)
                    or response.headers.get_content_type() != "application/json"
                    or response.getheader("Content-Encoding") is not None):
                raise scm.EnrollmentDenied()
            return response.status, response.read(scm.MAX_BODY + 1)


def begin(release: str, show_code: Callable[[str], None]) -> Callable[[], scm.Paired]:
    """Only call after local administrator, interactive TTY and manifest gates."""
    from scripts import h454_native_win32_worker as worker

    try:
        if not worker.SHA40.fullmatch(release) or not callable(show_code):
            raise scm.EnrollmentDenied()
        ca = worker._private_file(worker.CA, tls.CA_MAX_BYTES)
        if hashlib.sha256(ca).hexdigest().encode("ascii") != worker._private_file(worker.CA_PIN, 64):
            raise scm.EnrollmentDenied()
        relay = tls.PrivateRelay("windows", release, tls.WINDOWS_LOOPBACK, ca)

        def post(path, body):
            return _post(relay, path, body)

        pending = scm.start(TARGET, post=post)
        show_code(pending.user_code)
        used = False

        def finish():
            nonlocal used
            if used:
                raise scm.EnrollmentDenied()
            used = True
            return scm.poll(pending, post=post, expected_ws_url=EXPECTED_WS)

        return finish
    except Exception:
        raise scm.EnrollmentDenied("scm_pairing_denied") from None
