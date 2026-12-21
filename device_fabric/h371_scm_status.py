"""SCM revocation check over the existing authenticated private channel."""
import http.client
import json
import re

from device_fabric import native_private_tls as tls


def active(relay, device_id: str, bearer: str) -> bool:
    try:
        if (relay.target != "windows" or relay.relay_ipv4 != tls.WINDOWS_LOOPBACK
                or not re.fullmatch(r"h454-win-scm-[0-9a-f]{32}", device_id)
                or not tls.TOKEN.fullmatch(bearer)):
            return False
        with tls._connection(relay, 6.0) as sock:
            sock.settimeout(6.0)
            sock.sendall((
                f"GET /device/native-status HTTP/1.1\r\nHost: {tls.HOST}:{tls.PORT}\r\n"
                f"Authorization: Bearer {bearer}\r\nAccept: application/json\r\n"
                "Cache-Control: no-store\r\nConnection: close\r\n\r\n"
            ).encode("ascii"))
            with http.client.HTTPResponse(sock) as response:
                response.begin()
                if response.status != 200 or response.getheader("Content-Type") != "application/json":
                    return False
                raw = response.read(513)
        expected = {"schema": "h454-native-device-status-v1", "device_id": device_id,
                    "active": True, "owner_bound": True}
        return raw == json.dumps(expected, separators=(",", ":")).encode("ascii")
    except Exception:
        return False
