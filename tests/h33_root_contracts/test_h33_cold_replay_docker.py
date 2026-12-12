"""Exercise the bounded Docker transport through real local UNIX sockets."""

import json
import os
from pathlib import Path
import socket
import stat
import struct
import tempfile
import threading
import unittest

from scripts.h33_cold_replay_docker import DockerSocket, SocketIdentity, _process_start, inventory_sha256
from scripts.h33_wss_transaction import Hold


class Engine:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(str(path))
        self.socket.listen(4)
        self.socket.settimeout(0.1)
        self.requests = []
        self.response = b'{"Version":"29.6.2","ApiVersion":"1.53"}'
        self.disconnect = False
        self.declared_extra = 0
        self.stopped = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stopped.is_set():
            try:
                conn, _ = self.socket.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                request = b""
                try:
                    while b"\r\n\r\n" not in request:
                        part = conn.recv(65536)
                        if not part:
                            break
                        request += part
                    headers, _, body = request.partition(b"\r\n\r\n")
                    length = next((int(line.split(b":", 1)[1]) for line in headers.split(b"\r\n")
                                   if line.lower().startswith(b"content-length:")), 0)
                    while len(body) < length:
                        part = conn.recv(65536)
                        if not part:
                            break
                        body += part
                    self.requests.append(headers.split(b"\r\n", 1)[0])
                    if not self.disconnect:
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                     + str(len(self.response) + self.declared_extra).encode()
                                     + b"\r\n\r\n" + self.response)
                except (OSError, ValueError):
                    pass

    def close(self):
        self.stopped.set()
        self.socket.close()
        self.thread.join(timeout=2)


class DockerSocketTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.path = self.directory / "docker.sock"
        self.engine = Engine(self.path)
        self.fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = self.path.lstat()
        self.identity = SocketIdentity(info.st_dev, info.st_ino, info.st_uid, info.st_gid,
            stat.S_IMODE(info.st_mode), os.getpid(), os.getuid(), os.getgid(), _process_start(os.getpid()))
        self.docker = DockerSocket(self.fd, "docker.sock", self.identity,
                                   api_version="1.53", engine_version="29.6.2", timeout=2)

    def tearDown(self):
        self.engine.close()
        os.close(self.fd)
        self.temp.cleanup()

    def test_pinned_peer_and_version(self):
        self.docker.verify_engine()
        self.assertEqual(self.engine.requests, [b"GET /version HTTP/1.1"])
        self.engine.response = b'{"Version":"29.6.1","ApiVersion":"1.53"}'
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_VERSION_DRIFT"):
            self.docker.verify_engine()

    def test_duplicate_json_and_oversize_responses_are_rejected(self):
        self.engine.response = b'{"Version":"29.6.2","Version":"29.6.2","ApiVersion":"1.53"}'
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_JSON_DUPLICATE_KEY"):
            self.docker.verify_engine()
        self.engine.response = b"x" * (2 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_RESPONSE_TOO_LARGE"):
            self.docker.verify_engine()

    def test_create_connection_loss_is_never_retried(self):
        self.engine.disconnect = True
        name = "h33-cold-" + "a" * 24 + "-relay"
        with self.assertRaises(Hold):
            self.docker.create(name, {"Image": "sha256:" + "b" * 64})
        self.assertEqual(self.engine.requests, [f"POST /v1.53/containers/create?name={name} HTTP/1.1".encode()])

    def test_create_with_warning_or_truncated_success_is_not_accepted(self):
        name = "h33-cold-" + "a" * 24 + "-relay"
        request = {"Image": "sha256:" + "b" * 64}
        self.engine.response = json.dumps({"Id": "c" * 64, "Warnings": ["synthetic warning"]}).encode()
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_CREATE_WARNING"):
            self.docker.create(name, request)
        self.engine.response = json.dumps({"Id": "c" * 64, "Warnings": []}).encode()
        self.engine.declared_extra = 1
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_RESPONSE_TRUNCATED"):
            self.docker.create(name, request)
        self.assertEqual(len(self.engine.requests), 2)

    def test_socket_path_replacement_fails_before_request(self):
        self.path.unlink()
        self.path.symlink_to(self.directory / "another.sock")
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_SOCKET_DRIFT"):
            self.docker.verify_engine()
        self.assertEqual(self.engine.requests, [])

    def test_untrusted_peer_and_malformed_inventory_fail_closed(self):
        wrong = SocketIdentity(**{**self.identity.__dict__, "peer_start_ticks": self.identity.peer_start_ticks + 1})
        socket_with_wrong_peer = DockerSocket(self.fd, "docker.sock", wrong,
                                              api_version="1.53", engine_version="29.6.2")
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_PEER_DRIFT"):
            socket_with_wrong_peer.verify_engine()
        self.engine.response = json.dumps([{"Id": "a" * 64}, {"Id": "a" * 64}]).encode()
        with self.assertRaisesRegex(Hold, "COLD_DOCKER_INVENTORY_INVALID"):
            self.docker.inventory()

    def test_inventory_fingerprint_is_order_independent(self):
        a, b = "a" * 64, "b" * 64
        self.assertEqual(inventory_sha256((a, b)), inventory_sha256((b, a)))
        with self.assertRaises(Hold):
            inventory_sha256((a, a))


if __name__ == "__main__":
    unittest.main()
