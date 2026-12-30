"""Local TLS peer and controlling-terminal tests. The external socket is always replaced."""

from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import secrets
import select
import signal
import socket
import ssl
import subprocess
import sys
import time
import unittest
from unittest.mock import MagicMock, Mock, patch

from scripts import ha5_auth
from scripts.ha2.budget import Denied
from scripts.ha5 import owner, secure, telegram as tg, transport

COMMAND = [sys.executable, "-IBS", str(Path(ha5_auth.__file__).resolve()), "--demo"]
ENV = {"LANG": "C.UTF-8", "HOME": "/nonexistent", "PATH": "/usr/bin:/bin"}


def response(result, status=200):
    reply = MagicMock(status=status)
    reply.__enter__.return_value = reply
    reply.headers.get_content_type.return_value = "application/json"
    reply.read.return_value = json.dumps(dict(ok=True, result=result)).encode()
    return reply


@unittest.skipUnless(sys.platform == "linux", "HA-5 Linux and WSL 2")
class Https(unittest.TestCase):
    def setUp(self):
        self.bot = "45678"
        self.secret = self.bot + ":" + secrets.token_urlsafe(27)
        self.me = dict(id=int(self.bot), username="private_bot", is_bot=True)
        self.empty = dict(url="", pending_update_count=0)

    @contextmanager
    def stub(self, *replies):
        with patch.dict(os.environ, ENV, clear=True), patch("socket.getaddrinfo") as dns, \
                patch("http.client.HTTPSConnection") as connector:
            dns.side_effect = AssertionError("external resolution")
            connector.return_value.getresponse.side_effect = replies
            try:
                yield connector
            finally:
                dns.assert_not_called()

    def test_owner_check_is_two_fixed_empty_posts_using_verified_tls(self):
        with self.stub(response(self.me), response(self.empty)) as connection, \
                patch.object(owner.os, "write"):
            console = Mock(ask=Mock(side_effect=[self.bot, "private_bot", "AUTH", self.secret]))
            console.token.side_effect = lambda bot: owner.Console.token(console, bot)
            ha5_auth.check(console, demo=False)
            self.assertEqual(connection.call_count, 2)
            for call in connection.call_args_list:
                self.assertEqual(call.args, ("api.telegram.org", 443))
                context = call.kwargs["context"]
                self.assertTrue(context.check_hostname)
                self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
                self.assertTrue(context.get_ca_certs())
                self.assertIsNone(context.keylog_filename)
            calls = connection.return_value.request.call_args_list
            self.assertEqual(len(calls), 2)
            for call, method in zip(calls, ["getMe", "getWebhookInfo"]):
                self.assertTrue(call.args[:3] == ("POST", f"/bot{self.secret}/{method}", b""))

    def test_origin_credentials_and_external_operations_fail_before_connect(self):
        with self.stub() as connection:
            for origin in ("http://127.0.0.1:42", "https://127.0.0.1:65536", "https://localhost:42",
                           "https://127.0.0.1:42/path", secure.OFFICIAL + ".invalid",
                           secure.OFFICIAL + "@example.invalid", secure.OFFICIAL + ":443"):
                with self.assertRaises(Denied):
                    secure.Transport(origin, self.secret)
            with self.assertRaisesRegex(Denied, "missing_fixture_certificate"):
                secure.Transport("https://127.0.0.1:42", self.secret)
            with self.assertRaisesRegex(Denied, "invalid_trust"):
                secure.Transport(secure.OFFICIAL, self.secret, certificate="override")
            with self.assertRaisesRegex(Denied, "invalid_credential"):
                secure.Transport(secure.OFFICIAL, self.secret + "/file")
            with self.assertRaisesRegex(Denied, "credential_scope"):
                secure.Transport(secure.OFFICIAL, tg.BOT_ID + ":" + secrets.token_urlsafe(27))
            wire = secure.Transport(secure.OFFICIAL, self.secret)
            for method in ("getUpdates", "sendMessage", "deleteWebhook", "setWebhook", "getMe?x"):
                with self.assertRaises(Denied):
                    wire.post(method)
            with self.assertRaises(Denied):
                wire.post("getMe", b"x")
            for key in ("HTTPS_PROXY", "HA5_FIXTURE_CERT", "TELEGRAM_BOT_TOKEN", "SSLKEYLOGFILE"):
                with patch.dict(os.environ, {key: "synthetic"}), self.assertRaisesRegex(Denied, "ambient"):
                    ha5_auth.check(Mock(), demo=False)
            connection.assert_not_called()

    def test_no_retry_redirect_or_raw_error_details(self):
        large = response({})
        large.read.return_value = b" " * (secure.LIMIT + 1)
        ambiguous = response({})
        ambiguous.read.return_value = b'{"ok":false,"ok":true,"result":{}}'
        for reply in (response({}, 302), response({}, 401), response(self.secret), large, ambiguous,
                      ssl.SSLError(self.secret), TimeoutError(self.secret)):
            with self.stub(reply) as connection:
                wire = secure.Transport(secure.OFFICIAL, self.secret)
                with self.assertRaisesRegex(Denied, "^https_failed$") as caught:
                    wire.post("getMe")
                self.assertIsNone(caught.exception.__context__)
                self.assertEqual(connection.call_count, 1)
                connection.return_value.close.assert_called_once()
        large.read.assert_called_once_with(secure.LIMIT + 1)

    def test_bad_identity_stops_before_queue_and_occupied_bot_is_denied(self):
        for me, state, count in (({}, self.empty, 1), (self.me | {"id": True}, self.empty, 1),
                                 (self.me | {"username": "other_bot"}, self.empty, 1),
                                 (self.me, {"url": ""}, 2), (self.me, {"url": "active"}, 2),
                                 (self.me, self.empty | {"pending_update_count": 1}, 2)):
            with self.stub(response(me), response(state)) as connection:
                with self.assertRaisesRegex(Denied, "bot_state"):
                    secure.check_bot(secure.Transport(secure.OFFICIAL, self.secret), self.bot, "private_bot")
                self.assertEqual(connection.call_count, count)

    def test_real_loopback_tls_rejects_another_certificate_and_wrong_name_before_post(self):
        with transport.bot_peer() as peer, transport.bot_peer() as other:
            with self.assertRaisesRegex(Denied, "credential_scope"):
                secure.Transport(peer.url, self.secret, certificate=peer.certificate)
            wire = secure.Transport(peer.url, peer.token, certificate=other.certificate)
            with self.assertRaisesRegex(Denied, "https_failed"):
                wire.post("getMe")
            context = secure.context(peer.url, peer.certificate)
            with socket.create_connection(peer.server_address, timeout=3) as sock:
                with self.assertRaises(ssl.SSLCertVerificationError):
                    context.wrap_socket(sock, server_hostname="wrong.invalid")
            self.assertFalse(peer.calls)
            wire = secure.Transport(peer.url, peer.token, certificate=peer.certificate)
            secure.check_bot(wire, tg.BOT_ID, tg.BOT_NAME)
            self.assertTrue(peer.tls_versions)
            self.assertEqual(peer.calls, {"getme": 1, "getwebhookinfo": 1})


@unittest.skipUnless(sys.platform == "linux", "controlling POSIX terminal")
class Operator(unittest.TestCase):
    def test_existing_tty_must_be_private_and_in_the_foreground(self):
        import pty

        master, fd = pty.openpty()
        try:
            with patch("os.isatty", return_value=True), patch("os.ttyname", return_value=os.ttyname(fd)), \
                    patch("os.tcgetpgrp", return_value=os.getpgrp() + 1), patch("os.path.samestat", return_value=True):
                with self.assertRaisesRegex(Denied, "private_terminal_required"), owner.operator_terminal():
                    self.fail("background terminal accepted")
            os.fchmod(fd, 0o640)
            with self.assertRaisesRegex(Denied, "private_terminal_required"):
                owner.Console(fd)
        finally:
            os.close(fd)
            os.close(master)

    def test_no_pipe_no_argv_secret_no_default_mode(self):
        for args in (COMMAND, COMMAND[:-1], COMMAND + ["unexpected"]):
            result = subprocess.run(args, input=b"AUTH\n", capture_output=True, env=ENV, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout or result.stderr)

    def test_demo_foreground_only_hidden_input_and_interrupt_restore_echo(self):
        import pty
        import termios

        for action, expected in (("accept", 0), ("decline", 1), ("interrupt", 1), ("wrong", 1)):
            with self.subTest(action=action):
                child, master = pty.fork()
                if not child:
                    os.execve(COMMAND[0], COMMAND, ENV)
                transcript = b""
                sent = set()
                try:
                    deadline = time.monotonic() + 15
                    while select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                        try:
                            chunk = os.read(master, 2048)
                        except OSError as exc:
                            if exc.errno != errno.EIO:
                                raise
                            break
                        if not chunk:
                            break
                        transcript += chunk
                        if b"AUTH" in transcript and "confirm" not in sent:
                            sent.add("confirm")
                            os.write(master, b"NO\n" if action == "decline" else b"AUTH\n")
                        if "ввод скрыт".encode() in transcript and "token" not in sent:
                            sent.add("token")
                            self.assertFalse(termios.tcgetattr(master)[3] & (termios.ECHO | termios.ECHONL))
                            if action == "interrupt":
                                os.kill(child, signal.SIGTERM)
                            else:
                                marker = "y" if action == "wrong" else "x"
                                os.write(master, (tg.BOT_ID + ":" + marker * 32 + "\n").encode())
                    else:
                        self.fail("terminal timeout")
                    self.assertTrue(termios.tcgetattr(master)[3] & termios.ECHO)
                finally:
                    os.close(master)
                    _, status = os.waitpid(child, 0)
                self.assertEqual(os.waitstatus_to_exitcode(status), expected)
                self.assertEqual("token" in sent, action != "decline")
                self.assertFalse(b"x" * 8 in transcript or b"y" * 8 in transcript)
                self.assertEqual("Бот совпал".encode() in transcript, action == "accept")
