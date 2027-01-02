"""Owner HTTP boundary with synthetic sessions and a mocked authority client."""
import json
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from threading import Thread
from unittest.mock import Mock, patch

from control_center.auth import AuthConfig, OAuthService, ORIGIN, SESSION_COOKIE
from control_center.server import HOST_APPROVAL_PATHS, make_handler


class ApprovalHttpTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.config = AuthConfig(mode="github", owner_id=7, session_secret=b"test" * 10)
        self.oauth = OAuthService(self.config, provider=Mock(identify=Mock(return_value=7)),
                                  clock=lambda: self.now)
        _, state = self.oauth.begin()
        self.token = self.oauth.finish(code="test-code", state=state, cookie_state=state)
        self.headers = {"Host": "hermes.mikemoore.top", "Cookie": f"{SESSION_COOKIE}={self.token}",
                        "Origin": ORIGIN, "X-Hermes-Approval-Intent": "owner-interactive",
                        "Content-Type": "application/json"}
        self.body = {"id": "a" * 32, "digest": "b" * 64, "decision": "approve"}
        self.client = Mock(overview=Mock(return_value={"pending": [], "history": []}),
                           decide=Mock(return_value={"result": "approved"}))
        self.enterContext(patch("control_center.host_approvals", self.client, create=True))
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(
            auth_config=self.config, oauth_service=self.oauth))
        worker = Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def call(self, body=None, path=HOST_APPROVAL_PATHS[0], **headers):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        try:
            conn.request("GET" if body is None else "POST", path,
                         body if body is None or isinstance(body, bytes) else json.dumps(body),
                         self.headers | headers)
            response = conn.getresponse()
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_owner_and_age(self):
        for path in HOST_APPROVAL_PATHS:
            self.assertEqual(self.call(path=path, Cookie="")[0], 401)
            self.assertEqual(self.call(path=path), (200, {"pending": [], "history": [], "fresh": True}))
        self.now += 120
        self.assertEqual(self.call(self.body, HOST_APPROVAL_PATHS[1])[0], 200)
        self.now += 0.1
        self.assertFalse(self.call()[1]["fresh"])
        self.assertEqual(self.call(self.body)[0], 403)
        self.now = 999
        self.assertEqual(self.call(self.body)[0], 403)
        self.client.decide.assert_called_once_with(7, self.body)
        self.oauth.revoke(self.token)
        self.assertEqual(self.call(self.body)[0], 401)

    def test_proxy_forbidden(self):
        self.server.RequestHandlerClass = make_handler(auth_config=AuthConfig(mode="proxy"))
        self.assertEqual(self.call()[0], 403)
        self.assertEqual(self.call(self.body)[0], 403)
        self.assertFalse(self.client.mock_calls)

    def test_origin_and_body(self):
        for header in ("Origin", "X-Hermes-Approval-Intent", "Sec-Fetch-Site"):
            self.assertEqual(self.call(self.body, **{header: "foreign"})[0], 403)
        self.assertEqual(self.call(self.body, **{"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.call(b"x" * 513)[0], 413)
        for data in (b'null', b'{"id":"other",' + json.dumps(self.body).encode()[1:],
                     list(self.body.items()), self.body | {"mode": "auto"},
                     self.body | {"id": 3}, self.body | {"decision": "always"},
                     self.body | {"digest": "0" * 63}):
            self.assertEqual(self.call(data)[0], 400)
        self.assertFalse(self.client.mock_calls)

    def test_errors_and_revocation(self):
        self.client.decide.side_effect = ValueError("private")
        self.assertEqual(self.call(self.body | {"decision": "deny"}), (409, {"error": "decision_unavailable"}))
        self.client.overview.side_effect = OSError("private")
        self.assertEqual(self.call(), (503, {"error": "approvals_unavailable"}))
        self.client.overview.side_effect = lambda _: self.oauth.revoke(self.token) or {}
        self.assertEqual(self.call()[0], 401)
