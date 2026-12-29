"""Offline owner-only OAuth negative tests: no live GitHub or other network."""
from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import tempfile
from threading import Thread
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request

from http.server import ThreadingHTTPServer

from control_center.auth import (
    AuthConfig, AuthError, GitHubProvider, OAuthService, ORIGIN, ProviderHTTPError,
    STATE_COOKIE, SESSION_COOKIE, MAX_PENDING, SESSION_TTL, STATE_TTL,
    parse_cookie,
)
from control_center.server import make_handler


class FakeProvider:
    def __init__(self, user_id=42142321):
        self.user_id = user_id
        self.calls = 0

    def identify(self, config, code, verifier):
        self.calls += 1
        assert len(verifier) >= 43
        return self.user_id


CONFIG = AuthConfig("github", ORIGIN, "Ov23abcdefghijk", "test-client-secret-long-enough",
                    42142321, b"test signing secret longer than 32 characters")


class ConfigurationTests(unittest.TestCase):
    def test_default_proxy_is_unchanged(self):
        self.assertEqual(AuthConfig.from_env({}).mode, "proxy")

    def test_github_fails_closed_without_all_secrets(self):
        for values in (
            {"HERMES_CC_AUTH_MODE": "github"},
            {"HERMES_CC_AUTH_MODE": "unknown"},
            {"HERMES_CC_AUTH_MODE": "github", "HERMES_CC_PUBLIC_ORIGIN": "http://hermes.mikemoore.top"},
        ):
            with self.subTest(values=values), self.assertRaises(AuthError):
                AuthConfig.from_env(values)

    def test_strict_owner_and_origin(self):
        values = {
            "HERMES_CC_AUTH_MODE": "github",
            "HERMES_CC_PUBLIC_ORIGIN": ORIGIN,
            "HERMES_CC_GITHUB_CLIENT_ID": "Ov23abcdefghijk",
            "HERMES_CC_ALLOWED_GITHUB_ID": "42142321",
            "HERMES_CC_SESSION_SECRET": "random-signature-secret-more-than-32-bytes",
        }
        self.assertEqual(AuthConfig.from_env(values).owner_id, 42142321)
        for key, bad in (
            ("HERMES_CC_ALLOWED_GITHUB_ID", "MikeMoore1337"),
            ("HERMES_CC_ALLOWED_GITHUB_ID", "0"),
            ("HERMES_CC_SESSION_SECRET", "weak"),
            ("HERMES_CC_PUBLIC_ORIGIN", "https://evil.invalid"),
            ("HERMES_CC_GITHUB_CLIENT_SECRET", "incorrectly-present-in-web-env"),
            ("HERMES_CC_OAUTH_BROKER_SOCKET", "/tmp/attacker.sock"),
        ):
            with self.subTest(key=key), self.assertRaises(AuthError):
                AuthConfig.from_env({**values, key: bad})


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.now = [1000.0]
        self.provider = FakeProvider()
        self.auth = OAuthService(CONFIG, provider=self.provider, clock=lambda: self.now[0])

    def login(self):
        url, state = self.auth.begin()
        self.assertEqual(urlsplit(url).netloc, "github.com")
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query["code_challenge_method"], ["S256"])
        self.assertEqual(query["scope"], ["read:user"])
        self.assertEqual(query["redirect_uri"], [ORIGIN + "/auth/github/callback"])
        return self.auth.finish(code="code-token-12345", state=state, cookie_state=state)

    def test_owner_change_with_the_same_signing_key_invalidates_the_session(self):
        from dataclasses import replace
        cookie = self.login()
        self.assertTrue(self.auth.authenticated(cookie))
        self.auth.config = replace(CONFIG, owner_id=CONFIG.owner_id + 1)
        self.assertFalse(self.auth.authenticated(cookie))

    def test_session_signed_revoked_and_expires(self):
        cookie = self.login()
        self.assertTrue(self.auth.authenticated(cookie))
        self.assertFalse(self.auth.authenticated(cookie + "x"))
        self.assertFalse(self.auth.authenticated(cookie.replace(".", "..")))
        self.assertFalse(self.auth.authenticated(""))
        self.auth.revoke(cookie)
        self.assertFalse(self.auth.authenticated(cookie))
        second = self.login()
        self.now[0] += SESSION_TTL + 1
        self.assertFalse(self.auth.authenticated(second))

    def test_replay_and_cross_browser_state_are_rejected(self):
        _, state = self.auth.begin()
        with self.assertRaises(AuthError):
            self.auth.finish(code="code-token-12345", state=state, cookie_state="another-browser")
        cookie = self.auth.finish(code="code-token-12345", state=state, cookie_state=state)
        self.assertTrue(self.auth.authenticated(cookie))
        with self.assertRaises(AuthError):
            self.auth.finish(code="code-token-12345", state=state, cookie_state=state)

    def test_denied_id_cannot_get_session(self):
        self.provider.user_id = 123456789
        _, state = self.auth.begin()
        with self.assertRaises(AuthError):
            self.auth.finish(code="code-token-12345", state=state, cookie_state=state)
        self.assertEqual(self.provider.calls, 1)
        self.assertEqual(len(self.auth._sessions), 0)

    def test_expired_state_and_invalid_code(self):
        _, state = self.auth.begin()
        self.now[0] += STATE_TTL + 1
        with self.assertRaises(AuthError):
            self.auth.finish(code="code-token-12345", state=state, cookie_state=state)
        _, state = self.auth.begin()
        for invalid in ("", "not valid!", "a" * 513):
            with self.assertRaises(AuthError):
                self.auth.finish(code=invalid, state=state, cookie_state=state)

    def test_bounded_pending_state(self):
        for _ in range(MAX_PENDING):
            self.auth.begin()
        with self.assertRaises(AuthError):
            self.auth.begin()
        self.now[0] += STATE_TTL + 1
        self.auth.begin()

    def test_sensitive_cookie_duplicates_are_not_trusted(self):
        # A duplicated cookie must never elevate a session without a valid signed value.
        self.assertFalse(self.auth.authenticated(parse_cookie(
            "hermes_cc_session=attacker; hermes_cc_session=also-attacker", SESSION_COOKIE)))


class DirectOAuthFlowTests(unittest.TestCase):
    def test_direct_provider_completes_pkce_owner_flow_without_broker(self):
        secret = "synthetic-credential-never-sent-to-real-github"
        config = AuthConfig.from_direct_credentials({
            "HERMES_CC_AUTH_MODE": "github",
            "HERMES_CC_PUBLIC_ORIGIN": ORIGIN,
            "HERMES_CC_GITHUB_CLIENT_ID": "Ov23abcdefghijk",
            "HERMES_CC_ALLOWED_GITHUB_ID": "42142321",
            "HERMES_CC_SESSION_SECRET": "synthetic-session-key-longer-than-32-characters",
            "HERMES_CC_OAUTH_BROKER_SOCKET": "/run/hermes-oauth/broker.sock",
        }, {
            "HERMES_OAUTH_CLIENT_ID": "Ov23abcdefghijk",
            "HERMES_OAUTH_CLIENT_SECRET": secret,
            "HERMES_OAUTH_ALLOWED_GITHUB_ID": "42142321",
            "HERMES_OAUTH_SOCKET": "/run/hermes-oauth/broker.sock",
        })
        oauth = OAuthService(config)
        self.assertIsInstance(oauth.provider, GitHubProvider)
        url, state = oauth.begin()
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query["code_challenge_method"], ["S256"])
        requests = []
        def fake_fetch(request):
            requests.append(request)
            if len(requests) == 1:
                self.assertEqual(request.full_url, "https://github.com/login/oauth/access_token")
                self.assertIn("code_verifier=", request.data.decode())
                self.assertIn("client_secret=", request.data.decode())
                return {"access_token": "fake-access-token", "token_type": "bearer", "scope": "read:user"}
            self.assertEqual(request.full_url, "https://api.github.com/user")
            return {"id": 42142321}
        with patch("control_center.auth._fetch_json", side_effect=fake_fetch):
            session = oauth.finish(code="valid-code-12345", state=state, cookie_state=state)
        self.assertEqual(len(requests), 2)
        self.assertTrue(oauth.authenticated(session))
        oauth.revoke(session)
        self.assertFalse(oauth.authenticated(session))

    def test_direct_http_denial_is_sanitized(self):
        from control_center.auth import ProviderHTTPError
        oauth = OAuthService(AuthConfig(
            mode="github", client_id="Ov23abcdefghijk", client_secret="synthetic-long-secret",
            owner_id=42142321, session_secret=b"synthetic-session-key-over-32-bytes"))
        _, state = oauth.begin()
        with patch("control_center.auth._fetch_json", side_effect=ProviderHTTPError("token", 401)):
            with self.assertLogs("control_center.auth", level="WARNING") as logs:
                with self.assertRaises(AuthError):
                    oauth.finish(code="valid-code-12345", state=state, cookie_state=state)
        self.assertIn("github_direct_rejection stage=token status=401", "\n".join(logs.output))
        self.assertNotIn("valid-code-12345", "\n".join(logs.output))
        self.assertNotIn(state, "\n".join(logs.output))


class ProviderTests(unittest.TestCase):
    def test_github_code_exchange_uses_s256_verifier_and_minimal_scope(self):
        seen = []
        def fake_fetch(request):
            seen.append(request)
            if len(seen) == 1:
                self.assertEqual(request.full_url, "https://github.com/login/oauth/access_token")
                body = request.data.decode()
                self.assertIn("code_verifier=", body)
                self.assertIn("redirect_uri=https%3A%2F%2Fhermes.mikemoore.top", body)
                return {"access_token": "gho_fake_token_not_sent", "token_type": "bearer", "scope": "read:user"}
            self.assertEqual(request.full_url, "https://api.github.com/user")
            self.assertTrue(request.get_header("Authorization").startswith("Bearer "))
            return {"id": CONFIG.owner_id}
        with patch("control_center.auth._fetch_json", side_effect=fake_fetch):
            self.assertEqual(GitHubProvider().identify(CONFIG, "code-token-12345", "v" * 50),
                             CONFIG.owner_id)
        self.assertEqual(len(seen), 2)

    def test_only_read_user_scope_or_no_scope_is_accepted(self):
        for granted in ("read:user", "", None):
            with self.subTest(granted=granted):
                with patch("control_center.auth._fetch_json", side_effect=[
                    {"access_token": "gho_scoped_test_token", "token_type": "bearer",
                     "scope": granted}, {"id": CONFIG.owner_id},
                ]) as fetch:
                    self.assertEqual(
                        GitHubProvider().identify(CONFIG, "synthetic-oauth-code", "v" * 50),
                        CONFIG.owner_id)
                    self.assertEqual(fetch.call_count, 2)

    def test_broad_scope_is_rejected_before_identity_lookup(self):
        with patch("control_center.auth._fetch_json",
                   return_value={"access_token": "gho_bad_scoped_token",
                                 "token_type": "bearer", "scope": "repo"}) as call:
            with self.assertRaises(AuthError):
                GitHubProvider().identify(CONFIG, "code-token-12345", "v" * 50)
        self.assertEqual(call.call_count, 1)


class ProviderHttpDiagnosticTests(unittest.TestCase):
    """HTTP provider refusals must not masquerade as transport failure."""

    def test_fixed_stage_http_category_and_no_sensitive_error_content(self):
        from control_center.auth import _fetch_json
        from control_center.oauth_broker import _safe_failure_category

        for url, stage in (
            ("https://github.com/login/oauth/access_token", "token"),
            ("https://api.github.com/user", "identity"),
        ):
            for status, expected in ((401, "401"), (403, "403"), (418, "other")):
                with self.subTest(stage=stage, status=status):
                    sensitive = "secret-oauth-code-not-for-logs"
                    opener = MagicMock()
                    opener.open.side_effect = HTTPError(
                        url, status, sensitive, {}, None)
                    with patch("control_center.auth.build_opener", return_value=opener):
                        with self.assertRaises(ProviderHTTPError) as result:
                            _fetch_json(Request(url))
                    exc = result.exception
                    self.assertEqual(exc.stage, stage)
                    self.assertEqual(exc.status, status)
                    self.assertEqual(
                        _safe_failure_category(exc),
                        f"github_{stage}_http_{expected}")
                    self.assertNotIn(sensitive, str(exc))
                    self.assertNotIn(url, str(exc))


class ProviderJsonBoundaryTests(unittest.TestCase):
    """No network: GitHub responses must be unambiguous and bounded."""

    def check_payload(self, payload: bytes):
        from control_center.auth import _fetch_json
        response = MagicMock()
        response.status = 200
        response.read.return_value = payload
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value = response
        with patch("control_center.auth.build_opener", return_value=opener):
            return _fetch_json(Request("https://github.com/login/oauth/access_token"))

    def test_duplicate_keys_rejected_in_nested_or_top_level_objects(self):
        for packet in (
            b'{"access_token":"first","access_token":"second"}',
            b'{"user":{"id":1,"id":2}}',
            b'{"id":1,"id":1}',
        ):
            with self.subTest(packet=packet[:30]):
                with self.assertRaises(AuthError):
                    self.check_payload(packet)

    def test_nonstandard_json_constants_and_non_dict_denied(self):
        for packet in (b'{"id":NaN}', b'{"id":Infinity}',
                       b'{"id":-Infinity}', b'[{"id":1}]',
                       b'{"id":1} trailing', b'\xff'):
            with self.subTest(packet=packet[:25]):
                with self.assertRaises(AuthError):
                    self.check_payload(packet)

    def test_valid_strict_provider_object_is_accepted(self):
        result = self.check_payload(b'{"id":42142321,"login":"example"}')
        self.assertEqual(result["id"], 42142321)


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.snapshot = Path(self.temp.name) / "overview.json"
        from datetime import datetime, timezone
        self.snapshot.write_text(json.dumps({
            "schema": 1, "mode": "read_only",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "services": [{"id": "ops", "state": "active", "name": "Ops Watch",
                          "unit": "hermes-ops-watch.timer"}],
        }))
        self.provider = FakeProvider()
        self.oauth = OAuthService(CONFIG, provider=self.provider)
        handler = make_handler(self.snapshot, auth_config=CONFIG, oauth_service=self.oauth)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.temp.cleanup()

    def req(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        base = {"Host": "hermes.mikemoore.top"}
        base.update(headers or {})
        conn.request(method, path, headers=base)
        response = conn.getresponse()
        result = response.status, response.getheaders(), response.read()
        conn.close()
        return result

    def test_api_auth_and_owner_signin_logout(self):
        st, h, body = self.req("GET", "/api/auth/session")
        self.assertEqual((st, json.loads(body)["authenticated"]), (200, False))
        self.assertEqual(self.req("GET", "/api/overview")[0], 401)
        st, h, html = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertEqual(dict(h)["Cache-Control"], "no-store")
        self.assertIn(b'data-auth-mode="github" data-authenticated="false"', html)
        for widget in (b"desktop-commander.js", b"ai-analytics.js",
                       b"infrastructure.js", b"provider-quota.js"):
            self.assertNotIn(widget, html)
        st, h, _ = self.req("GET", "/auth/github/start")
        self.assertEqual(st, 303)
        headers = dict(h)
        self.assertIn("https://github.com/login/oauth/authorize?", headers["Location"])
        self.assertIn("HttpOnly; Secure; SameSite=Lax", headers["Set-Cookie"])
        state = parse_qs(urlsplit(headers["Location"]).query)["state"][0]
        st, h, _ = self.req("GET", "/auth/github/callback?code=code-token-12345&state=" + state,
                             {"Cookie": STATE_COOKIE + "=" + state})
        self.assertEqual(st, 303)
        cookies = [v for k,v in h if k.lower()=="set-cookie"]
        session_cookie = next(x for x in cookies if x.startswith(SESSION_COOKIE + "="))
        token = session_cookie.split(";", 1)[0]
        self.assertEqual(self.req("GET", "/api/overview", {"Cookie": token})[0], 200)
        self.assertTrue(json.loads(self.req("GET", "/api/auth/session",
                                           {"Cookie": token})[2])["authenticated"])
        st, h, html = self.req("GET", "/", {"Cookie": token})
        self.assertEqual(st, 200)
        self.assertIn(b'data-auth-mode="github" data-authenticated="true"', html)
        self.assertNotIn(b"desktop-commander.js", html)
        for widget in (b"ai-analytics.js", b"infrastructure.js", b"provider-quota.js"):
            self.assertIn(widget, html)
        st, _, preview = self.req("GET", "/?preview=login", {"Cookie": token})
        self.assertEqual(st, 200)
        self.assertNotIn(b"desktop-commander.js", preview)
        self.assertEqual(self.req("POST", "/auth/logout",
                                  {"Origin": ORIGIN, "Cookie": token})[0], 204)
        self.assertEqual(self.req("GET", "/api/overview", {"Cookie": token})[0], 401)
        st, _, html = self.req("GET", "/", {"Cookie": token})
        self.assertEqual(st, 200)
        self.assertIn(b'data-authenticated="false"', html)
        self.assertNotIn(b"desktop-commander.js", html)

    def test_fail_closed_routes(self):
        self.assertEqual(self.req("GET", "/api/overview?junk=1")[0], 404)
        self.assertEqual(self.req("GET", "/?next=https://evil.invalid")[0], 404)
        self.assertEqual(self.req("HEAD", "/auth/github/start")[0], 405)
        self.assertEqual(self.req("GET", "/auth/github/callback?code=test-only")[0], 403)
        self.assertEqual(self.req("POST", "/auth/logout", {"Origin": "https://evil.invalid"})[0],
                         403)
        self.assertEqual(self.req("GET", "/api/overview",
                                  {"Host": "evil.invalid"})[0], 400)

    def test_callback_accepts_bounded_additional_provider_metadata(self):
        st, headers, _ = self.req("GET", "/auth/github/start")
        self.assertEqual(st, 303)
        state = parse_qs(urlsplit(dict(headers)["Location"]).query)["state"][0]
        callback = ("/auth/github/callback?code=code-token-12345&state=" +
                    state + "&installation_id=123&setup_action=install")
        self.assertEqual(self.req("GET", callback, {
            "Cookie": STATE_COOKIE + "=" + state,
        })[0], 303)
        self.assertEqual(self.provider.calls, 1)

    def test_github_denial_is_categorized_without_logging_query_values(self):
        marker = "sensitive-error-description-MUST-NOT-LOG"
        st, headers, _ = self.req("GET", "/auth/github/start")
        self.assertEqual(st, 303)
        state = parse_qs(urlsplit(dict(headers)["Location"]).query)["state"][0]
        with self.assertLogs("control_center.server", level="WARNING") as logs:
            denied = self.req(
                "GET", "/auth/github/callback?error=access_denied&state=" +
                state + "&error_description=" + marker)
        self.assertEqual(denied[0], 403)
        self.assertIn("oauth_callback_rejection category=github_declined",
                      "\\n".join(logs.output))
        self.assertNotIn(marker, "\\n".join(logs.output))
        self.assertNotIn(state, "\\n".join(logs.output))
        self.assertEqual(self.provider.calls, 0)

    def test_missing_and_duplicate_required_callback_fields(self):
        st, headers, _ = self.req("GET", "/auth/github/start")
        self.assertEqual(st, 303)
        state = parse_qs(urlsplit(dict(headers)["Location"]).query)["state"][0]
        for url, category in (
            ("/auth/github/callback?state=" + state, "missing_code"),
            ("/auth/github/callback?code=code-token-12345", "missing_state"),
            ("/auth/github/callback?code=code-token-12345&code=other-token-12345&state=" +
             state, "duplicate_code_or_state"),
        ):
            with self.subTest(category=category):
                with self.assertLogs("control_center.server", level="WARNING") as logs:
                    res = self.req("GET", url, {"Cookie": STATE_COOKIE + "=" + state})
                self.assertEqual(res[0], 403)
                self.assertIn("category=" + category, "\\n".join(logs.output))
        self.assertEqual(self.provider.calls, 0)

    def test_denied_user_and_wrong_state(self):
        st, h, _ = self.req("GET", "/auth/github/start")
        state = parse_qs(urlsplit(dict(h)["Location"]).query)["state"][0]
        self.assertEqual(self.req("GET", "/auth/github/callback?code=code-token-12345&state=" + state,
                                  {"Cookie": STATE_COOKIE + "=wrong-state"})[0], 403)
        self.provider.user_id = 2
        self.assertEqual(self.req("GET", "/auth/github/callback?code=code-token-12345&state=" + state,
                                  {"Cookie": STATE_COOKIE + "=" + state})[0], 403)
        self.assertEqual(self.req("GET", "/api/overview")[0], 401)


if __name__ == "__main__":
    unittest.main()
