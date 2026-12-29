"""Only transport-supplied verified sessions may list or call this dormant tool."""
from dataclasses import replace
from datetime import timedelta
import json
from unittest import TestCase
from unittest.mock import Mock, patch

from control_center import diagnostic_mcp as mcp
from tests.diagnostics_cases import NOW

CALL = dict(jsonrpc="2.0", id=1, method="tools/call", params={"name": mcp.NAME, "arguments": {}})


class ToolTests(TestCase):
    def setUp(self):
        self.session = mcp.VerifiedSession(8, "chatgpt", mcp.SCOPE, NOW + timedelta(seconds=1))
        self.read = Mock(return_value={"diagnostics": {"schema": "hermes-diagnostics-v1"}})
        self.owner = Mock(return_value=8)
        self.verify = Mock(return_value=self.session)
        self.tool = mcp.OwnerDiagnostics(current_owner=self.owner, verify_session=self.verify,
                                         client="chatgpt", clock=lambda: NOW, read=self.read)

    def test_owner_only_list_and_denied_session_never_reads(self):
        request = json.dumps(dict(CALL, method="tools/list", params={})).encode()
        result = self.tool.handle(request)["result"]
        self.assertEqual([x["name"] for x in result["tools"]], [mcp.NAME])
        self.assertTrue(result["tools"][0]["annotations"]["readOnlyHint"])
        for session in (None, True, replace(self.session, client="codex"), replace(self.session, subject=True),
                        replace(self.session, expires_at=NOW), replace(self.session, subject=9),
                        replace(self.session, scope="*")):
            self.verify.return_value = session
            for body in (request, json.dumps(CALL).encode()):
                self.assertEqual(self.tool.handle(body)["error"]["code"], -32001)
        self.read.assert_not_called()

    def test_revocation_or_change_during_read_releases_nothing(self):
        self.owner.side_effect = [8, 9]
        result = self.tool.handle(json.dumps(CALL).encode())
        self.assertEqual(result["error"]["code"], -32001)
        self.assertNotIn("result", result)
        self.read.assert_called_once()

    def test_no_alias_arguments_bearer_or_duplicate_keys(self):
        bodies = [b'{"id":1,"id":2}', b'{' * 1025, b'[]', b'\xff']
        for field in ("path", "command", "owner", "device", "url", "_meta", "authorization", "now"):
            bodies.append(json.dumps(dict(CALL, params=dict(name=mcp.NAME, arguments={field: "PRIVATE"}))).encode())
        for data in (dict(CALL, params={"name": "other"}), dict(CALL, method="tools/write"),
                     dict(CALL, id=True), dict(CALL, params=None), dict(CALL, owner=8)):
            bodies.append(json.dumps(data).encode())
        for request in bodies:
            result = self.tool.handle(request)
            self.assertIn("error", result)
            self.assertNotIn("PRIVATE", json.dumps(result))
        self.read.assert_not_called()

    def test_disabled_or_failed_no_fallback_or_exception_text(self):
        with patch.dict("os.environ", HERMES_CC_DIAGNOSTICS="0"):
            self.assertIn("error", self.tool.handle(json.dumps(CALL).encode()))
        self.read.assert_not_called()
        self.read.side_effect = OSError("PRIVATE")
        reply = self.tool.handle(json.dumps(CALL).encode())
        self.assertEqual(reply["error"]["message"], "unavailable")
        self.assertNotIn("PRIVATE", json.dumps(reply))
