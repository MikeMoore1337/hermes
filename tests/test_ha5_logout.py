"""HA-5 Webapp logout evidence. No live gateway or optional transport in CI."""

import json
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch

from scripts import ha5_lab
from scripts.ha5 import clients


class Closed(Exception):
    def __init__(self, code=4401, server_first=True):
        self.rcvd = SimpleNamespace(code=code) if code is not None else None
        self.rcvd_then_sent = server_first


class Rejected(Exception):
    def __init__(self, status):
        self.response = SimpleNamespace(status_code=status)


TRANSPORT = SimpleNamespace(ConnectionClosed=Closed, InvalidStatus=Rejected)


@patch.dict("sys.modules", {"websockets.exceptions": TRANSPORT})
class WebappLogout(unittest.TestCase):
    def observe(self, *events, send_error=None):
        ws = Mock()
        ws.send.side_effect = send_error
        ws.recv.side_effect = events
        with patch.object(clients.secrets, "token_hex", return_value="probe"), \
                patch.object(clients.time, "monotonic", return_value=10.125):
            result = clients.observe_logout(ws, "synthetic", 10)
        self.assertEqual(json.loads(ws.send.call_args.args[0])["method"], "session.resume")
        ws.close.assert_not_called()
        return result

    def test_only_a_timely_server_auth_close_counts(self):
        observed = self.observe(Closed())
        self.assertEqual(observed, dict(close_ms=125, close_code=4401, server_first=True, reply="none"))
        self.assertTrue(clients.socket_revoked(observed))
        for event in (TimeoutError(), Closed(None), Closed(1000), Closed(1011), Closed(server_first=False)):
            with self.subTest(event=event):
                self.assertFalse(clients.socket_revoked(self.observe(event)))
        self.assertFalse(clients.socket_revoked(dict(observed, close_ms=clients.CLOSE_WINDOW * 1000 + 1)))

    def test_rpc_error_without_close_is_not_revocation(self):
        error = json.dumps({"id": "probe", "error": {"code": -32603}})
        result = self.observe(error, TimeoutError())
        self.assertEqual(result["reply"], "error")
        self.assertFalse(clients.socket_revoked(result))
        self.assertTrue(clients.socket_revoked(self.observe(error, Closed())))

    def test_close_during_send_still_drains_frames_before_accepting_revocation(self):
        queued = json.dumps({"params": {"message": clients.TURNS[0]}})
        result = self.observe(queued, Closed(), send_error=Closed())
        self.assertEqual(result["reply"], "history")
        self.assertFalse(clients.socket_revoked(result))
        self.assertFalse(clients.socket_revoked(self.observe(TimeoutError(), send_error=Closed())))
        self.assertTrue(clients.socket_revoked(self.observe(Closed(), send_error=Closed())))

    def test_later_close_cannot_erase_a_success_or_leaked_history(self):
        for reply, kind in (({"result": {}}, "result"), ({"result": clients.TURNS}, "history"),
                            ({"error": clients.TURNS[0]}, "history")):
            with self.subTest(kind=kind):
                observed = self.observe(json.dumps(dict(reply, id="probe")), Closed())
                self.assertEqual(observed["reply"], kind)
                self.assertFalse(clients.socket_revoked(observed))
                self.assertNotIn(clients.TURNS[0], json.dumps(observed))

    def test_unused_ticket_needs_explicit_refusal_before_expiry(self):
        with patch.object(clients, "connect") as dial, patch.object(clients.time, "monotonic") as clock:
            clock.return_value = 10
            with self.assertRaisesRegex(ValueError, "expired_before_dial"):
                clients.try_saved_ticket("fixture", 10)
            dial.assert_not_called()
            self.assertEqual(clients.try_saved_ticket("fixture", 20), 101)
            dial.side_effect = [Rejected(403), Rejected(503), TimeoutError(), Rejected(401)]
            self.assertEqual(clients.try_saved_ticket("fixture", 20), 403)
            with self.assertRaisesRegex(ValueError, "unexpected_ticket_refusal"):
                clients.try_saved_ticket("fixture", 20)
            with self.assertRaises(TimeoutError):
                clients.try_saved_ticket("fixture", 20)
            clock.side_effect = [19, 20]
            with self.assertRaisesRegex(ValueError, "expired_during_dial"):
                clients.try_saved_ticket("fixture", 20)

    def test_each_http_probe_starts_with_its_own_original_cookies(self):
        cookies = {"hermes_session_at_lab": "a", "hermes_session_rt_lab": "r", "binding": "b"}
        http = MagicMock()
        peer = http.Client.return_value.__enter__.return_value
        peer.get.return_value.status_code = 401
        peer.post.return_value.status_code = 403
        with patch.dict("sys.modules", {"httpx": http}):
            report = clients.check_old_login(cookies)
            self.assertEqual(report, dict(sessions=401, new_ticket=403, refresh=401))
            self.assertEqual([call.kwargs["cookies"] for call in http.Client.call_args_list],
                             [cookies, cookies, {"hermes_session_rt_lab": "r", "binding": "b"}])
            peer.get.side_effect = [SimpleNamespace(status_code=401), SimpleNamespace(status_code=200)]
            with self.assertRaisesRegex(ValueError, "old_login"):
                clients.check_old_login(cookies)

    def test_sibling_must_still_read_on_the_original_socket(self):
        a = Mock(cookies={"hermes_session_rt_lab": "first"})
        b = Mock(cookies={"hermes_session_rt_lab": "second"})
        a.post.return_value.status_code = 302
        b.get.return_value.status_code = 200
        active, kept, extra = MagicMock(), MagicMock(), MagicMock()
        active.__enter__.return_value.recv.side_effect = Closed()
        with (patch.object(clients, "connect", side_effect=[active, kept, extra]),
              patch.object(clients, "issue_ticket", side_effect=[
                  dict(ticket="one"), dict(ticket="two"), dict(ticket="control"),
                  dict(ticket="unused", ttl_seconds=30)]),
              patch.object(clients, "try_saved_ticket", return_value=403) as unused,
              patch.object(clients, "check_old_login", return_value={}),
              patch.object(clients, "history") as read):
            report, _ = clients.individual_logout(a, b, "fixture")
        a.post.assert_called_once_with("/auth/logout", headers=clients.PAGE)
        b.get.assert_called_once_with("/api/sessions")
        self.assertEqual(unused.call_args.args[0], "unused")
        self.assertEqual(read.call_args_list, [
            call(peer.__enter__.return_value, "fixture", len(clients.TURNS))
            for peer in (active, kept, extra, kept)])
        self.assertNotIn("hermes_session", json.dumps(report))

    def test_global_signout_cannot_mask_failed_individual_checks(self):
        denied = dict(sessions=401, new_ticket=403, refresh=401)
        logout = dict(socket=self.observe(Closed()), saved_ticket_status=403, sibling_ticket_accepted=True,
                      saved_ticket_check_ms=100, saved_ticket_ttl_s=30,
                      sibling_http=True, sibling_same_socket=True, sibling_after_restart=True,
                      before_restart=denied, after_restart=denied)
        protocol = dict(global_signout_closed=True, open_socket_revoked=True, old_login_denied=True,
                        sibling_kept=True, relogin=True, logout=logout)
        self.assertTrue(ha5_lab.logout_passed(protocol))
        for change in (dict(socket=self.observe(TimeoutError())), dict(saved_ticket_status=101),
                       dict(saved_ticket_check_ms=30000),
                       dict(sibling_ticket_accepted=False), dict(sibling_http=False),
                       dict(sibling_same_socket=False), dict(sibling_after_restart=False),
                       dict(before_restart=dict(denied, new_ticket=200)),
                       dict(after_restart=dict(denied, refresh=200))):
            with self.subTest(change=change):
                self.assertFalse(ha5_lab.logout_passed(dict(protocol, logout={**logout, **change})))
