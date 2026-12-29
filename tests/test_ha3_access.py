"""HA-3.1. No Docker, user profile, browser or external API needed."""

import base64
from dataclasses import replace
import hashlib
from urllib.parse import urlsplit
import unittest

from scripts import ha1_candidate as pin
from scripts.ha3.access import Caller, Reader, Refused
from scripts.ha3.loopback import Grant, fields


class ReadTests(unittest.TestCase):
    def setUp(self):
        self.who = Caller("owner", "new", "current")
        self.sent = []
        self.now = 10
        self.row = dict(name="lab", aliases=["lab-sandbox", "lab project"], deviceId="test-id",
                        scope="sandbox", root="/workspace/lab", branch="main",
                        origin="test", device_status="online")
        self.rows = [self.row]
        self.binding = dict(self.row, schema=1, workspace="lab", status="resolved",
                            verification_required_before_write=True)
        self.reader = Reader(self.who, self.call, {"fresh_seconds": 300}, lambda: self.now)

    def call(self, name, args):
        self.sent.append(name)
        if name == "resolve_workspace":
            return self.binding
        return {"schema": 1, "status": "catalog", "workspaces": self.rows}

    def refresh(self):
        self.reader.read(self.who, "list_workspaces", {})

    def resolve(self, project="lab-sandbox"):
        return self.reader.read(self.who, "resolve_workspace", {"project": project})

    def test_owner_session_client_and_initiator_are_not_tool_arguments(self):
        for key in ("owner", "session", "client", "origin"):
            with self.subTest(key=key), self.assertRaisesRegex(Refused, "access_denied"):
                self.reader.read(replace(self.who, **{key: "changed"}), "list_devices", {})
        for name in ("write_file", "start_process", "unknown", "list_devices", "list_workspaces"):
            with self.subTest(tool=name), self.assertRaises(Refused):
                self.reader.read(self.who, name, {"readOnlyHint": True, "owner": "changed"})
        self.assertEqual(self.sent, [])

    def test_plain_alias_requires_clarification_even_when_a_sandbox_is_online(self):
        self.rows.append(dict(self.row, name="dev", aliases=["dev"], scope="native-personal"))
        self.refresh()
        for project in ("lab", " Lab Project ", "dev", "missing"):
            with self.subTest(project=project), self.assertRaises(Refused):
                self.resolve(project)
        self.assertEqual(self.sent, ["list_workspaces"])
        self.assertEqual(self.resolve()["deviceId"], "test-id")

    def test_no_inference_from_unavailable_or_unconfirmed_profile(self):
        for state in ("offline", "paused", "unknown"):
            self.row["device_status"] = state
            with self.subTest(state=state), self.assertRaises(Refused):
                self.refresh()
                self.resolve()
        self.assertNotIn("resolve_workspace", self.sent)

    def test_missing_online_sandbox_in_chat_fails_source_comparison(self):
        from scripts.ha3.probe import check_source

        self.rows.extend([dict(self.row, name="personal", scope="native-personal", aliases=[]),
                          dict(self.row, name="paused", device_status="offline", aliases=[])])
        catalog = self.reader.read(self.who, "list_workspaces", {})
        devices = self.reader.read(self.who, "list_devices", {})
        args = {"project": "lab-sandbox"}
        binding = self.resolve()
        check_source(self.reader, args, devices, catalog, binding)
        catalog["workspaces"].pop(0)
        with self.assertRaisesRegex(ValueError, "source_parity"):
            check_source(self.reader, args, devices, catalog, binding)

    def test_expired_catalog_and_backwards_time_require_refresh(self):
        self.refresh()
        for self.now in (310, 9):
            with self.assertRaisesRegex(Refused, "stale_catalog"):
                self.resolve()
        self.assertEqual(self.sent, ["list_workspaces"])

    def test_binding_drift_and_disconnect_forget_the_snapshot(self):
        for key in ("root", "branch", "scope", "deviceId", "origin", "verification_required_before_write"):
            self.refresh()
            original = self.binding[key]
            self.binding[key] = "changed"
            with self.subTest(key=key), self.assertRaisesRegex(Refused, "unverified_binding"):
                self.resolve()
            self.binding[key] = original
            with self.assertRaisesRegex(Refused, "refresh_required"):
                self.resolve()
        self.refresh()
        self.reader.relay = lambda *_: (_ for _ in ()).throw(ConnectionError())
        with self.assertRaisesRegex(Refused, "disconnected"):
            self.resolve()
        self.reader.relay = self.call
        with self.assertRaisesRegex(Refused, "refresh_required"):
            self.resolve()
        self.refresh()
        self.assertEqual(self.resolve()["workspace"], "lab")

    def test_disable_only_selected_client(self):
        peer = Reader(replace(self.who, client="existing"), self.call, {"fresh_seconds": 300})
        self.reader.disable()
        with self.assertRaisesRegex(Refused, "access_denied"):
            self.refresh()
        self.assertEqual(peer.read(peer.caller, "list_workspaces", {})["workspaces"][0]["name"], "lab")
        self.assertEqual(self.sent, ["list_workspaces"])


class IssuerTests(unittest.TestCase):
    def setUp(self):
        self.grant = Grant("http://127.0.0.1:38020", Caller("test", "new", "chat"))
        callback = "http://127.0.0.1:38021/callback"
        self.grant.register({"redirect_uris": [callback]})
        proof = base64.urlsafe_b64encode(hashlib.sha256(b"V" * 50).digest()).decode().rstrip("=")
        url = self.grant.consent(dict(client_id="new", redirect_uri=callback, code_challenge=proof,
                                      state="one", code_challenge_method="S256", response_type="code"))
        self.form = dict(grant_type="authorization_code", client_id="new", redirect_uri=callback,
                         code=fields(urlsplit(url).query)["code"], code_verifier="V" * 50)

    def test_code_and_refresh_are_single_use_and_client_bound(self):
        first = self.grant.exchange(self.form)
        refresh = dict(grant_type="refresh_token", client_id="new", refresh_token=first["refresh_token"])
        for bad in (self.form, dict(refresh, client_id="other")):
            with self.assertRaises(Refused):
                self.grant.exchange(bad)
        second = self.grant.exchange(refresh)
        with self.assertRaises(Refused):
            self.grant.exchange(refresh)
        self.assertFalse(self.grant.authenticate("Bearer " + first["access_token"]))
        self.grant.revoke()
        self.assertFalse(self.grant.authenticate("Bearer " + second["access_token"]))
        with self.assertRaises(Refused):
            self.grant.exchange(dict(refresh, refresh_token=second["refresh_token"]))

    def test_wrong_pkce_proof_or_client_cannot_redeem_code(self):
        for patch in ({"client_id": "other"}, {"code_verifier": "unrelated"}):
            with self.assertRaises(Refused):
                self.grant.exchange(self.form | patch)
        self.assertIsNone(self.grant.access)

    def test_mirror_keeps_the_release_digest_and_is_opt_in(self):
        image = {"Os": "linux", "Architecture": "amd64", "Id": pin.IMAGE.split("@")[1],
                 "RepoDigests": ["mirror.gcr.io/" + pin.IMAGE]}
        pin.verify_image(image, mirror=True)
        with self.assertRaises(ValueError):
            pin.verify_image(image)
        with self.assertRaises(ValueError):
            pin.verify_image(image | {"RepoDigests": ["mirror.gcr.io/other:latest"]}, mirror=True)
