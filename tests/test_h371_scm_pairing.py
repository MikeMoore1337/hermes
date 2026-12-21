"""Offline owner binding and cross-profile rejection."""
import ast
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import unittest

from device_fabric import h371_scm_enrollment as client
from device_fabric import native_brc_enrollment as reader


class TestServicePairing(unittest.TestCase):
    def test_scm_only(self):
        def post(path, body):
            self.assertEqual(path, "/device/start")
            self.assertEqual(json.loads(body), {"client_name": "H454 Windows SCM read-only"})
            return 200, json.dumps(dict(device_code="x"*32, user_code="ABCD-EFGH",
                                        verification_uri="", verification_uri_complete="",
                                        interval=1, expires_in=120)).encode()

        with self.assertRaises(client.EnrollmentDenied):
            client.start("windows", post=post)
        request = client.start("windows-scm", post=post)
        self.assertEqual(request.target, "windows-scm")
        self.assertNotIn("windows-scm", reader.NAME)

    def test_scm_poll_rejects_reader_identity(self):
        pending = client.Pending("windows-scm", "x" * 32, "ABCD-EFGH", 1, 120)
        url = "wss://mcp.mikemoore.top/ws"

        def post(path, body):
            assert path == "/device/poll"
            assert json.loads(body) == {"name": "H454 Windows SCM read-only",
                                        "platform": "win32", "device_code": "x" * 32}
            return 200, json.dumps(dict(device_id="h454-win-native-" + "a" * 32,
                                        device_token="brc_dev_" + "x" * 48,
                                        token_type="bearer", ws_url=url)).encode()

        with self.assertRaises(client.EnrollmentDenied):
            client.poll(pending, post=post, expected_ws_url=url)


    @unittest.skipIf(sys.platform == "win32", "Linux owner operator")
    def test_separate_owner_binding(self):
        from scripts import h371_scm_owner_pair as owner

        db = sqlite3.connect(":memory:", isolation_level=None)
        db.row_factory = sqlite3.Row
        db.executescript("""
            CREATE TABLE users(id,username);
            INSERT INTO users VALUES('owner','admin');
            CREATE TABLE devices(name,device_id);
            CREATE TABLE device_codes(client_name,user_code,device_code,approved,
                                      denied,user_id,device_id,created_at,expires_at);
        """)
        original = ("H454 Windows native read-only", "h454-win-native-" + "a"*32)
        db.execute("INSERT INTO devices VALUES(?,?)", original)
        db.execute("INSERT INTO device_codes VALUES(?,?,?,0,0,NULL,NULL,1,120000)",
                   (client.NAME["windows-scm"], "ABCD-EFGH", "x"*32))
        row = owner.pending(db, "windows-scm", "ABCD-EFGH", 100)
        kwargs = dict(target="windows-scm", user_code="ABCD-EFGH", original=row,
                      new_hex="b"*32, now_ms=100)
        identity = owner.approve(db, **kwargs)
        assert identity == "h454-win-scm-" + "b"*32
        assert client.IDENTITY["windows-scm"].fullmatch(identity)
        assert not reader.IDENTITY["windows"].fullmatch(identity)
        with self.assertRaises(owner.PairDenied):
            owner.approve(db, **kwargs)
        assert [tuple(r) for r in db.execute("SELECT * FROM devices")] == [original]
        db.close()

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_relay_profiles(self):
        path = Path(__file__).resolve().parents[1] / "scripts/h454_native_pair_relay_patch.py"
        block = next(ast.literal_eval(n.value) for n in ast.parse(path.read_text(encoding="utf8")).body
                     if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) == "BLOCK")
        harness = """
const assert = require('node:assert/strict');
function check(row, name, platform='win32', device_id, exists=false) {
    const store = {getDevice: () => exists};
    const res = {status: code => ({json: () => code})};
""" + block + """
    return 200;
}
const scm = {client_name:'H454 Windows SCM read-only', device_id:'h454-win-scm-'+'a'.repeat(32)};
const old = {client_name:'H454 Windows native read-only', device_id:'h454-win-native-'+'b'.repeat(32)};
for (const row of [scm, old]) {
    const other = row === scm ? old : scm;
    assert.equal(check(row,row.client_name),200);
    assert.equal(check(row,other.client_name),403);
    assert.equal(check({...row,device_id:other.device_id},row.client_name),403);
    assert.equal(check(row,row.client_name,'linux'),403);
    assert.equal(check(row,row.client_name,'win32',row.device_id),403);
    assert.equal(check(row,row.client_name,'win32',undefined,true),403);
}
"""
        subprocess.run(["node", "-"], input=harness, text=True, timeout=10, check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_scm_status_requires_current_owner(self):
        path = Path(__file__).resolve().parents[1] / "scripts/h454_native_brc_status_patch.py"
        route = next(ast.literal_eval(n.value) for n in ast.parse(path.read_text(encoding="utf8")).body
                     if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) == "ROUTE")
        harness = """
const assert = require('node:assert/strict');
let check;
const app = {get: (path, handler) => {check = handler;}};
const cfg = {adminUser: 'owner'};
const row = {name:'H454 Windows SCM read-only', platform:'win32',
             device_id:'h454-win-scm-'+'a'.repeat(32), user_id:1, paused:0};
const store = {getDeviceByToken: t => t === 'x'.repeat(48) ? row : null,
               getUserByName: () => ({id:1})};
""" + route + """
const res = {set:()=>{}, status:code=>({json:()=>code})};
const run = t => check({originalUrl:'/device/native-status',
                         headers:{authorization:'Bearer '+t.repeat(48)}},res);
assert.equal(run('x'),200);
assert.equal(run('y'),403);
row.paused=1;
assert.equal(run('x'),403);
row.paused=0;
row.user_id=2;
assert.equal(run('x'),403);
row.user_id=1;
row.device_id='h454-win-native-'+'a'.repeat(32);
assert.equal(run('x'),403);
"""
        subprocess.run(["node", "-"], input=harness, text=True, timeout=10, check=True)
