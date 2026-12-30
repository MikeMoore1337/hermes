"""Protocol tests, not device attestations. No listener is exposed outside HA-1."""

import json
from contextlib import closing
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import time

from scripts.ha1_probe import check, identify
from scripts.ha2.probe import HOME

PORT = 9120
ORIGIN = f"http://127.0.0.1:{PORT}"
PAGE = {"Origin": ORIGIN, "Sec-Fetch-Site": "same-origin"}
TURNS = ("desktop-start", "browser-continue", "phone-continue", "desktop-return")


def configure():
    from plugins.dashboard_auth.basic import hash_password

    password = secrets.token_urlsafe(24)
    path = HOME / "config.yaml"
    config = json.loads(path.read_text())
    # public_url engages the remote sign-in gate even on a loopback-only listener.
    config.update(gateway={"multiplex_profiles": False},
                  webapp={"enabled": True, "port": PORT, "host": "127.0.0.1",
                          "public_url": f"http://webapp.invalid:{PORT}"},
                  dashboard={"basic_auth": {"username": "fixture", "password_hash": hash_password(password),
                                             "secret": secrets.token_hex(32)}})
    config["platform_toolsets"].update(gui=[], telegram=[])
    path.write_text(json.dumps(config))
    return password


def control(verb, **params):
    pointer = HOME / "gateway.sock.path"
    with socket.socket(socket.AF_UNIX) as peer:
        peer.settimeout(4)
        peer.connect(pointer.read_text().strip() if pointer.exists() else str(HOME / "gateway.sock"))
        peer.sendall(json.dumps(dict(protocol=1, id=1, verb=verb, params=params)).encode() + b"\n")
        with peer.makefile("rb") as stream:
            return json.loads(stream.readline(65536))


def local(instance, *, wrong=False):
    return control("session-ticket", profile_id=str(HOME),
                   instance_id="wrong-instance" if wrong else instance, purpose="interactive")


def remote(browser):
    response = browser.post("/api/webapp/socket-ticket?socket=gateway", headers=PAGE)
    check(response.status_code == 200, "remote_ticket")
    return response.json()["ticket"]


def connect(ticket, *, browser=False):
    from websockets.sync.client import connect as dial

    return dial(ORIGIN.replace("http:", "ws:") + "/api/ws" + ("?native_dial=browser" if browser else ""),
                origin=ORIGIN if browser else None, open_timeout=5, close_timeout=2, max_queue=None,
                subprotocols=["hermes-gateway-v1", "hermes-gateway-ticket." + ticket])


def rpc(ws, method, **params):
    key = secrets.token_hex(6)
    ws.send(json.dumps(dict(jsonrpc="2.0", id=key, method=method, params=params)))
    deadline = time.monotonic() + 20
    while True:
        reply = json.loads(ws.recv(timeout=max(0, deadline - time.monotonic())))
        if reply.get("id") == key:
            return reply


def login(browser, password):
    response = browser.post("/auth/password-login", headers=PAGE,
                            json=dict(provider="basic", username="fixture", password=password))
    check(response.status_code == 200 and browser.get("/api/sessions").status_code == 200, "login")


def wait_for(predicate, seconds=20):
    end = time.monotonic() + seconds
    while not predicate():
        check(time.monotonic() < end, "deadline")
        time.sleep(.08)


def terminal(index):
    with closing(sqlite3.connect((HOME / "state.db").as_uri() + "?mode=ro", uri=True)) as db:
        records = db.execute("SELECT status FROM session_admissions WHERE request_id=?",
                             (TURNS[index],)).fetchall()
    return records == [("terminal",)]


def history(ws, sid, count):
    resumed = rpc(ws, "session.resume", session_id=sid)["result"]
    check(resumed["session_id"] == sid, "resume_identity")
    messages = resumed["messages"]
    expected = [(role, value) for i in range(count) for role, value in
                (("user", TURNS[i]), ("assistant", f"accepted-{i}"))]
    actual = [(m["role"], m["content"]) for m in messages if m["role"] in ("user", "assistant")]
    check(actual == expected and all(terminal(i) for i in range(count)), "history_order")


def browser_probe(password):
    script = Path(__file__).with_name("browser.cjs")
    if not script.exists():
        return {"result": "NOT_RUN"}
    from scripts.ha4 import diagnostics as diag, fixtures

    snapshots = {}
    for case in diag.CASES:
        diag.stage(case)
        snapshots[case] = diag.panel(now=fixtures.NOW)
    diag.stage("normal")
    packet = dict(password=password, origin=ORIGIN, snapshots=snapshots)
    child = subprocess.run(["node", str(script)], input=json.dumps(packet),
                           text=True, capture_output=True, timeout=90)
    result = json.loads(child.stdout)
    if child.returncode != 0:
        raise ValueError("browser_check")
    check(result.get("sent") and result["sdk_reads"] == [1, 1, 0, 1], "sdk_cycle")
    return result


def exercise(env, instance, model, password, neighbor):
    import httpx

    desc = identify(env)
    check(desc["api_origin"] == ORIGIN and desc["instance_id"] == instance, "destination")
    status = control("webapp-status")["result"]
    check(status["state"] == "serving" and status["bind_host"] == "127.0.0.1", "webapp")
    check(not local(instance, wrong=True)["ok"], "wrong_target")
    with connect(local(instance)["result"]["ticket"]) as desktop:
        if neighbor:
            listing = rpc(desktop, "session.list")["result"]
            rejected = rpc(desktop, "session.resume", session_id=neighbor)
            check(neighbor not in json.dumps(listing) and "error" in rejected
                  and TURNS[0] not in json.dumps(rejected) and model.posts == 0, "neighbor")
            return {"list_empty_of_owner": True, "known_id_denied": True}
        with httpx.Client(base_url=ORIGIN, timeout=8, trust_env=False) as browser:
            check(browser.get("/api/sessions").status_code == 401, "anonymous")
            bad = browser.post("/auth/password-login", headers=PAGE,
                               json=dict(provider="basic", username="fixture", password="wrong"))
            check(bad.status_code in (400, 401, 403) and browser.get("/api/sessions").status_code == 401,
                  "bad_login")
            login(browser, password)
            result = rpc(desktop, "session.create", request_id="ha5-chat", source="gui",
                         cwd=str(HOME), toolsets=[])["result"]
            sid = result["session_id"]
            start = model.posts
            for index, text in enumerate(TURNS):
                def respond(body):
                    check(not body.get("tools") and text in body["messages"][-1]["content"], "client_scope")
                    return 200, {"content": f"accepted-{index}"}

                model.respond = respond
                if index == 0:
                    ws = desktop
                else:
                    web = index == 1
                    ws = connect(remote(browser) if web else local(instance)["result"]["ticket"], browser=web)
                    history(ws, sid, index)
                submitted = rpc(ws, "prompt.submit", session_id=sid, input_id=text, text=text)
                check(submitted["result"]["status"] == "queued", "admission")
                if index:
                    ws.close()
                wait_for(lambda: terminal(index))
                check(not model.error and model.posts == start + index + 1, "posts")
            history(desktop, sid, len(TURNS))
            repeated = rpc(desktop, "prompt.submit", session_id=sid, input_id=TURNS[-1], text=TURNS[-1])
            history(desktop, sid, len(TURNS))
            check("result" in repeated and model.posts == start + 4, "replay")
            old = dict(browser.cookies.items())
            with httpx.Client(base_url=ORIGIN, timeout=8, trust_env=False) as other:
                login(other, password)
                with connect(remote(browser), browser=True) as active:
                    history(active, sid, 4)
                    check(browser.post("/auth/logout", headers=PAGE).status_code == 302, "logout")
                    with httpx.Client(base_url=ORIGIN, cookies=old, trust_env=False) as revoked:
                        check(revoked.get("/api/sessions").status_code == 401 and
                              revoked.post("/api/webapp/socket-ticket?socket=gateway",
                                           headers=PAGE).status_code in (401, 403), "old_login")
                    from websockets.exceptions import ConnectionClosed
                    try:
                        after = rpc(active, "session.resume", session_id=sid)
                        denied = "error" in after and TURNS[0] not in json.dumps(after)
                        check(denied or TURNS[0] in json.dumps(after.get("result", {})), "unknown_logout")
                    except ConnectionClosed:
                        denied = True
                check(other.get("/api/sessions").status_code == 200, "sibling")
                login(browser, password)
                with connect(remote(browser), browser=True) as reopened:
                    history(reopened, sid, 4)
                history(desktop, sid, 4)
            # Global sign-out is a separate recovery operation, never a per-client logout.
            with connect(remote(browser), browser=True) as live:
                history(live, sid, 4)
                check(control("webapp-sign-out")["result"]["signed_out"], "rotate")
                try:
                    rpc(live, "session.list")
                except ConnectionClosed:
                    pass
                else:
                    raise ValueError("socket_not_closed")
            history(desktop, sid, 4)
            protocol_posts = model.posts

            def web_reply(body):
                check(not body.get("tools") and "webapp-live" in body["messages"][-1]["content"],
                      "webapp_scope")
                return 200, {"content": "webapp-ack"}

            model.respond = web_reply
            webapp = browser_probe(password)
            webapp["posts"] = model.posts - protocol_posts
            if webapp.get("loaded") and webapp.get("sent"):
                resumed = rpc(desktop, "session.resume", session_id=sid)["result"]
                check(resumed["session_id"] == sid and [m["content"] for m in resumed["messages"][-2:]]
                      == ["webapp-live", "webapp-ack"] and webapp["posts"] == 1, "browser_history")
                webapp["seen_on_return"] = True
            return {"webapp": webapp, "global_signout_closed": True, "resume": sid, "turns": 4, "ordered": True, "terminal": 4,
                    "anonymous_denied": True, "bad_target_denied": True, "old_login_denied": True,
                    "open_socket_revoked": denied, "sibling_kept": True, "relogin": True,
                    "replay_extra_posts": protocol_posts - start - 4}
