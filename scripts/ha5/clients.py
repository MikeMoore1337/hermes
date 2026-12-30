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
TICKET = "/api/webapp/socket-ticket?socket=gateway"
CLOSE_WINDOW = 5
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


def issue_ticket(browser):
    response = browser.post(TICKET, headers=PAGE)
    check(response.status_code == 200, "remote_ticket")
    return response.json()


def remote(browser):
    return issue_ticket(browser)["ticket"]


def connect(ticket, *, browser=False):
    from websockets.sync.client import connect as dial

    return dial(ORIGIN.replace("http:", "ws:") + "/api/ws" + ("?native_dial=browser" if browser else ""),
                origin=ORIGIN if browser else None, open_timeout=5, close_timeout=2, max_queue=None,
                subprotocols=["hermes-gateway-v1", "hermes-gateway-ticket." + ticket])


def send_request(ws, method, **params):
    key = secrets.token_hex(6)
    ws.send(json.dumps(dict(jsonrpc="2.0", id=key, method=method, params=params)))
    return key


def rpc(ws, method, **params):
    key = send_request(ws, method, **params)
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


def observe_logout(ws, sid, started):
    """Keep A open until the peer closes it or the observation window ends."""
    from websockets.exceptions import ConnectionClosed

    evidence = dict(close_code=None, close_ms=None, server_first=False, reply="none")
    try:
        key = send_request(ws, "session.resume", session_id=sid)
    except ConnectionClosed:
        # A close seen by send() can still have unread frames ahead of it.
        # Only recv() can confirm that no queued history was delivered first.
        key = None
    try:
        while (remaining := started + CLOSE_WINDOW - time.monotonic()) > 0:
            frame = json.loads(ws.recv(timeout=remaining))
            payload = json.dumps(frame)
            if any(marker in payload for marker in (*TURNS, "accepted-")):
                evidence["reply"] = "history"
            elif "result" in frame and evidence["reply"] != "history":
                evidence["reply"] = "result"
            elif key is not None and frame.get("id") == key and evidence["reply"] == "none":
                evidence["reply"] = "error" if "error" in frame else "unknown"
    except TimeoutError:
        pass
    except ConnectionClosed as closed:
        if closed.rcvd is not None:
            evidence.update(close_code=closed.rcvd.code, server_first=closed.rcvd_then_sent is True,
                            close_ms=round((time.monotonic() - started) * 1000))
    return evidence


def socket_revoked(evidence):
    # A local close, EOF, an unrelated close code or an RPC error alone proves nothing.
    return (evidence["server_first"] is True and evidence["close_code"] == 4401
            and type(evidence["close_ms"]) is int
            and 0 <= evidence["close_ms"] <= CLOSE_WINDOW * 1000
            and evidence["reply"] in ("none", "error"))


def try_saved_ticket(ticket, deadline):
    from websockets.exceptions import InvalidStatus

    check(time.monotonic() < deadline, "expired_before_dial")
    try:
        with connect(ticket, browser=True):
            return 101
    except InvalidStatus as refused:
        check(time.monotonic() < deadline, "expired_during_dial")
        status = refused.response.status_code
        check(status in (401, 403), "unexpected_ticket_refusal")
        return status


def check_old_login(cookies):
    """Three fresh jars. A 401 can itself expire cookies on the response."""
    import httpx

    refresh = {k: v for k, v in cookies.items() if not k.startswith("hermes_session_at")}
    check(len(refresh) == len(cookies) - 1 and any(
        k.startswith("hermes_session_rt") and v for k, v in refresh.items()), "session_cookies")
    with httpx.Client(base_url=ORIGIN, cookies=cookies, trust_env=False) as old:
        sessions = old.get("/api/sessions").status_code
    with httpx.Client(base_url=ORIGIN, cookies=cookies, trust_env=False) as old:
        ticket = old.post(TICKET, headers=PAGE).status_code
    with httpx.Client(base_url=ORIGIN, cookies=refresh, trust_env=False) as old:
        rotated = old.get("/api/sessions").status_code
    check(sessions == rotated == 401 and ticket in (401, 403), "old_login")
    return dict(sessions=sessions, new_ticket=ticket, refresh=rotated)


def individual_logout(browser, other, sid):
    with connect(remote(browser), browser=True) as active, connect(remote(other), browser=True) as kept:
        history(active, sid, len(TURNS))
        history(kept, sid, len(TURNS))
        # B's older ticket is a positive control for A's unused ticket.
        issued = time.monotonic()
        control_ticket = remote(other)
        saved = issue_ticket(browser)
        deadline = issued + saved["ttl_seconds"] - 1  # issuer rounds down to whole seconds
        old, sibling = dict(browser.cookies.items()), dict(other.cookies.items())
        check(any(k.startswith("hermes_session_rt") and v and sibling.get(k) and sibling[k] != v
                  for k, v in old.items()), "independent_logins")
        started = time.monotonic()
        check(browser.post("/auth/logout", headers=PAGE).status_code == 302, "logout")
        observed = observe_logout(active, sid, started)
        status = try_saved_ticket(saved["ticket"], deadline)
        ticket_ms = round((time.monotonic() - issued) * 1000)
        with connect(control_ticket, browser=True) as extra:
            history(extra, sid, len(TURNS))
        before_restart = check_old_login(old)
        check(other.get("/api/sessions").status_code == 200, "sibling")
        history(kept, sid, len(TURNS))
    return dict(socket=observed, saved_ticket_status=status, saved_ticket_check_ms=ticket_ms,
                saved_ticket_ttl_s=saved["ttl_seconds"], sibling_ticket_accepted=True,
                sibling_http=True, sibling_same_socket=True, before_restart=before_restart), (old, sibling)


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
            return {"list_empty_of_owner": True, "known_id_denied": True}, None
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
            with httpx.Client(base_url=ORIGIN, timeout=8, trust_env=False) as other:
                login(other, password)
                logout, jars = individual_logout(browser, other, sid)
            history(desktop, sid, len(TURNS))
            check(model.posts == start + len(TURNS), "logout_posts")
            return dict(resume=sid, turns=len(TURNS), ordered=True, terminal=len(TURNS),
                        anonymous_denied=True, bad_target_denied=True, old_login_denied=True,
                        open_socket_revoked=socket_revoked(logout["socket"]), sibling_kept=True,
                        logout=logout, replay_extra_posts=model.posts - start - len(TURNS)), jars


def after_restart(instance, model, password, sid, jars, logout):
    """Check persistence before global sign-out can invalidate both logins."""
    import httpx
    from websockets.exceptions import ConnectionClosed

    old, sibling = jars
    logout["after_restart"] = check_old_login(old)
    with httpx.Client(base_url=ORIGIN, cookies=sibling, trust_env=False) as other:
        check(other.get("/api/sessions").status_code == 200, "sibling_restart")
        with connect(remote(other), browser=True) as restored:
            history(restored, sid, len(TURNS))
    logout["sibling_after_restart"] = True
    with connect(local(instance)["result"]["ticket"]) as desktop, \
            httpx.Client(base_url=ORIGIN, timeout=8, trust_env=False) as browser:
        login(browser, password)
        with connect(remote(browser), browser=True) as reopened:
            history(reopened, sid, len(TURNS))
        history(desktop, sid, len(TURNS))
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
        history(desktop, sid, len(TURNS))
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
        return dict(webapp=webapp, global_signout_closed=True, relogin=True)
