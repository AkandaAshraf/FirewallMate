"""Signing in without ever sending the key.

Three pieces: the server proves itself to a caller (/hello), a browser is let
in by a one-time ticket, and what the browser then holds is a random session
value. These tests cover each, and that none can stand in for another.
"""
import hashlib
import hmac
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask import Flask, jsonify
from patience import says
from test_pages_say_what_they_know import INDEX

from ztmon import web

PORT = 5996
OTHER_PORT = 5995
KEY = "s" * 43
HOST = f"127.0.0.1:{PORT}"


def make_app(port=PORT, key=KEY):
    app = Flask(__name__)

    @app.route("/")
    def index():
        return "dashboard"

    @app.route("/api/state")
    def state():
        return jsonify({"ok": True})

    web.protect(app, port, key=key)
    return app


@pytest.fixture
def client():
    return make_app().test_client()


def get(client, path, port=PORT, **headers):
    headers.setdefault("Host", f"127.0.0.1:{port}")
    return client.get(path, headers=headers)


def session_cookie(resp, port=PORT):
    return re.search(rf"zts_{port}=([^;]+)", resp.headers["Set-Cookie"]).group(1)


def page_value(resp):
    """The page's own value, after the # of the address, which is sent to nobody."""
    return re.fullmatch(r"/[0-9a-f]{32}/#page=([\w-]{43})", resp.headers["Location"]).group(1)


def mac(key, message):
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------- /hello
NONCE = "0123456789abcdef" * 2


def test_hello_proves_the_key_without_revealing_it(client):
    resp = get(client, f"/hello?n={NONCE}")
    assert resp.status_code == 200 and resp.mimetype == "text/plain"
    answer = resp.get_data(as_text=True)
    # exactly this, so launch.ps1, restart.ps1 and the advisor can check it
    assert answer == mac(KEY, f"zts-hello|{PORT}|{NONCE}") == web.hello_answer(KEY, PORT, NONCE)
    assert KEY not in answer and "Set-Cookie" not in resp.headers
    assert resp.headers["Cache-Control"] == "no-store"
    assert get(client, f"/hello?n={'f' * 64}").status_code == 200           # the longest nonce allowed


def test_hello_answer_depends_on_the_port_the_key_and_the_nonce():
    here = get(make_app().test_client(), f"/hello?n={NONCE}").get_data(as_text=True)
    there = get(make_app(OTHER_PORT).test_client(), f"/hello?n={NONCE}", port=OTHER_PORT).get_data(as_text=True)
    other_key = get(make_app(key="t" * 43).test_client(), f"/hello?n={NONCE}").get_data(as_text=True)
    other_nonce = get(make_app().test_client(), f"/hello?n={NONCE[::-1]}").get_data(as_text=True)
    assert len({here, there, other_key, other_nonce}) == 4
    # an answer relayed from the other dashboard does not pass for this one
    assert there != web.hello_answer(KEY, PORT, NONCE)


@pytest.mark.parametrize("nonce", [
    "", "abc", "f" * 31, "f" * 65, "F" * 32, "g" * 32, "f" * 31 + "%0a", "f" * 32 + "%0a",
    "f" * 16 + "|" + "f" * 16, "f" * 16 + "%7C5055%7C" + "f" * 16, " " + "f" * 32,
])
def test_hello_refuses_anything_but_a_plain_hex_nonce(client, nonce):
    resp = get(client, f"/hello?n={nonce}")
    assert resp.status_code == 400 and len(resp.get_data()) < 100
    assert get(client, "/hello").status_code == 400


def test_hello_is_the_only_thing_answered_without_signing_in(client):
    # the host and cross-site checks still come first
    assert get(client, f"/hello?n={NONCE}", Host="attacker.example").status_code == 403
    assert get(client, f"/hello?n={NONCE}", Host=f"127.0.0.1:{OTHER_PORT}").status_code == 403
    assert get(client, f"/hello?n={NONCE}", **{"Sec-Fetch-Site": "cross-site"}).status_code == 403
    # and nothing near it is open
    for path in ("/hello/", "/hello/x", "/Hello", "/hello.json", "/api/hello", "/", "/api/state"):
        assert get(client, f"{path}?n={NONCE}").status_code == 401, path
    for method in ("post", "put", "delete", "head"):
        call = getattr(client, method)
        assert call(f"/hello?n={NONCE}", headers={"Host": HOST}).status_code == 401, method


def test_a_hello_answer_cannot_be_presented_as_a_ticket(client):
    """Whoever can reach the port can have any nonce signed by /hello. That
    must never add up to a ticket: the two are signed under different words."""
    stamp = int(time.time() * 1000)
    for nonce in (NONCE, f"{stamp:032x}", "f" * 64):
        signed = get(client, f"/hello?n={nonce}").get_data(as_text=True)
        assert get(client, f"/?t={stamp}.{nonce}.{signed}").status_code == 401
    assert web.HELLO_PREFIX != web.TICKET_PREFIX
    assert not web.TICKET_PREFIX.startswith(web.HELLO_PREFIX)
    assert not web.HELLO_PREFIX.startswith(web.TICKET_PREFIX)
    # the nonce cannot carry a separator, so it cannot smuggle in extra fields
    assert not web._NONCE.fullmatch(f"{'f' * 16}|{'f' * 16}")


# ------------------------------------------------------------------ tickets
def test_a_ticket_is_exactly_this(client):
    ticket = web.make_ticket(KEY, PORT, now=1_900_000_000.25)
    stamp, nonce, signed = ticket.split(".")
    assert stamp == "1900000000250" and re.fullmatch(r"[0-9a-f]{32}", nonce)
    assert signed == mac(KEY, f"zts-ticket|{PORT}|{stamp}|{nonce}")
    assert web.ticket_url(KEY, PORT).startswith(f"http://127.0.0.1:{PORT}/?t=")
    assert KEY not in web.ticket_url(KEY, PORT)
    assert web.make_ticket(KEY, PORT) != web.make_ticket(KEY, PORT)          # a fresh nonce each time


def test_a_ticket_signs_in_once(client):
    ticket = web.make_ticket(KEY, PORT)
    first = get(client, f"/?t={ticket}")
    assert first.status_code == 302 and page_value(first)
    fresh = make_app().test_client()                  # same server state is needed for a replay:
    assert get(fresh, "/").status_code == 401         # (a different process knows nothing of it)
    replay = client.application.test_client()         # another browser, same server
    again = get(replay, f"/?t={ticket}")
    assert again.status_code == 401 and "Set-Cookie" not in again.headers
    assert get(replay, "/api/state").status_code == 401
    page = {web.PAGE_HEADER: page_value(first)}
    assert get(client, "/api/state", **page).status_code == 200              # the first browser is still in


def test_a_ticket_for_the_other_dashboard_is_refused():
    sentinel = make_app(5055).test_client()
    sessions = make_app(5056).test_client()
    for_sessions = web.make_ticket(KEY, 5056)
    assert get(sentinel, f"/?t={for_sessions}", port=5055).status_code == 401
    assert get(sessions, f"/?t={for_sessions}", port=5056).status_code == 302   # and fine where it belongs


def test_a_ticket_made_with_another_key_is_refused(client):
    assert get(client, f"/?t={web.make_ticket('t' * 43, PORT)}").status_code == 401


def test_a_ticket_expires(client):
    now = time.time()
    assert get(client, f"/?t={web.make_ticket(KEY, PORT, now=now - web.TICKET_SECONDS - 2)}").status_code == 401
    assert get(client, f"/?t={web.make_ticket(KEY, PORT, now=now - 3600)}").status_code == 401
    assert get(client, f"/?t={web.make_ticket(KEY, PORT, now=now + 60)}").status_code == 401     # nor post-dated
    assert get(client, f"/?t={web.make_ticket(KEY, PORT, now=now - web.TICKET_SECONDS + 5)}").status_code == 302


def test_an_expired_ticket_stays_refused_and_the_used_list_does_not_grow(client, monkeypatch):
    ticket = web.make_ticket(KEY, PORT)
    assert get(client, f"/?t={ticket}").status_code == 302
    start = time.time()
    # well after the window: the nonce has been forgotten, and the age check holds
    monkeypatch.setattr(web.time, "time", lambda: start + 600)
    assert get(client, f"/?t={ticket}").status_code == 401
    later = web.make_ticket(KEY, PORT)                               # made at the patched time
    assert get(client, f"/?t={later}").status_code == 302            # forgetting old nonces ran without error
    assert get(client, f"/?t={later}").status_code == 401


def test_a_ticket_made_before_this_server_took_the_port_is_refused(client, monkeypatch):
    """A ticket that went to whatever held the port earlier must be worthless
    to the dashboard that starts there afterwards."""
    earlier = web.make_ticket(KEY, PORT, now=time.time() - 5)
    monkeypatch.setitem(web._bound_at, PORT, (time.time() - 1, time.monotonic() - 1))
    assert get(client, f"/?t={earlier}").status_code == 401
    assert get(client, f"/?t={web.make_ticket(KEY, PORT)}").status_code == 302


def test_a_clock_set_back_after_the_start_locks_nobody_out(client, monkeypatch):
    """The dashboard starts with Windows, when the clock may still be hours ahead."""
    start = time.time()
    monkeypatch.setitem(web._bound_at, PORT, (start - 10, time.monotonic() - 10))
    monkeypatch.setattr(web.time, "time", lambda: start - 7200)
    assert get(client, f"/?t={web.make_ticket(KEY, PORT)}").status_code == 302
    assert get(client, f"/?t={web.make_ticket(KEY, PORT, now=start - 7215)}").status_code == 401      # before the start


@pytest.mark.parametrize("ahead", [0.001, 0.016, 30.0])
def test_a_ticket_made_right_at_the_start_counts_when_one_clock_runs_ahead_of_the_other(client, monkeypatch, ahead):
    """Up to Python 3.12 both clocks go in steps of 16 ms, each rounded in its own way. Or the clock was set right."""
    start, ticks = time.time(), time.monotonic()
    monkeypatch.setitem(web._bound_at, PORT, (start, ticks))
    first, before = web.make_ticket(KEY, PORT, now=start), web.make_ticket(KEY, PORT, now=start - 0.005)
    monkeypatch.setattr(web, "time", SimpleNamespace(time=lambda: start + 2 + ahead, monotonic=lambda: ticks + 2))
    assert get(client, f"/?t={before}").status_code == 401
    assert get(client, f"/?t={first}").status_code == 302


@pytest.mark.parametrize("mangle", [
    lambda s, n, m: "",
    lambda s, n, m: f"{s}.{n}",
    lambda s, n, m: f"{s}.{n}.{m}.extra",
    lambda s, n, m: f"{s}.{n}.{m[:-1]}",
    lambda s, n, m: f"{s}.{n}.{m[:-1]}{'0' if m[-1] != '0' else '1'}",
    lambda s, n, m: f"{int(s) + 1}.{n}.{m}",                       # a changed time breaks the signature
    lambda s, n, m: f"{s}.{n[::-1]}.{m}",
    lambda s, n, m: f"{s}.{n.upper()}.{m}",
    lambda s, n, m: f"{s}.{n}.{m.upper()}",
    lambda s, n, m: f"0{s}.{n}.{m}",
    lambda s, n, m: f"-{s}.{n}.{m}",
    lambda s, n, m: f"{s}.{n}.{m}%0a",
    lambda s, n, m: f"{s}|{n}|{m}",
    lambda s, n, m: f"{'9' * 40}.{n}.{m}",
    lambda s, n, m: f"{chr(0x661) * 13}.{n}.{m}",                  # digits, but not ASCII ones
])
def test_malformed_and_altered_tickets_are_refused(client, mangle):
    stamp, nonce, signed = web.make_ticket(KEY, PORT).split(".")
    value = mangle(stamp, nonce, signed).replace("%0a", "\n")
    resp = client.get("/", query_string={"t": value}, headers={"Host": HOST})
    assert resp.status_code == 401 and "Set-Cookie" not in resp.headers


def test_a_ticket_only_works_on_the_front_page_with_get(client):
    ticket = web.make_ticket(KEY, PORT)
    assert get(client, f"/api/state?t={ticket}").status_code == 401
    assert client.post(f"/?t={ticket}", headers={"Host": HOST}).status_code == 401
    assert get(client, f"/?t={ticket}", Host="attacker.example").status_code == 403
    assert get(client, f"/?t={ticket}", **{"Sec-Fetch-Site": "cross-site"}).status_code == 403
    assert get(client, f"/?t={ticket}").status_code == 302                   # none of that spent it


# ------------------------------------------------------- the session cookie
def test_the_cookie_is_not_the_key_and_says_nothing_about_it():
    first = get(make_app().test_client(), f"/?t={web.make_ticket(KEY, PORT)}")
    second = get(make_app().test_client(), f"/?t={web.make_ticket(KEY, PORT)}")
    one, two = session_cookie(first), session_cookie(second)
    assert KEY not in first.headers["Set-Cookie"] and one != KEY
    assert len(one) >= 32
    # same key, same port, two processes: unrelated values, so not derived from the key
    assert one != two
    assert first.headers["Set-Cookie"].startswith(f"zts_{PORT}=")
    assert "HttpOnly" in first.headers["Set-Cookie"] and "SameSite=Strict" in first.headers["Set-Cookie"]
    assert "Path=/" in first.headers["Set-Cookie"]
    assert "Expires" not in first.headers["Set-Cookie"] and "Max-Age" not in first.headers["Set-Cookie"]


def test_a_session_ends_when_the_dashboard_restarts():
    before = make_app().test_client()
    came = get(before, f"/?t={web.make_ticket(KEY, PORT)}")
    value, page = session_cookie(came), {web.PAGE_HEADER: page_value(came)}
    assert get(before, "/api/state", **page).status_code == 200
    after = make_app().test_client(use_cookies=False)                        # the same key, a new process
    assert get(after, "/api/state", Cookie=f"zts_{PORT}={value}", **page).status_code == 401


def test_the_cookie_alone_opens_nothing_but_the_empty_page(client):
    """Every port on 127.0.0.1 is sent the cookie, so another account's program
    on the other dashboard's port can hold it. Without the page's own value,
    which no other port is given, it must be of no use there."""
    came = get(client, f"/?t={web.make_ticket(KEY, PORT)}")
    value, page = session_cookie(came), page_value(came)
    bare = client.application.test_client(use_cookies=False)

    def state(**headers):
        return get(bare, "/api/state", Cookie=f"zts_{PORT}={value}", **headers).status_code

    assert state() == 401
    assert state(**{web.PAGE_HEADER: "x" * 43}) == 401 and state(**{web.PAGE_HEADER: value}) == 401
    assert state(**{web.PAGE_HEADER: page}) == 200
    assert get(bare, "/", Cookie=f"zts_{PORT}={value}").status_code == 200           # the page, which holds no data
    assert get(bare, "/api/state", **{web.PAGE_HEADER: page}).status_code == 401      # nor is the other half enough
    assert get(bare, "/", **{web.PAGE_HEADER: page}).status_code == 401
    assert page != value and page not in came.headers["Set-Cookie"] and KEY not in came.headers["Location"]


def test_neither_the_key_nor_a_session_value_works_in_the_wrong_place(client):
    came = get(client, f"/?t={web.make_ticket(KEY, PORT)}")
    value, page = session_cookie(came), {web.PAGE_HEADER: page_value(came)}
    bare = client.application.test_client(use_cookies=False)
    assert get(bare, "/api/state", Cookie=f"zts_{PORT}={KEY}", **page).status_code == 401   # the key is not a cookie
    assert get(bare, "/api/state", **{web.HEADER: value}).status_code == 401            # the cookie is not a key
    assert get(bare, "/api/state", Cookie=f"zts_{OTHER_PORT}={value}", **page).status_code == 401
    assert get(bare, "/api/state", Cookie=f"zts_{PORT}={value}", **page).status_code == 200


def test_a_planted_cookie_of_the_same_name_cannot_lock_the_dashboard(client):
    """Cookies are shared by every port on 127.0.0.1, so another local page
    can set one with our name. Every value sent is tried, not just the first."""
    came = get(client, f"/?t={web.make_ticket(KEY, PORT)}")
    value, page = session_cookie(came), {web.PAGE_HEADER: page_value(came)}
    bare = client.application.test_client(use_cookies=False)

    def state(cookie):
        return get(bare, "/api/state", Cookie=cookie, **page).status_code

    assert state(f"zts_{PORT}=planted; zts_{PORT}={value}") == 200
    assert state(f"zts_{PORT}={value}; zts_{PORT}=planted") == 200
    assert state(f"other=1;zts_{PORT}=;  zts_{PORT}=x=y ; zts_{PORT}=\"{value}\"; last") == 200
    assert state(f"zts_{PORT}=planted; zts_{PORT}=also-planted") == 401
    assert state(f"xzts_{PORT}={value}") == 401 and state(f"zts_{PORT}x={value}") == 401
    assert state(f"zts_{PORT}={value}x") == 401 and state("") == 401
    assert state(f"zts_{PORT}=caf{chr(0xE9)}") == 401                             # not ASCII: refused, not a crash


def test_cookie_values_are_read_from_the_raw_header():
    values = web._cookie_values
    assert values("a=1; zts_1=x; zts_1=y", "zts_1") == ["x", "y"]
    assert values('zts_1="quoted"', "zts_1") == ["quoted"]
    assert values(None, "zts_1") == [] and values("zts_1", "zts_1") == [] and values(";;", "zts_1") == []


# ------------------------------------------------------- which start it is
def test_every_answer_names_the_start_it_comes_from(client):
    runs = {get(client, path).headers[web.RUN_HEADER] for path in (f"/hello?n={NONCE}", "/", "/api/state")}
    assert len(runs) == 1 and re.fullmatch(r"[0-9a-f]{8}", next(iter(runs)))
    assert get(make_app().test_client(), "/").headers[web.RUN_HEADER] not in runs       # the next start is another


def test_only_a_signed_in_page_is_given_the_number_for_its_title(client):
    """By that number the shortcut takes a window for ours (ztmon/window.py). Whatever listens on another port can
    be sent the cookie, and reads the public number of the start; neither may be enough to get it or work it out."""
    came = get(client, f"/?t={web.make_ticket(KEY, PORT)}")
    cookie, page = {"Cookie": f"zts_{PORT}={session_cookie(came)}"}, {web.PAGE_HEADER: page_value(came)}
    bare = client.application.test_client(use_cookies=False)
    given = get(bare, "/api/state", **cookie, **page)
    run, number = given.headers[web.RUN_HEADER], given.headers[web.WINDOW_HEADER]
    assert number == mac(KEY, f"zts-window|{PORT}|{run}")[:8] == web.window_number(KEY, PORT, run) != run
    assert web.WINDOW_HEADER not in came.headers
    for path in (f"/hello?n={NONCE}", "/", "/api/state", "/static/app.css"):
        for sent in ({}, cookie, page, {**cookie, web.PAGE_HEADER: "x" * 43}, {web.HEADER: "x" * 43}):
            answer = get(bare, path, **sent)
            assert web.WINDOW_HEADER not in answer.headers and number not in str(answer.headers), (path, sent)
    assert web.WINDOW_HEADER not in get(bare, "/api/state", Host="attacker.example", **cookie, **page).headers
    assert web.WINDOW_HEADER not in get(bare, "/api/state", **{"Sec-Fetch-Site": "same-site"}, **cookie, **page).headers
    # another port or another start: another number
    assert len({web.window_number(KEY, PORT, run), web.window_number(KEY, OTHER_PORT, run),
                web.window_number(KEY, PORT, "0" * 8), web.window_number("t" * 43, PORT, run)}) == 4


def test_which_start_it_is_is_believed_only_of_the_holder_of_the_key(monkeypatch):
    sock = web.listen_socket(0)
    sock.listen()                               # who asks before the server is up waits, and is not turned away
    port = sock.getsockname()[1]
    app = make_app(port)
    threading.Thread(target=web.serve, args=(app, port, sock), daemon=True).start()
    run = get(app.test_client(), "/", port=port).headers[web.RUN_HEADER]
    assert web.running(port, KEY) == run and says(port, KEY) == web.OURS
    assert web.running(port, "t" * 43) == "" == web.signed_in(port, "t" * 43)
    assert web.signed_in(port, KEY) == web.window_number(KEY, port, run)
    for answer in ("", "x" * 8, "0" * 9):                      # an older version says nothing
        monkeypatch.setattr(web, "_greet", lambda *_, said=answer: (web.OURS, said))
        assert web.running(port, KEY) == "" == web.signed_in(port, KEY)


def test_the_locked_page_names_its_shortcut_and_runs_no_code_of_its_own():
    app = Flask(__name__)
    web.protect(app, PORT, key=KEY, name="Active Sessions")
    resp = get(app.test_client(), "/")
    text = " ".join(resp.get_data(as_text=True).split())
    assert resp.status_code == 401 and "<title>Active Sessions - locked</title>" in text
    assert "Open Active Sessions with its shortcut on the desktop; this window can be closed." in text
    assert re.fullmatch(r'<script src="/[0-9a-f]{32}/static/signed-in\.js">',
                        *re.findall(r"<script[^>]*>[^<]*", text)) and "onclick" not in text


# ------------------------------------------------- what the browser has stored
def real_page(template):
    root = Path(web.__file__).parent.parent
    app = Flask(__name__, template_folder=str(root / "templates"), static_folder=str(root / "static"))
    app.add_url_rule("/", "page", INDEX[template])
    web.protect(app, PORT, key=KEY)
    return app.test_client()


@pytest.mark.parametrize("template, files", [("sentinel.html", 3), ("sessions.html", 3)])
def test_the_page_and_its_files_have_another_address_at_every_start(template, files):
    """A browser may keep an answer for a year, and need not ask again. What it has of an earlier start, or of a
    program that had the port in between, must not be what it shows or runs after the next sign-in."""
    seen = []
    for client in (real_page(template), real_page(template)):
        locked = re.findall(r'(?:src|href)="([^"]*/static/[^"]*)"', get(client, "/").get_data(as_text=True))
        came = get(client, f"/?t={web.make_ticket(KEY, PORT)}")
        address = came.headers["Location"].partition("#")[0]
        shown = get(client, address)
        assert shown.status_code == 200 and shown.headers["Cache-Control"] == "no-store"
        named = re.findall(r'(?:src|href)="([^":#]*)"', shown.get_data(as_text=True))       # no jump inside the page
        assert len(named) == files and len(locked) == 1
        # also from the page without that address
        assert named == re.findall(r'(?:src|href)="([^":#]*)"', get(client, "/").get_data(as_text=True))
        for file in named + locked:
            sent = get(client, file)
            assert sent.status_code == 200 and sent.mimetype in ("text/javascript", "text/css"), file
        # different before any ?, which a stored answer may have said to leave out of account
        seen.append({part.partition("?")[0] for part in [address, *named, *locked]})
        old = seen[0]
    assert len(seen[0]) == files + 1 and not seen[0] & seen[1]
    for address in old:                                                     # and an old one is no address any more
        assert get(client, address).status_code in (401, 404), address


def test_that_address_opens_nothing(client):
    start = get(client, "/").get_data(as_text=True).partition('src="')[2].partition("/static/")[0]
    assert re.fullmatch("/[0-9a-f]{32}", start)
    assert get(client, f"{start}/").status_code == 401 and get(client, f"{start}/api/state").status_code == 401
    assert get(client, f"{start}/static/x.js", Host="attacker.example").status_code == 403
    page = {web.PAGE_HEADER: page_value(get(client, f"/?t={web.make_ticket(KEY, PORT)}"))}
    assert get(client, "/api/state", **page).status_code == 200
    assert get(client, f"{start}/").status_code == 200
    assert get(client, f"{start}/api/state", **page).status_code == 404     # the rest has one address
