"""Who may use which address of the two dashboards.

The addresses come from the programs themselves (url_map), so one that is added
later is here by itself, and fails until somebody decides who may use it and
writes that into WHO. Behind the real checks stands only a note of what was
reached: nothing here depends on what an address does, or does it.

At the end the real thing: looking at a page changes nothing.

    python tests/test_every_route.py        # who may use what, as a table
"""
import importlib.util
import io
import json
import re
import sys
import time
from pathlib import Path

import pytest
from werkzeug.test import EnvironBuilder

if __name__ == "__main__":
    sys.path[:0] = [str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]
    import conftest  # noqa: F401 - the throwaway folder first, as pytest does it

import sentinel_app
from conftest import HELPER_KEY, LISTS_KEY, SENTINEL_KEY
from ztmon import core, web

ROOT = Path(__file__).resolve().parent.parent

# Who may use an address, besides the owner's key and a window that is signed in, which may use all of them:
#   anybody   whoever is at this PC: nothing there is private, and nothing happens
#   window    also a browser that has only the cookie, which every port of 127.0.0.1 is sent
#   helper    also the AI helper, with its key
#   lists     also the part that downloads the threat lists, with its key
#   owner     nobody else
WHO = {
    "FirewallMate": """
        GET     /                           window
        GET     /static/<path:filename>     anybody
        GET     /api/state                  helper
        GET     /api/events                 helper
        GET     /api/blocks                 owner
        GET     /api/connections            owner
        GET     /api/firewall               owner
        POST    /api/firewall               owner
        POST    /api/block                  owner
        POST    /api/allowlist              owner
        POST    /api/respond                owner
        POST    /api/remote                 owner
        POST    /api/hide                   owner
        POST    /api/zerotier/mine          owner
        POST    /api/notify                 owner
        POST    /api/check-after            owner
        POST    /api/acknowledge            owner
        POST    /api/test-toast             owner
        POST    /api/trial/mark             owner
        POST    /api/ask                    owner
        POST    /api/advice                 helper
        DELETE  /api/advice                 owner
        POST    /api/advisor/choose         owner
        POST    /api/advisor/test           owner
        POST    /api/advisor/tested         helper
        POST    /api/advisor/poll           helper
        POST    /api/advisor/answer         helper
        POST    /api/advisor/connections    helper
        POST    /api/advisor/decision       helper
        POST    /api/lists/choose           owner
        POST    /api/lists/now              owner
        POST    /api/lists/job              lists
        POST    /api/lists/part             lists
        POST    /api/lists/done             lists
        POST    /api/patterns/daily         owner
        POST    /api/patterns/now           owner
        POST    /api/patterns/part          lists
        POST    /api/patterns/done          lists
        """,
    "Active Sessions": """
        GET     /                           window
        GET     /static/<path:filename>     anybody
        GET     /api/sessions               owner
        """}
MAY = {(board, method, path): who for board, table in WHO.items()
       for method, path, who in (line.split() for line in table.strip().splitlines())}
PORTS = {"FirewallMate": 5055, "Active Sessions": 5056}


def _own_copy():
    """The sessions dashboard, apart from the one other tests put their own key on."""
    spec = importlib.util.spec_from_file_location("sessions_app_of_this_test", ROOT / "sessions_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sessions_app = _own_copy()
web.protect(sessions_app.app, PORTS["Active Sessions"], key=SENTINEL_KEY)         # the two share the owner's key
APPS = {"FirewallMate": sentinel_app.app, "Active Sessions": sessions_app.app}
RULES = [(board, method, rule.rule) for board, app in APPS.items() for rule in app.url_map.iter_rules()
         for method in sorted(rule.methods - {"HEAD", "OPTIONS"})]
PATHS = sorted({(board, path) for board, _, path in RULES})
CHANGING = [rule for rule in RULES if rule[1] != "GET"]


def real(path: str) -> str:
    """An address of that form."""
    return re.sub(r"<[^>]*>", "app.css", path)


class Door:
    """One dashboard with its real checks, and a note of what got past them."""

    def __init__(self, board: str, app):
        self.board, self.app, self.host = board, app, f"127.0.0.1:{PORTS[board]}"
        self.reached: list[tuple[str, str]] = []

    def view(self, path: str):
        def note(**_):
            from flask import request
            self.reached.append((request.method, path))
            return "reached"
        return note

    def ask(self, method: str, path: str, sent: dict | None = None, **more):
        """(status, how many views were reached, the answer). Every answer is looked at for what a page of
        somebody else could use."""
        before = len(self.reached)
        builder = EnvironBuilder(method=method, path="/", headers={"Host": self.host, **(sent or {})}, **more)
        environ = builder.get_environ()
        path, _, query = path.partition("?")
        environ.update(PATH_INFO=path, QUERY_STRING=query)
        got = self.app.test_client(use_cookies=False).open(environ)
        assert got.headers["X-Frame-Options"] == "DENY", (method, path)
        assert "frame-ancestors 'none'" in got.headers["Content-Security-Policy"], (method, path)
        assert got.headers["X-Content-Type-Options"] == "nosniff", (method, path)
        assert got.headers["Cross-Origin-Resource-Policy"] == "same-origin", (method, path)
        assert got.headers["Cross-Origin-Opener-Policy"] == "same-origin", (method, path)
        assert not [name for name, _ in got.headers if name.lower().startswith("access-control")], (method, path)
        return got.status_code, len(self.reached) - before, got

    def window(self) -> tuple[dict, dict]:
        """What a browser that is signed in sends: (its cookie, the page's own value)."""
        came = self.ask("GET", f"/?t={web.make_ticket(SENTINEL_KEY, PORTS[self.board])}")[2]
        assert came.status_code == 302
        return ({"Cookie": came.headers["Set-Cookie"].split(";")[0]},
                {web.PAGE_HEADER: came.headers["Location"].partition("=")[2]})


@pytest.fixture
def door(sentinel, monkeypatch):
    def open_(board: str) -> Door:
        app = APPS[board]
        made = Door(board, app)
        for rule in app.url_map.iter_rules():
            monkeypatch.setitem(app.view_functions, rule.endpoint, made.view(rule.rule))
        return made
    return open_


# ------------------------------------------------------------------ who may use what
def test_for_every_address_somebody_decided_who_may_use_it():
    missing, gone = set(RULES) - set(MAY), set(MAY) - set(RULES)
    assert not missing, f"decide who may use these, and write it into WHO: {sorted(missing)}"
    assert not gone, f"these are in WHO and no longer in the program: {sorted(gone)}"
    assert set(MAY.values()) <= {"anybody", "window", "helper", "lists", "owner"}
    assert len(RULES) == len(set(RULES))
    # what the program lets the two keys do is what is decided here
    for name, routes in (("helper", web.HELPER_ROUTES), ("lists", web.LISTS_ROUTES)):
        assert {(method, path) for (_, method, path), who in MAY.items() if who == name} == routes
    # nobody but the owner changes anything, apart from the two parts that hand in their work
    assert not [rule for rule in CHANGING if MAY[rule] in ("anybody", "window")]


@pytest.mark.parametrize("board, method, path", RULES)
def test_who_gets_in(door, board, method, path):
    who = MAY.get((board, method, path))
    assert who, "decide who may use it, and write it into WHO"
    dash = door(board)
    cookie, page = dash.window()
    key, name = SENTINEL_KEY, f"zts_{PORTS[board]}"
    other = f"zts_{PORTS['Active Sessions' if board == 'FirewallMate' else 'FirewallMate']}"
    nobody = {
        "nothing": {}, "an empty key": {web.HEADER: ""}, "another key": {web.HEADER: "x" * 43},
        "the key cut short": {web.HEADER: key[:-1]}, "the key and more": {web.HEADER: key + "k"},
        "the key in capitals": {web.HEADER: key.upper()}, "the key twice": {web.HEADER: f"{key}, {key}"},
        "the key as a password": {"Authorization": f"Bearer {key}"},
        "the key as the cookie": {"Cookie": f"{name}={key}", **page},
        "the key as the page's value": {**cookie, web.PAGE_HEADER: key} if path != "/" else {web.PAGE_HEADER: key},
        "the page's value alone": page, "the page's value as the key": {web.HEADER: page[web.PAGE_HEADER]},
        "the cookie as the key": {web.HEADER: cookie["Cookie"].partition("=")[2]},
        "a made-up cookie": {"Cookie": f"{name}=x", **page}, "an empty cookie": {"Cookie": f"{name}=", **page},
        "the cookie of the other dashboard": {"Cookie": cookie["Cookie"].replace(name, other), **page}}
    helper, lists = {web.HEADER: HELPER_KEY}, {web.HEADER: LISTS_KEY}
    in_, out, not_you = (200, 1), (401, 0), (403, 0) if board == "FirewallMate" else (401, 0)
    expected = {
        **dict.fromkeys(nobody, in_ if who == "anybody" else out),
        "the cookie alone": in_ if who in ("anybody", "window") else out,
        "the cookie and a made-up value": in_ if who in ("anybody", "window") else out,
        "the helper's key": in_ if who in ("anybody", "helper") else not_you,
        "the lists' key": in_ if who in ("anybody", "lists") else not_you,
        "a signed-in window": in_, "the owner's key": in_}
    callers = {**nobody, "the cookie alone": cookie, "the cookie and a made-up value": {**cookie, web.PAGE_HEADER: "x"},
               "the helper's key": helper, "the lists' key": lists, "a signed-in window": {**cookie, **page},
               "the owner's key": {web.HEADER: key}}
    body = {} if method == "GET" else {"json": {}}
    got = {caller: dash.ask(method, real(path), sent, **body)[:2] for caller, sent in callers.items()}
    assert got == expected
    # nor does it help to put them into the address, or to say another method in a header
    for query in (f"?k={key}", f"?key={key}", f"?{web.HEADER}={key}", f"?page={page[web.PAGE_HEADER]}"):
        assert dash.ask(method, real(path) + query, {}, **body)[:2] == expected["nothing"], query


@pytest.mark.parametrize("board, path", PATHS)
def test_no_other_method_is_a_way_in(door, board, path):
    dash = door(board)
    known = {method for b, method, p in RULES if (b, p) == (board, path)}
    for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "PROPFIND", "CONNECT"):
        who = MAY.get((board, method, path), "")
        for name, sent in (("nothing", {}), ("helper", {web.HEADER: HELPER_KEY}), ("lists", {web.HEADER: LISTS_KEY})):
            if who in ("anybody", name) or path.startswith("/static/"):
                continue
            status, reached, _ = dash.ask(method, real(path), sent)
            assert status in (401, 403) and not reached, (method, name, status)
        status, reached, _ = dash.ask(method, real(path), {web.HEADER: SENTINEL_KEY})
        if method not in known and not (method == "HEAD" and "GET" in known):
            assert not reached and status == (200 if method == "OPTIONS" else 405), (method, status)
    # a header that asks for another method is not listened to
    for word in ("X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"):
        dash.reached.clear()
        dash.ask("GET", real(path), {web.HEADER: SENTINEL_KEY, word: "POST"})
        assert not [method for method, _ in dash.reached if method != "GET"]


SPELLINGS = ("{0}/", "/{0}", "//{0}", "{0};x", "{0}/.", "/.{0}", "/x/..{0}", "/static/..{0}", "/static/x/../..{0}",
             "/static//..{0}", "/static/..\\{0}", "/static/%2e%2e{0}", "/static{0}", "{0}\x00", "{0} ", "{0}%00",
             "http://127.0.0.1{0}", "{1}", "{2}", "/hello/..{0}", "/hello{0}")


@pytest.mark.parametrize("board, path", PATHS)
def test_no_spelling_of_an_address_is_a_way_round(door, board, path):
    dash = door(board)
    at = real(path)
    for spelling in SPELLINGS:
        spelt = spelling.format(at, at.upper(), at.title())
        for method in ("GET", "POST", "DELETE"):
            for name, sent in (("nothing", {}), ("helper", {web.HEADER: HELPER_KEY}),
                               ("lists", {web.HEADER: LISTS_KEY})):
                dash.reached.clear()
                dash.ask(method, spelt, sent)
                # whatever answered is something this one may use
                assert all(MAY[board, "GET" if m == "HEAD" else m, p] in ("anybody", name) for m, p in dash.reached), (
                    spelt, name, dash.reached)


# --------------------------------------------------------- a page of somebody else
def foreign(port: int) -> dict[str, dict]:
    """What a browser adds to a request that a page of somebody else makes."""
    here = f"http://127.0.0.1:{port}"
    return {
        **{f"Origin: {origin}": {"Origin": origin} for origin in (
            "http://attacker.example", "https://attacker.example", "null", "file://", f"https://127.0.0.1:{port}",
            "http://127.0.0.1", f"http://127.0.0.1:{port + 1}", f"http://127.0.0.1:{port}0", f"http://[::1]:{port}",
            f"http://localhost:{port}",
            f"http://localhost.attacker.example:{port}", f"{here}.attacker.example", f"{here}@attacker.example",
            f"http://attacker.example/{here}", f"http://attacker.example#{here}", f"{here}, http://attacker.example")},
        "Referer": {"Referer": "http://attacker.example/page"},
        "Referer of another port": {"Referer": f"http://127.0.0.1:{port + 1}/"},
        **{f"Sec-Fetch-Site: {site}": {"Sec-Fetch-Site": site, "Origin": here} for site in (
            "cross-site", "same-site", "something-new")}}


@pytest.mark.parametrize("board, method, path", RULES)
def test_a_page_of_somebody_else_is_refused_whatever_it_holds(door, board, method, path):
    """Also with the owner's key or everything a signed-in window has, which no other page can have."""
    dash = door(board)
    cookie, page = dash.window()
    marks = foreign(PORTS[board])
    if method == "GET":         # a browser that says who asks for a picture or a script says it in this header
        marks = {name: sent for name, sent in marks.items() if name.startswith("Sec-")}
    for name, sent in marks.items():
        for held in ({web.HEADER: SENTINEL_KEY}, {**cookie, **page}, {web.HEADER: HELPER_KEY},
                     {web.HEADER: LISTS_KEY}):
            assert dash.ask(method, real(path), {**held, **sent})[:2] == (403, 0), (name, list(held))
    # the same from the page itself is let in, so it was the mark that stopped it
    for own in ({"Origin": f"http://{dash.host}", "Sec-Fetch-Site": "same-origin"}, {"Sec-Fetch-Site": "none"}):
        assert dash.ask(method, real(path), {**cookie, **page, **own})[:2] == (200, 1), own


# What a form can send without the browser asking first
FORMS = {
    "a form": ("application/x-www-form-urlencoded", "action=block&ip=203.0.113.9&on=true"),
    "a form with a file": ("multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; "
                                                              'name="action"\r\n\r\nblock\r\n--b--\r\n'),
    "a form that looks like JSON": ("text/plain", '{"action": "block", "ip": "203.0.113.9", "x": "="}'),
    "no kind at all": ("", '{"action": "block", "ip": "203.0.113.9"}')}


@pytest.mark.parametrize("board, method, path", [rule for rule in RULES if MAY.get(rule) != "anybody"])
def test_a_form_that_brings_the_cookie_opens_nothing(door, board, method, path):
    """A page on another port of this PC is the same site to a browser, so the cookie goes along even though it is
    SameSite=Strict. And an old browser says nothing of where a request comes from. The page's own value is missing,
    and a form cannot send a header."""
    dash = door(board)
    cookie, page = dash.window()
    value = page[web.PAGE_HEADER]
    expected = (200, 1) if (method, path) == ("GET", "/") else (401, 0)        # the page itself, which holds nothing
    for name, (kind, text) in FORMS.items():
        for more in ("", f"&{web.PAGE_HEADER}={value}&page={value}"):
            sent = {**cookie, **({"Content-Type": kind} if kind else {})}
            got = dash.ask(method, real(path) + (f"?{more[1:]}" if more else ""), sent,
                           input_stream=io.BytesIO((text + more).encode()), content_length=len(text + more))
            assert got[:2] == expected, name


@pytest.mark.parametrize("board, path", PATHS)
def test_no_other_site_is_told_that_it_may_ask(door, board, path):
    """A browser asks first (OPTIONS) before a page sends a header of ours, or JSON. The answer never allows it;
    Door.ask looks at every answer for that."""
    dash = door(board)
    cookie, page = dash.window()
    first = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Private-Network": "true",
             "Access-Control-Request-Headers": f"content-type,{web.PAGE_HEADER},{web.HEADER}".lower()}
    for origin in ("http://attacker.example", "null", f"http://127.0.0.1:{PORTS[board] + 1}"):
        for held in ({}, cookie, {**cookie, **page}, {web.HEADER: SENTINEL_KEY}):
            for site in ({}, {"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}):
                status, reached, _ = dash.ask("OPTIONS", real(path), {**first, **held, "Origin": origin, **site})
                assert status == 403 and not reached


@pytest.mark.parametrize("board", APPS)
def test_answers_that_go_wrong_cannot_be_framed_or_read_either(door, board, monkeypatch):
    """Door.ask looks at every answer; here are the kinds the tests above do not come by."""
    dash = door(board)
    key = {web.HEADER: SENTINEL_KEY}

    def breaks(**_):
        raise RuntimeError("a fault of the program")
    monkeypatch.setitem(dash.app.view_functions, "index", breaks)
    monkeypatch.setitem(dash.app.config, "PROPAGATE_EXCEPTIONS", False)
    assert [dash.ask(*asked)[0] for asked in (
        ("GET", "/", key), ("GET", "/not-there", key), ("PUT", "/", key), ("GET", "/hello?n=short"),
        ("GET", "/", {**key, "Host": "attacker.example"}), ("GET", "/?t=spent"))] == [500, 404, 405, 400, 403, 401]
    long = b"x" * (web.MAX_BODY + 1)
    assert dash.ask("POST", "/", key, input_stream=io.BytesIO(long), content_length=len(long))[0] == 413


# --------------------------------------------------------------- looking changes nothing
QUESTIONS = ("", "?fresh=1", "?without=lists", "?limit=5&severity=critical,warning",
             "?action=add&bucket=ips&value=203.0.113.9&on=true&off=1&mode=auto&preset=none&seconds=5&hide=true&key=x",
             "?action=off&name=DemoRule&ip=203.0.113.9&_method=POST&method=DELETE")
BODIES = ({"action": "off", "name": "DemoRule"}, {"action": "add", "bucket": "ips", "value": "203.0.113.9"},
          {"on": False, "seconds": 5, "preset": "none", "action": "mode", "mode": "advise"})


@pytest.fixture
def lived_in(sentinel, snap, monkeypatch):
    """A dashboard on which much has been chosen, asked and found: whatever a look could change is there."""
    app, (client, headers) = sentinel_app, sentinel
    rule = {"name": "DemoRule", "displayName": "Demo", "enabled": False, "known": True, "profiles": ["Any"],
            "program": "", "protocol": "TCP", "localPorts": ["80"], "remote": ["Any"], "service": "", "group": ""}
    monkeypatch.setattr(app.firewall, "_read_rules", lambda names: [dict(rule)])
    monkeypatch.setattr(app.blocker, "list_blocks", lambda: [{"ip": "203.0.113.7", "rule": "r", "enabled": True}])
    snap["lifelines"] = ["192.168.50.1"]
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    found = {"key": "logon:203.0.113.5", "kind": "failed-logon", "severity": "critical", "source": "203.0.113.5",
             "title": "9 failed sign-in attempts", "detail": "x", "meta": {"origin": "remote"}, "mark": 7,
             "ts": "2026-01-01T00:00:00+00:00"}
    monkeypatch.setattr(app, "_latest_events", [found])
    app.append_event({**found, "new": True})
    app.append_event({**found, "key": "note", "severity": "info", "new": True})
    core.save_allowlist({"ips": ["203.0.113.50"], "users": ["PC\\alice"], "vpns": [], "own": []})
    core.change_settings(lambda data: data.update(notify=True, checkAfter=60, lists={"on": True, "at": "12:00"},
                                                  hidden={"logon:203.0.113.5": {"mark": 7, "rank": 2, "at": 1}}))
    app._read_lists_choice()
    app.firewall._save_record([{"name": "DemoRule", "displayName": "Demo", "when": "now",
                                "fingerprint": app.firewall._hashed(app.firewall.fingerprint(rule))}])
    app.responder.consider([found], lambda ip: "")
    app.responder.blocks.add("203.0.113.6", 600)
    helper = {**headers, web.HEADER: HELPER_KEY}
    for path, body, sent in (
            ("/api/advisor/choose", {"preset": "ollama", "backup": "claude"}, headers),
            ("/api/advisor/poll", {"enabled": True, "preset": "codex",
                                   "choices": [{"name": "codex", "state": "ready"}]}, helper),
            ("/api/ask", {"key": "summary"}, headers), ("/api/ask", {"key": "logon:203.0.113.5"}, headers),
            ("/api/advice", {"text": "look at this"}, helper), ("/api/advisor/test", {"preset": "codex"}, headers)):
        assert client.post(path, json=body, headers=sent).status_code == 200, path
    monkeypatch.setattr(app.detector, "seen", {"logon:203.0.113.5": time.time()})
    return app


def everything(app) -> dict:
    """What the owner chose, asked and blocked, what was found, and every file of the data folder."""
    questions = {i: {k: v for k, v in q.items() if k != "since"} for i, q in app._questions.items()}
    return json.loads(json.dumps({
        "files": {str(p.relative_to(core.DATA)): [p.read_bytes().hex(), p.stat().st_mtime_ns]
                  for p in sorted(core.DATA.rglob("*")) if p.is_file()},
        "settings": core.load_settings(), "trusted": core.load_allowlist(), "history": core.read_events(limit=500),
        "questions": questions, "advice": app._advice, "wanted": [app._advisor_wanted, app._advisor_backup],
        "test": app._advisor_test, "unanswered": app._unanswered,
        "lists": [app._lists_choice, app.threat_lists.view()["running"]], "mode": app.responder.mode,
        "cases": list(app.responder._cases.values()), "held": sorted(app.responder.blocks.active()),
        "test page": app.proof.view(), "notify": app.detector.notify, "reported": app.detector.seen,
        "found": app._latest_events, "pause": app.poller.every()}, default=str))


@pytest.mark.parametrize("path", [path for board, method, path in RULES if (board, method) == ("FirewallMate", "GET")])
def test_looking_changes_nothing(lived_in, sentinel, path):
    client, headers = sentinel
    assert client.get("/api/state", headers=headers).status_code == 200
    before = everything(lived_in)
    assert len(before["questions"]) == 2 and before["held"] and before["wanted"] == ["ollama", "claude"]
    assert {"settings.json", "allowlist.json", "firewall-off.json"} <= set(before["files"])
    for query in QUESTIONS:
        for method in ("GET", "HEAD"):
            for body in (None, *BODIES):
                got = client.open(real(path) + query, method=method, json=body,
                                  headers={**headers, "X-HTTP-Method-Override": "POST"})
                assert got.status_code == 200, (query, got.status_code)
        if lived_in._blocks_reader:
            lived_in._blocks_reader.join(15)
        assert everything(lived_in) == before, query
    # and the look at what a look could change is a real one
    assert client.post("/api/check-after", json={"seconds": 5}, headers=headers).status_code in (200, 409)
    assert client.post("/api/allowlist", json={"action": "remove", "bucket": "ips", "value": "203.0.113.50"},
                       headers=headers).status_code == 200
    assert everything(lived_in) != before


@pytest.mark.parametrize("path", [path for board, method, path in RULES
                                  if (board, method) == ("Active Sessions", "GET")])
def test_looking_at_the_sessions_changes_nothing(snap, monkeypatch, path):
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    core.change_settings(lambda data: data.update(checkAfter=60))
    before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in core.DATA.iterdir() if p.is_file()}
    client = sessions_app.app.test_client()
    for query in QUESTIONS:
        for body in (None, *BODIES):
            assert client.get(real(path) + query, json=body, headers={
                "Host": "127.0.0.1:5056", web.HEADER: SENTINEL_KEY}).status_code == 200
    assert {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in core.DATA.iterdir() if p.is_file()} == before
    assert core.check_after() == 60


if __name__ == "__main__":
    columns = ("nobody", "wrong key", "cookie alone", "helper's key", "lists' key", "window or owner's key")
    print(" " * 53 + "".join(f"{c:>23}" for c in columns))
    for (board, method, path), who in MAY.items():
        no = "403" if board == "FirewallMate" else "401"
        row = ["yes" if who == "anybody" else "401"] * 2 + [
            "yes" if who in ("anybody", "window") else "401", "yes" if who in ("anybody", "helper") else no,
            "yes" if who in ("anybody", "lists") else no, "yes"]
        print(f"{board:16} {method:7} {path:28}" + "".join(f"{c:>23}" for c in row))
