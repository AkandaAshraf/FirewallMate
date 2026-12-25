"""What a signed-in window gives away, seen from another program on this PC; what one says that is signed out."""
import http.client
import json
import re
import threading
import time
from types import SimpleNamespace

import pytest
from flask import Flask, Response, jsonify, render_template, request
from real_mouse import Browser
from test_page_clicks import browser_program, served
from test_pages_say_what_they_know import ROOT

import sessions_app
from ztmon import web, window

pytestmark = pytest.mark.integration
KEY = "k" * 43


def test_a_program_on_another_port_gets_nothing_it_can_use(tmp_path, monkeypatch):
    dash = Flask("dash", static_folder=str(ROOT / "static"))
    dash.add_url_rule("/", "page", lambda: '<!doctype html><script src="/static/signed-in.js"></script><p>here</p>')
    dash.add_url_rule("/api/state", "state", lambda: jsonify({"ok": True}))
    sock = web.listen_socket(0)
    port = sock.getsockname()[1]
    web.protect(dash, port, key=KEY)
    threading.Thread(target=web.serve, args=(dash, port, sock), daemon=True).start()

    seen = []
    other = Flask("other", static_folder=str(ROOT / "static"))

    @other.route("/")
    def taken():
        seen.append(dict(request.headers))
        return '<!doctype html><script src="/static/signed-in.js"></script><p>there</p>'

    @other.route("/api/sessions")
    def asked():
        seen.append(dict(request.headers))
        return jsonify({"ok": True})

    page = Browser(browser_program(), tmp_path / "profile", web.ticket_url(KEY, port))
    try:
        page.until("document.body?.innerText === 'here'")
        # neither the ticket nor the value
        assert re.fullmatch(rf"http://127\.0\.0\.1:{port}/[0-9a-f]{{32}}/", page.value("location.href"))
        assert page.value("signedIn.fetch('/api/state').then((r) => r.status)") == 200
        assert page.value("fetch('/api/state').then((r) => r.status)") == 401
        page.value("window.before = true")
        page.call("Page.reload")
        page.until("!window.before && document.readyState === 'complete' && document.body.innerText === 'here'")
        assert page.value("signedIn.fetch('/api/state').then((r) => r.status)") == 200      # outlives a reload

        page.call("Page.navigate", url=f"http://127.0.0.1:{served(other)}/")
        page.until("document.readyState === 'complete' && document.body.innerText === 'there'")
        page.value("signedIn.fetch('/api/sessions').then((r) => r.status)")
    finally:
        page.close()

    cookie = seen[-1]["Cookie"]
    assert re.search(rf"zts_{port}=[\w-]{{43}}", cookie)                            # this much every port is sent
    got = {name.title(): value for name, value in seen[-1].items()}
    assert not got.get("X-Zts-Page")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", "/api/state", headers={"Cookie": cookie})
    assert conn.getresponse().status == 401
    conn.close()


# ----------------------------------------------------------- a signed-out window
HOW = {"FirewallMate": "Open FirewallMate with its shortcut on the desktop; this window can be closed.",
       "Active Sessions": "Open Active Sessions with its shortcut on the desktop; this window can be closed."}
RESTARTED = "FirewallMate was restarted or updated."


@pytest.fixture(params=sorted(HOW))
def board(request, sentinel, tmp_path, monkeypatch):
    """A dashboard in a signed-in window. `restart()` puts another start of it on its port; `back()` undoes that."""
    client, headers = sentinel
    name = request.param
    board = SimpleNamespace(name=name, asked=0)

    def started():
        app = Flask("dash", template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
        page = "sentinel.html" if name == "FirewallMate" else "sessions.html"
        app.add_url_rule("/", "page", lambda: render_template(page))
        app.add_url_rule("/api/sessions", "sessions", sessions_app.api_sessions)

        @app.route("/api/<path:path>")
        def passed_on(path):
            got = client.get("/api/" + path, headers=headers)
            return Response(got.data, got.status_code, content_type=got.content_type)
        web.protect(app, port, key=KEY, name=name)
        return app

    def answer(environ, start):
        board.asked += environ["PATH_INFO"] in ("/api/state", "/api/sessions")
        return board.app(environ, start)
    sock = web.listen_socket(0)
    port = board.port = sock.getsockname()[1]
    first = board.app = started()
    board.restart, board.back = lambda: setattr(board, "app", started()), lambda: setattr(board, "app", first)
    threading.Thread(target=web.serve, args=(answer, port, sock), daemon=True).start()
    page = board.page = Browser(browser_program(), tmp_path / "profile", web.ticket_url(KEY, port))
    board.mark = lambda: window.mark(web.signed_in(port, KEY))
    try:
        page.until(f"document.title.endsWith({json.dumps(board.mark())})")
        yield board
        assert page.errors == []
    finally:
        page.close()


def said(page):
    return " ".join(page.text("#banners").split())


def test_the_title_names_the_start_a_window_is_signed_in_to(board):
    page = board.page
    here = {"FirewallMate": "sentinel", "Active Sessions": "sessions"}[board.name]
    title = page.value("document.title")
    assert re.fullmatch(window.TITLE % window.PAGES[here], title)[1] == board.mark() != ""
    assert re.sub("[\u200b\u200c]", "", title) == board.name
    board.restart()
    page.until("document.body.dataset.locked === '1'")
    title = page.value("document.title")                                    # nothing says that it is signed in
    assert title == f"Signed out - {board.name}" and re.fullmatch(window.TITLE % window.PAGES[here], title)[1] == ""


def test_a_window_signed_out_by_a_restart_says_so_and_asks_only_now_and_then(board):
    page = board.page
    board.restart()
    page.until("document.body.dataset.locked === '1'")
    assert f"{RESTARTED} {HOW[board.name]}" in said(page) and "out of date" in said(page)
    asked = board.asked
    time.sleep(9)                                                           # it used to ask every four seconds
    assert board.asked == asked and page.value("signedIn.due()") is False
    board.back()                                                            # what signed it in counts again
    page.value("(() => { const real = performance.now.bind(performance); performance.now = () => real() + 31000; })()")
    page.until("!document.body.dataset.locked")
    page.until(f"document.title.endsWith({json.dumps(board.mark())})")
    assert "Signed out" not in said(page) and page.value("signedIn.due()") is True


def test_a_window_that_was_never_signed_in_claims_no_restart(board):
    page = board.page
    page.value("sessionStorage.clear(); window.before = true")
    page.call("Page.reload")
    page.until("!window.before && document.body?.dataset.locked === '1'")
    assert HOW[board.name] in said(page) and "restart" not in said(page)


def test_the_button_closes_the_window_or_says_that_it_cannot(board):
    page = board.page
    board.restart()
    page.until("document.body.dataset.locked === '1'")
    page.click("[data-close-window]")                   # opened on an empty page first, so the browser does not let it
    page.until("document.getElementById('banners').textContent.includes('Close it with the X in its corner')")
    page.value("window.before = true")
    page.call("Page.reload")                            # now the page the dashboard itself answers with
    page.until("!window.before && document.body?.innerText.includes('This dashboard is locked')")
    assert HOW[board.name] in page.value("document.body.innerText")
    assert page.value("document.title") == f"{board.name} - locked"
    page.call("Page.resetNavigationHistory")            # as in a window the shortcut has opened

    def press_and_look():
        end = time.monotonic() + 90
        page.click("[data-close-window]")
        while time.monotonic() < end:
            page.value("1")
    with pytest.raises((ValueError, OSError)):          # the browser hangs up: there is no such window any more
        press_and_look()
