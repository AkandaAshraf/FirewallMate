"""What a signed-in window gives away, seen from another program on this PC."""
import http.client
import re
import threading

import pytest
from flask import Flask, jsonify, request
from real_mouse import Browser
from test_page_clicks import browser_program, served
from test_pages_say_what_they_know import ROOT

from ztmon import web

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

    page = Browser(browser_program(monkeypatch), tmp_path / "profile", web.ticket_url(KEY, port))
    try:
        page.until("document.body?.innerText === 'here'")
        assert page.value("location.href") == f"http://127.0.0.1:{port}/"          # neither the ticket nor the value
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
