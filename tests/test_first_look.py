"""Both pages, in a real browser, after a first look at this PC that failed."""
import shutil
import sys
import threading

import pytest
import test_integration as e2e
from flask import Flask, jsonify, render_template
from real_mouse import Browser
from test_pages_say_what_they_know import ROOT

import sentinel_app
import sessions_app
from ztmon import core, web

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("page,module,path", [
    ("sentinel.html", sentinel_app, "/api/state"), ("sessions.html", sessions_app, "/api/sessions")])
def test_the_page_says_that_the_first_look_failed(sentinel, tmp_path, monkeypatch, page, module, path):
    client, headers = sentinel
    poller = core.Poller()
    monkeypatch.setattr(core, "run_collector",
                        lambda **kwargs: {"ok": False, "fatal": "collector timed out after 90s", "errors": {}})
    monkeypatch.setattr(module, "poller", poller)
    poller._pass()
    if module is sentinel_app:
        state = client.get(path, headers=headers).get_json()
    else:
        with module.app.test_request_context(path):
            state = module.api_sessions().get_json()
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    app.add_url_rule("/", "page", lambda: render_template(page))
    app.add_url_rule(path, "state", lambda: jsonify(state))
    program = e2e.find_browser() or next(filter(None, map(shutil.which, ("chromium", "google-chrome", "chrome"))), None)
    if not program:
        pytest.skip("no Chromium-family browser installed")
    if sys.platform == "linux":
        monkeypatch.setattr(e2e, "BROWSER_FLAGS", [*e2e.BROWSER_FLAGS, "--no-sandbox"])
    sock = web.listen_socket(0)
    port = sock.getsockname()[1]
    threading.Thread(target=web.serve, args=(app, port, sock), daemon=True).start()
    browser = Browser(program, tmp_path / "profile", f"http://127.0.0.1:{port}/")
    try:
        browser.until("document.getElementById('banners').textContent.includes('timed out')")
        threat, text = browser.value("document.body.dataset.threat"), browser.value("document.body.innerText")
    finally:
        browser.close()
    print(text)
    assert threat == "warning" and "the first look at this pc failed" in text.lower()
    for wrong in ("admin", "Waiting for the first look", "not been checked yet", "last good reading", "0 connections",
                  "No peer", "No networks", "No other VPN", "No outbound", "Nothing is listening", "Nobody has",
                  "No remote desktop", "\n0\n", "live\n"):
        assert wrong.lower() not in text.lower(), wrong
