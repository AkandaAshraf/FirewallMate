"""What a click on the page does, with a real browser, a real mouse and the real dashboard code.

The page is served by a small app that passes every request on to the
dashboard's test client. `line.down` pulls the plug.
"""
import json
import shutil
import sys
import threading
import time
from types import SimpleNamespace

import pytest
import test_integration as e2e
from flask import Flask, Response, render_template, request
from real_mouse import Browser
from test_pages_say_what_they_know import ROOT

import sentinel_app
from ztmon import core, web

pytestmark = pytest.mark.integration
BAD, WORSE, ROUTER = "203.0.113.45", "203.0.113.46", "192.168.50.1"


def finding(ip, kind="failed-logon", severity="critical"):
    return {"key": f"fail:{ip}", "severity": severity, "kind": kind, "source": ip, "detail": "x",
            "title": f"9 failed sign-in attempts from {ip}", "meta": {"origin": "remote", "count": 9}}


@pytest.fixture
def line(sentinel, snap, tmp_path, monkeypatch):
    client, headers = sentinel
    snap.update(lifelines=[ROUTER], lifelinesRead=True)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    monkeypatch.setattr(sentinel_app, "_latest_events", [finding(BAD), finding(WORSE)])
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    app.add_url_rule("/", "page", lambda: render_template("sentinel.html"))
    line = SimpleNamespace(down=False, posts=[], post=lambda path, body: client.post(path, json=body, headers=headers))

    @app.route("/api/<path:path>", methods=["GET", "POST", "DELETE"])
    def passed_on(path):
        if line.down:
            return Response("gone", 502)
        if request.method == "POST":
            line.posts.append((path, request.get_json(silent=True)))
        got = client.open("/api/" + path, method=request.method, query_string=request.query_string,
                          data=request.get_data(), content_type=request.content_type, headers=headers)
        return Response(got.data, got.status_code, content_type=got.content_type)

    program = e2e.find_browser()
    if not program:
        program = next(filter(None, map(shutil.which, ("chromium", "google-chrome", "chrome"))), None)
        if not program:
            pytest.skip("no Chromium-family browser installed")
        if sys.platform == "linux":
            monkeypatch.setattr(e2e, "BROWSER_FLAGS", [*e2e.BROWSER_FLAGS, "--no-sandbox"])
    sock = web.listen_socket(0)
    port = sock.getsockname()[1]
    threading.Thread(target=web.serve, args=(app, port, sock), daemon=True).start()
    line.page = Browser(program, tmp_path / "profile", f"http://127.0.0.1:{port}/")
    try:
        line.page.until("document.querySelectorAll('.alert').length === 2")
        yield line
        assert line.page.errors == []
    finally:
        line.page.close()


def suggest(*ips):
    """The AI firewall asks about these, one under the other."""
    for ip in ips:
        sentinel_app.responder.consider([finding(ip)], lambda ip: "")
        case = sentinel_app.responder.next_case()
        sentinel_app.responder.taken(case["id"])
        sentinel_app.responder.decide(case["id"], "block_hour", "because", "claude", lambda ip: "", "")


def test_a_second_click_never_lands_on_the_next_threat(line):
    suggest(BAD, WORSE)
    page = line.page
    page.until("document.querySelectorAll('[data-dismiss]').length === 2")
    time.sleep(0.7)
    page.value("document.querySelector('[data-dismiss]').scrollIntoView({ block: 'center', behavior: 'instant' })")
    x, y = page.value("(() => { const r = document.querySelector('[data-dismiss]').getBoundingClientRect(); "
                      "return [r.x + r.width / 2, r.y + r.height / 2]; })()")
    page.press(x, y)
    page.until("document.querySelectorAll('[data-dismiss]').length === 1")
    x, y = page.value("(() => { const r = document.querySelector('[data-dismiss]').getBoundingClientRect(); "
                      "return [r.x + r.width / 2, r.y + r.height / 2]; })()")
    page.press(x, y)                                    # at once, where the next one now stands
    time.sleep(1.5)
    assert page.value("document.querySelectorAll('[data-dismiss]').length") == 1
    page.click("[data-dismiss]")                        # meant for that one: it counts
    page.until("document.querySelectorAll('[data-dismiss]').length === 0")


def test_lifting_everything_takes_two_clicks(line):
    page = line.page
    page.click("#resp-stop")
    page.until("document.getElementById('resp-stop').textContent.includes('Click again')")
    assert line.posts == []
    page.click("#resp-stop")
    page.until("document.getElementById('resp-stop').textContent.includes('Lift all')")
    assert len(line.posts) == 1


def test_a_page_without_its_program_says_so_and_so_does_every_click(line):
    page = line.page
    page.value("document.getElementById('block-value').value = '198.51.100.9'")
    line.down = True
    page.click("#block-add")
    page.until("!document.getElementById('notice').hidden")
    assert page.text("#notice").startswith("Not done:")
    assert page.value("document.getElementById('block-value').value") == "198.51.100.9"     # nothing typed is lost
    page.until("document.getElementById('headline').textContent === 'Not connected'")
    assert "out of date" in page.text("#note") and page.value("document.title").startswith("Not connected")
    line.down = False
    page.until("document.getElementById('headline').textContent === 'Something needs your attention now'")


def test_the_router_cannot_be_blocked_by_hand(line):
    page = line.page
    page.value(f"document.getElementById('block-value').value = '{ROUTER}'")
    page.click("#block-add")
    page.until("!document.getElementById('notice').hidden")
    assert "router" in page.text("#notice") and "Nothing was blocked" in page.text("#notice")
    assert page.value("document.getElementById('block-value').value") == ROUTER


def test_nothing_is_drawn_again_while_nothing_changes(line):
    page = line.page
    page.value("(() => { const b = document.querySelector('[data-trust]'); b.id2 = 'mine'; b.focus(); })()")
    asked = page.value("performance.getEntriesByType('resource').filter((r) => r.name.endsWith('/api/state')).length")
    page.until("performance.getEntriesByType('resource').filter((r) => r.name.endsWith('/api/state')).length"
               f" >= {asked + 2}")
    assert page.value("document.activeElement.id2") == "mine"
    sentinel_app._latest_events.append(finding("203.0.113.47"))     # now it must be drawn again
    page.until("document.querySelectorAll('.alert').length === 3")
    assert page.value("document.activeElement.dataset.trust") == BAD        # and the keyboard keeps its place


def test_the_fixed_questions_need_an_ai_and_then_go_out_by_name(line):
    page = line.page
    assert page.value("[...document.querySelectorAll('[data-fixed]')].every((b) => b.disabled)")
    assert page.value("document.querySelectorAll('[data-ask]').length") == 0
    rows = [{"name": name, "state": "ready" if name == "agy" else "missing", "why": "", "test": None}
            for name in sentinel_app.ADVISOR_PRESETS]
    line.post("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True, "choices": rows})
    page.until("!document.querySelector('[data-fixed=\"ask:wrong\"]').disabled")
    page.click('[data-fixed="ask:wrong"]')
    page.until("document.getElementById('ai-answers').innerText.includes('Is anything wrong right now?')")
    assert line.posts == [("ask", {"key": "ask:wrong"})]
    page.click("#ai-setup > summary")
    assert page.value("document.querySelector('[data-ai-test=\"codex\"]')?.disabled ?? true")
    page.click('[data-ai-test="agy"]')
    page.until("document.getElementById('ai-rows').innerText.toLowerCase().includes('testing')")
    assert line.posts[-1] == ("advisor/test", {"preset": "agy"})


@pytest.mark.parametrize("pixels", [375, 768])
def test_nothing_is_cut_off_on_a_narrow_screen(line, pixels):
    page = line.page
    suggest(BAD)
    page.until("document.querySelectorAll('[data-dismiss]').length === 1")
    page.click("#ai-setup > summary")
    page.width(pixels)
    time.sleep(1)
    cut = page.value("[...document.querySelectorAll('.wrap *')].filter((e) => e.offsetParent"
                     " && !e.closest('.scroll-y, svg, code') && e.getBoundingClientRect().right > innerWidth + 1)"
                     ".map((e) => e.tagName + '.' + e.className + '#' + e.id).join(' ')")
    assert cut == ""
    # and no text is squeezed into a column of a few letters
    assert page.value("document.querySelector('#resp-cases .resp-why').getBoundingClientRect().width") > 200


def test_an_address_of_a_trusted_account_is_claimed_and_given_back(line, snap):
    core.save_allowlist({"users": ["dana"]})
    (core.DATA / "trusted_sources.json").write_text(json.dumps({"accounts": {"dana": [BAD]}}), encoding="utf-8")
    page = line.page
    page.click('[data-own-action="add"]')
    page.until("!!document.querySelector('[data-own-action=\"remove\"]')")
    assert core.load_allowlist()["own"] == [f"dana|{BAD}"]
    page.click('[data-own-action="remove"]')
    page.until("!!document.querySelector('[data-own-action=\"add\"]')")
    assert core.load_allowlist()["own"] == []


def test_a_vpn_that_is_gone_can_be_taken_off_the_expected_list(line):
    core.save_allowlist({"vpns": ["wireguard:old"]})
    page = line.page
    page.click('[data-vpn="wireguard:old"]')
    page.until("!document.querySelector('[data-vpn=\"wireguard:old\"]')")
    assert core.load_allowlist()["vpns"] == []


def test_the_test_of_a_block_can_be_stopped(line, monkeypatch):
    stopped = []
    running = {"url": "http://192.168.50.20:5000/x", "text": "Open this"}
    view = sentinel_app.proof.view
    monkeypatch.setattr(sentinel_app.proof, "view", lambda: view() if stopped else {**view(), **running})
    monkeypatch.setattr(sentinel_app.proof, "cancel", lambda: stopped.append(1))
    line.page.until("!document.getElementById('test-stop').hidden")
    line.page.click("#test-stop")
    line.page.until("document.getElementById('test-stop').hidden")
    assert stopped == [1]
