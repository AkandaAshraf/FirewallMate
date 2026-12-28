"""What a click on the page does, with a real browser, a real mouse and the real dashboard code.

The page is served by a small app that passes every request on to the
dashboard's test client. `line.down` pulls the plug.
"""
import json
import threading
import time
from types import SimpleNamespace

import pytest
import test_integration as e2e
from flask import Flask, Response, jsonify, render_template, request
from real_mouse import Browser
from test_mesh import card
from test_pages_say_what_they_know import ROOT

import sentinel_app
from ztmon import core, threat, web

pytestmark = pytest.mark.integration
BAD, WORSE, ROUTER = "203.0.113.45", "203.0.113.46", "192.168.50.1"


def finding(ip, kind="failed-logon", severity="critical"):
    return {"key": f"fail:{ip}", "severity": severity, "kind": kind, "source": ip, "detail": "x",
            "title": f"9 failed sign-in attempts from {ip}", "meta": {"origin": "remote", "count": 9}}


def browser_program() -> str:
    program = e2e.find_browser()
    if not program:
        pytest.skip("no browser for the tests")
    return program


def served(app) -> int:
    """The port `app` now answers on."""
    sock = web.listen_socket(0)
    port = sock.getsockname()[1]
    threading.Thread(target=web.serve, args=(app, port, sock), daemon=True).start()
    return port


@pytest.fixture
def line(sentinel, snap, tmp_path, monkeypatch):
    client, headers = sentinel
    snap.update(lifelines=[ROUTER], lifelinesRead=True)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    monkeypatch.setattr(sentinel_app, "_latest_events", [finding(BAD), finding(WORSE)])
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    app.add_url_rule("/", "page", lambda: render_template("sentinel.html"))
    line = SimpleNamespace(down=False, asked=0, posts=[], state=lambda state: state,       # what a test makes of it
                           post=lambda path, body: client.post(path, json=body, headers=headers))

    @app.route("/api/<path:path>", methods=["GET", "POST", "DELETE"])
    def passed_on(path):
        if line.down:
            return Response('{"ok": false, "error": "no"}', 502 if line.down is True else line.down,
                            content_type="application/json" if line.down is not True else "text/plain")
        if request.method == "POST":
            line.posts.append((path, request.get_json(silent=True)))
        if path == "state":
            line.asked += 1
        number = line.asked
        got = client.open("/api/" + path, method=request.method, query_string=request.query_string.decode(),
                          data=request.get_data(), content_type=request.content_type, headers=headers)
        if path == "state" and got.status_code == 200:         # numbered, for drawn_anew()
            return jsonify({**line.state(got.get_json()), "host": f"answer {number}"})
        return Response(got.data, got.status_code, content_type=got.content_type)

    line.page = Browser(browser_program(), tmp_path / "profile", f"http://127.0.0.1:{served(app)}/")
    try:
        line.page.until("document.querySelectorAll('.alert').length === 2")
        yield line
        assert line.page.errors == []
    finally:
        line.page.close()


def drawn_anew(line):
    """Wait until the page shows a state it asked for after this moment.

    A page says what came of a click first and reads the state after that. So
    "it still shows this" and "it does not show that" mean nothing any sooner.
    """
    line.page.until("Number(document.getElementById('foot-host').textContent.match(/^answer (\\d+) /)?.[1])"
                    f" > {line.asked}")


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
    page.still()
    stop_the_clock(page)
    page.value("document.querySelector('[data-dismiss]').scrollIntoView({ block: 'center', behavior: 'instant' })")
    x, y = page.value("(() => { const r = document.querySelector('[data-dismiss]').getBoundingClientRect(); "
                      "return [r.x + r.width / 2, r.y + r.height / 2]; })()")
    page.press(x, y)
    page.until("document.querySelectorAll('[data-dismiss]').length === 1")
    x, y = page.value("(() => { const r = document.querySelector('[data-dismiss]').getBoundingClientRect(); "
                      "return [r.x + r.width / 2, r.y + r.height / 2]; })()")
    page.press(x, y)                                    # at once, where the next one now stands
    drawn_anew(line)
    assert page.value("document.querySelectorAll('[data-dismiss]').length") == 1 and len(line.posts) == 1
    page.value("Date.now = window.__real")
    page.click("[data-dismiss]")                        # meant for that one: it counts
    page.until("document.querySelectorAll('[data-dismiss]').length === 0")


MIDDLE = """(() => { const e = document.querySelector(%s); e.scrollIntoView({ block: 'center', behavior: 'instant' });
    const r = e.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()"""


def stop_the_clock(page):
    """So that "just now" does not depend on how fast this computer is."""
    page.value("(() => { const at = Date.now(); window.__real = Date.now; Date.now = () => at; })()")


def test_a_click_as_the_page_moves_presses_nothing_whoever_moved_it(line):
    """The AI's note is not a list that is drawn again. It pushes everything under it down all the same."""
    suggest(BAD)
    page = line.page
    page.until("document.querySelectorAll('[data-dismiss]').length === 1")
    page.still()
    stop_the_clock(page)
    page.value("document.getElementById('advice-text').textContent = 'a long note\\n'.repeat(60)")
    page.press(*page.value(MIDDLE % "'[data-dismiss]'"))
    page.until("document.getElementById('notice').textContent.includes('the page moved just as you clicked')")
    assert line.posts == [] and page.value("document.querySelectorAll('[data-dismiss]').length") == 1
    page.value("Date.now = window.__real")
    page.click("[data-dismiss]")                        # aimed at where it stands now: it counts
    page.until("document.querySelectorAll('[data-dismiss]').length === 0")
    assert len(line.posts) == 1


def test_a_change_somewhere_else_swallows_no_click(line):
    page = line.page
    page.still()
    stop_the_clock(page)
    page.value("""document.getElementById('cx-rows').insertAdjacentHTML('beforeend',
                    '<tr><td>more</td></tr>'.repeat(9));
                  document.getElementById('foot-host').textContent = 'other words'""")
    page.press(*page.value(MIDDLE % "'[data-trust]'"))
    page.until("document.getElementById('notice').textContent.startsWith('Trusted:')")
    assert line.posts[0][0] == "allowlist"


def test_what_the_owner_folds_open_can_be_used_at_once(line):
    page = line.page
    rows = [{"name": n, "state": "ready", "why": "", "test": None} for n in sentinel_app.ADVISOR_PRESETS]
    line.post("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True, "choices": rows})
    page.until("!!document.querySelector('[data-ai-use=\"none\"]')")
    page.still()
    stop_the_clock(page)
    page.press(*page.value(MIDDLE % "'#ai-setup > summary'"))
    page.until("document.getElementById('ai-setup').open")
    page.press(*page.value(MIDDLE % "'#resp-stop'"))            # under it, so it was pushed down
    page.until("document.getElementById('resp-stop').textContent.includes('Click again')")
    page.press(*page.value(MIDDLE % "'[data-ai-use=\"none\"]'"))
    page.until("document.getElementById('notice').textContent.includes('No AI from now on')")


def test_what_was_found_stands_above_what_an_ai_thinks(line):
    order = ("['banners', 'alerts', 'hidden-alerts', 'advice-card', 'resp-card', 'cx-card']"
             ".map((id) => document.getElementById(id).offsetTop)")
    tops = line.page.value(order)
    assert tops == sorted(tops) and tops[1] < tops[3]


def test_lifting_everything_takes_two_clicks(line):
    page = line.page
    page.click("#resp-stop")
    page.until("document.getElementById('resp-stop').textContent.includes('Click again')")
    assert line.posts == []
    page.click("#resp-stop")
    page.until("document.getElementById('notice').textContent.startsWith('Stopped: ')")
    assert "lift all" in page.text("#resp-stop").lower() and len(line.posts) == 1


def test_a_page_without_its_program_says_so_and_so_does_every_click(line):
    page = line.page
    page.value("document.getElementById('block-value').value = '198.51.100.9'")
    line.down = True
    page.click("#block-add")
    page.until("!document.getElementById('notice').hidden")
    assert page.text("#notice").startswith("Not done:")
    page.until("document.getElementById('headline').textContent === 'Not connected'")
    page.until("!document.getElementById('block-add').disabled")
    assert page.value("document.getElementById('block-value').value") == "198.51.100.9"     # nothing typed is lost
    assert "out of date" in page.text("#note") and page.value("document.title").startswith("Not connected")
    line.down = False
    page.until("document.getElementById('headline').textContent === 'Something needs your attention now'")


def test_the_router_cannot_be_blocked_by_hand(line):
    page = line.page
    page.value(f"document.getElementById('block-value').value = '{ROUTER}'")
    page.click("#block-add")
    page.until("!document.getElementById('notice').hidden")
    assert "router" in page.text("#notice") and "Nothing was blocked" in page.text("#notice")
    drawn_anew(line)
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


def test_trust_on_hold_is_shown_as_that_and_given_to_the_new_device_by_a_click(line, snap, monkeypatch):
    known, new, network, ip = "89e92ceee5", "a1b2c3d4e5", "1234567890abcdef", "10.10.10.55"
    detector = threat.Detector(notify=False)
    monkeypatch.setattr(sentinel_app, "detector", detector)
    core.save_allowlist({"ips": [ip]})
    for device in (known, new):
        detector.mesh.addresses.setdefault(f"{network}|{ip}", {"device": known, "seen": time.time()})
        snap["ztCards"] = [{"ip": ip, "nwid": network, "mac": card(device, network)}]
        monkeypatch.setattr(sentinel_app, "_latest_events", detector.analyse(snap))
    page = line.page
    page.until("document.querySelectorAll('[data-mine]').length === 2")         # beside the finding, and under Trusted
    text = page.value("document.body.innerText").lower()
    assert "trust is on hold" in text and f"was {known}, is {new}" in text
    assert page.value("!!document.querySelector('.alert [data-trust]')") is False       # not to be trusted by accident
    page.click("#moved-addresses [data-mine]")
    page.until("!document.getElementById('moved-addresses')")
    assert line.posts[-1] == ("zerotier/mine", {"ip": ip, "nwid": network, "device": new})
    assert detector.mesh.addresses[f"{network}|{ip}"]["device"] == new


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


FOCUS = "(() => { const a = document.activeElement; return a && a !== document.body ? a.tagName : ''; })()"


def press_with_the_keyboard(page, selector):
    page.still(also=f"document.querySelector({json.dumps(selector)})?.disabled === false")
    page.value(f"document.querySelector({json.dumps(selector)}).focus()")
    for kind in ("keyDown", "keyUp"):
        page.call("Input.dispatchKeyEvent", type=kind, key="Enter", code="Enter", windowsVirtualKeyCode=13, text="\r")


def helper_is_here(line):
    rows = [{"name": name, "state": {"agy": "ready", "claude": "ready", "ollama": "setup"}.get(name, "missing"),
             "why": "", "test": None} for name in sentinel_app.ADVISOR_PRESETS]
    line.post("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True, "choices": rows})
    line.page.until("!document.querySelector('[data-fixed=\"ask:wrong\"]').disabled")
    line.page.click("#ai-setup > summary")


@pytest.mark.parametrize("button,done", [
    (f'[data-trust="{BAD}"]', "allowlist"), (f'[data-block="{BAD}"]', "block"),
    ('[data-ai-test="agy"]', "advisor/test"), ('[data-ai-use="claude"]', "advisor/choose"),
    ('[data-fixed="ask:wrong"]', "ask"), ("#fw-reload", None)])
def test_the_keyboard_keeps_its_place_after_a_button(line, monkeypatch, button, done):
    page = line.page
    monkeypatch.setattr(sentinel_app.blocker, "block", lambda ip, **more: {"ip": ip, "rule": "x"})
    helper_is_here(line)
    press_with_the_keyboard(page, button)
    if done:
        end = time.monotonic() + 90
        while not line.posts and time.monotonic() < end:
            page.value("1")
            time.sleep(0.05)
        assert [path for path, _ in line.posts] == [done]
    else:
        page.until("!document.getElementById('notice').hidden")
    drawn_anew(line)
    page.until(FOCUS)                                   # a button that is at work cannot have it: it comes back after
    for _ in range(12):                                 # over at least one redraw
        time.sleep(0.5)
        assert page.value(FOCUS), "the keyboard was sent back to the top of the page"


def test_reading_the_rules_again_says_how_it_went(line):
    page = line.page
    page.click("#fw-reload")
    page.until("document.getElementById('notice').textContent.includes('The list is up to date')")
    line.down = True
    page.click("#fw-reload")
    page.until("document.getElementById('notice').textContent.includes('were not read again')")


def test_an_ai_that_is_not_ready_can_be_set_up_but_not_chosen(line):
    helper_is_here(line)
    page = line.page
    off = {name: page.value(f"document.querySelector('[data-ai-use=\"{name}\"]').disabled")
           for name in ("claude", "ollama", "codex")}
    assert off == {"claude": False, "ollama": True, "codex": True}
    page.click('[data-ai-how="codex"]')
    assert "To open PowerShell, press the Windows key" in page.text('[data-ai-steps="codex"]')


def test_a_damaged_list_of_switched_off_rules_is_said_on_the_page(line):
    (core.DATA / "firewall-off.json").write_text('{"off": [{"na', encoding="utf-8")
    sentinel_app.firewall._cache["at"] = 0.0
    line.page.click("#fw-reload")
    line.page.until("document.querySelector('.fw-status').textContent.includes('is damaged')")


CONTRAST = """(() => {
  const parse = (c) => { const m = c.match(/[\\d.]+/g).map(Number);
    return [m[0], m[1], m[2], m[3] ?? 1]; };
  const over = (a, b) => [0, 1, 2].map((i) => a[i] * a[3] + b[i] * (1 - a[3])).concat(1);
  const light = (c) => {
    const [r, g, b] = c.map((v) => v / 255).map((v) => v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4);
    return .2126 * r + .7152 * g + .0722 * b; };
  let least = 99; const bad = [];
  for (const el of document.querySelectorAll(".wrap *, .notice, .notice *")) {
    if (!el.offsetParent || el.closest("svg, :disabled")) continue;
    if (![...el.childNodes].some((n) => n.nodeType === 3 && n.data.trim())) continue;
    const chain = []; let see = 1;
    for (let e = el; e; e = e.parentElement) {
      const style = getComputedStyle(e);
      chain.unshift(parse(style.backgroundColor)); see *= +style.opacity;
    }
    const back = chain.reduce((under, c) => over(c, under), [255, 255, 255, 1]);
    const ink = parse(getComputedStyle(el).color); ink[3] *= see;
    const [a, b] = [light(over(ink, back)), light(back)].sort((x, y) => y - x), ratio = (a + .05) / (b + .05);
    least = Math.min(least, ratio);
    if (ratio >= 4.5) continue;
    bad.push(`${el.tagName}.${el.className} ${ratio.toFixed(2)} ${el.textContent.trim()}`.slice(0, 90));
  }
  return { least, bad: [...new Set(bad)], seen: least < 99 };
})()"""


def test_all_text_stands_out_from_what_is_behind_it(line, snap):
    """4.5 to 1 is what the accessibility guidelines ask of text this small."""
    core.save_allowlist({"users": ["dana"], "ips": ["203.0.113.60"], "vpns": ["wireguard:old"]})
    snap["errors"] = {"smbShares": "x", "notifications": "the last Windows notification could not be shown"}
    sentinel_app._latest_events += [finding("203.0.113.48", severity="warning"),
                                    finding("203.0.113.49", severity="info")]
    suggest(BAD)
    helper_is_here(line)
    page = line.page
    page.until("document.querySelectorAll('.alert').length === 4 && !!document.querySelector('.banner.err')")
    page.value("document.querySelectorAll('details').forEach((d) => { d.open = true; })")
    time.sleep(1.5)                                     # colours fade in
    got = page.value(CONTRAST)
    print("least contrast:", round(got["least"], 2))
    assert got["seen"] and got["bad"] == []
