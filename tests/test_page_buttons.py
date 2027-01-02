"""The buttons, boxes and failure states of both pages, in a real browser with a real mouse.

Where a button changes something, the test looks at what was changed, not only
at what the page says; where it fails, that the page does not say it was done.
"""
import json
import threading
import time
from datetime import datetime, timedelta

import pytest
import test_remote
from demo import FakeFirewall, FakeRules
from flask import Flask, Response, has_request_context, request
from real_mouse import Browser
from test_page_clicks import (  # noqa: F401
    BAD,
    MIDDLE,
    ROUTER,
    WORSE,
    browser_program,
    drawn_anew,
    finding,
    line,
    served,
    stop_the_clock,
    suggest,
)
from test_pages_say_what_they_know import ROOT

import sentinel_app
import sessions_app
from ztmon import block, confirm, core, makers, respond

# ruff: noqa: F811 - `line` is the fixture from test_page_clicks
pytestmark = pytest.mark.integration
FRIEND = "203.0.113.9"
NOTICE = "document.getElementById('notice').hidden ? '' : document.getElementById('notice').textContent"


def says(page, words):
    page.until(f"({NOTICE}).includes({json.dumps(words)})")


def fill(page, selector, text):
    page.value(f"(() => {{ const e = document.querySelector({json.dumps(selector)}); e.value = {json.dumps(text)}; "
               "e.dispatchEvent(new Event('input', { bubbles: true })); "
               "e.dispatchEvent(new Event('change', { bubbles: true })); })()")


def key(page, name="Enter", repeat=False, up=True):
    page.call("Input.dispatchKeyEvent", type="keyDown", key=name, code=name, windowsVirtualKeyCode=13, text="\r",
              autoRepeat=repeat)
    if up:
        page.call("Input.dispatchKeyEvent", type="keyUp", key=name, code=name, windowsVirtualKeyCode=13)


@pytest.fixture
def walls(line, monkeypatch):
    """Firewall rules in memory: what the page changes can be looked up here."""
    fake, rules = FakeFirewall(block.validate, block.rule_name), FakeRules()
    for name in ("block", "unblock", "list_blocks"):
        monkeypatch.setattr(sentinel_app.blocker, name, getattr(fake, name))
    monkeypatch.setattr(sentinel_app.firewall, "_read_rules", rules.read)
    monkeypatch.setattr(sentinel_app.firewall, "_switch_rule", rules.switch)
    monkeypatch.setattr(sentinel_app.firewall, "_read_limits", rules.limits)
    monkeypatch.setattr(sentinel_app.fwcheck, "not_in_force", lambda snap, **more: "")
    sentinel_app.firewall._cache["at"] = 0.0        # else the list the page read a moment ago is good enough
    fake.rules = rules
    return fake


# ------------------------------------------------------------ blocking
def test_block_from_an_alert_and_undo_it(line, walls):
    page = line.page
    page.click(f'[data-block="{BAD}"]')
    says(page, f"Block rule added for {BAD}, until you undo it. Windows Firewall should now stop what comes in "
               "from it, on every network. That was not tried out.")
    assert [r["ip"] for r in walls.list_blocks()] == [BAD]
    page.until(f"!!document.querySelector('[data-unblock=\"{BAD}\"]')")
    assert page.value(f"document.querySelector('[data-block=\"{BAD}\"]')") is None      # not offered twice
    assert page.value(f"!!document.querySelector('[data-block=\"{WORSE}\"]')")
    page.click(f'[data-unblock="{BAD}"]')
    says(page, f"No longer blocked: {BAD}.")
    assert walls.list_blocks() == []


def test_the_router_is_blocked_with_a_second_click_only(line, walls):
    page = line.page
    fill(page, "#block-value", ROUTER)
    page.click("#block-add")
    says(page, f"Not done: {ROUTER} is this PC's router, DNS or DHCP server")
    assert walls.list_blocks() == []
    page.click("#notice button")
    says(page, f"Block rule added for {ROUTER}, until you undo it.")
    assert [r["ip"] for r in walls.list_blocks()] == [ROUTER]
    assert page.value("!document.querySelector('#notice button')")
    assert [said["anyway"] for _, said in line.posts] == [False, True]


def test_while_the_owner_is_asked_the_page_says_where_and_then_what_came_of_it(line, monkeypatch):
    asked, go, answers = threading.Event(), threading.Event(), [confirm.NO, confirm.YES]

    def window(title, text, seconds):
        asked.set()
        assert go.wait(30)
        return answers.pop(0)
    monkeypatch.setattr(confirm, "possible", lambda: True)
    monkeypatch.setattr(sentinel_app, "asker", confirm.Asker(window))
    monkeypatch.setattr(sentinel_app.poller, "interval", core.check_after)
    core.change_settings(lambda data: data.update(checkAfter=5))
    drawn_anew(line)                                            # the page knows now that there can be a window
    page = line.page
    fill(page, "#allow-value", FRIEND)
    for said in ("Not done: you did not confirm it in FirewallMate's window", f"Trusted: {FRIEND}."):
        asked.clear()
        go.clear()
        page.click("#allow-add")
        assert asked.wait(30)
        says(page, "in a window of its own")
        assert FRIEND not in core.load_allowlist()["ips"]
        go.set()
        says(page, said)
    assert FRIEND in core.load_allowlist()["ips"] and "window of its own" not in page.text("#notice")


@pytest.mark.parametrize("typed, answer, blocked", [
    ("198.51.100.9", "Block rule added for 198.51.100.9, until you undo it.", ["198.51.100.9"]),
    ("2001:db8::9", "has others, and may come back with one of those", ["2001:db8::9"]),
    ("10.0.0", "Not done: '10.0.0' is not a valid IP address", []),
    ("127.0.0.1", "Not done: 127.0.0.1 is loopback", [])])
def test_the_block_box_with_enter(line, walls, typed, answer, blocked):
    page = line.page
    page.click("#block-add")                                    # empty: nothing is sent
    assert line.posts == []
    fill(page, "#block-value", typed)
    page.value("document.getElementById('block-value').focus()")
    key(page)
    says(page, answer)
    assert [r["ip"] for r in walls.list_blocks()] == blocked
    drawn_anew(line)                                            # what was refused is not lost, also not later
    page.until(f"document.getElementById('block-value').value === {json.dumps('' if blocked else typed)}")


def test_a_block_or_unblock_that_fails_is_not_shown_as_done(line, walls, monkeypatch):
    page = line.page

    def refused(ip, **more):
        raise block.BlockError("the firewall command timed out")
    good = sentinel_app.blocker.block
    monkeypatch.setattr(sentinel_app.blocker, "block", refused)
    page.click(f'[data-block="{BAD}"]')
    says(page, "Not done: the firewall command timed out")
    drawn_anew(line)
    page.until(f"document.querySelector('[data-block=\"{BAD}\"]')?.disabled === false")     # it can be tried again
    assert "block rule is on until you undo it" not in page.text("#alerts").lower()
    monkeypatch.setattr(sentinel_app.blocker, "block", good)
    monkeypatch.setattr(sentinel_app.blocker, "unblock", refused)
    page.click(f'[data-block="{BAD}"]')
    says(page, f"Block rule added for {BAD}")
    page.until("document.getElementById('alerts').textContent.includes('block rule is on until you undo it')")
    page.click(f'[data-unblock="{BAD}"]')
    says(page, "Not done: the firewall command timed out")
    drawn_anew(line)
    page.until(f"document.querySelector('[data-unblock=\"{BAD}\"]')?.disabled === false")


def test_a_block_that_nobody_can_tell_about_is_not_called_undone(line, walls, monkeypatch):
    def cut_off(*args, **more):
        raise block.BlockError("the firewall command timed out", uncertain=True)
    monkeypatch.setattr(sentinel_app.blocker, "block", cut_off)
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", cut_off)
    line.page.click(f'[data-block="{BAD}"]')
    says(line.page, "it is not known whether this was done")
    assert "Not done" not in line.page.text("#notice")


def test_undoing_one_of_two_kinds_of_block_says_that_the_other_stays(line, walls):
    page, held = line.page, sentinel_app.responder.blocks
    for first, words in ((f'[data-unblock="{BAD}"]', "a temporary block still stops it"),
                         (f'[data-lift="{BAD}"]', "a lasting block still stops it")):
        walls.block(BAD)
        held.add(BAD, 600)
        sentinel_app._blocked_cache(force=True)
        drawn_anew(line)
        page.until(f"!!document.querySelector({json.dumps(first)})")
        page.click(first)
        says(page, words)
        assert "No longer blocked" not in page.text("#notice") and "do nothing" not in page.text("#notice")


def test_a_block_that_may_do_nothing_and_one_that_is_off_say_so(line, walls, monkeypatch):
    page = line.page
    monkeypatch.setattr(sentinel_app.fwcheck, "not_in_force", lambda snap, **more: "Example Security is in charge")
    page.click(f'[data-block="{BAD}"]')
    says(page, "Saved, but it may do nothing: Example Security is in charge")
    page.until("document.getElementById('block-problem').textContent.includes('may do nothing now')")
    assert "not known to work" in page.text("#alerts").lower()
    walls._rules[BAD]["enabled"] = False
    sentinel_app._blocks_at = 0.0
    page.until("document.getElementById('block-list').textContent.includes('(blocks nothing now)')")
    page.until(f"!!document.querySelector('[data-block=\"{BAD}\"]')")       # so blocking is on offer again


# ------------------------------------------------------------------- trust
def test_trust_from_an_alert_from_the_box_and_the_way_back(line):
    page = line.page
    page.click(f'[data-trust="{BAD}"]')
    says(page, f"Trusted: {BAD}.")
    assert core.load_allowlist()["ips"] == [BAD]
    page.click(f'[data-untrust-value="{BAD}"]')
    says(page, f"No longer trusted: {BAD}.")
    assert core.load_allowlist()["ips"] == []
    fill(page, "#allow-bucket", "users")
    fill(page, "#allow-value", "PC\\dana <b>")
    page.value("document.getElementById('allow-value').focus()")
    key(page)
    says(page, "Trusted: PC\\dana <b>.")
    page.until("document.getElementById('allow-value').value === ''")
    page.click('[data-untrust-bucket="users"]')
    says(page, "No longer trusted: PC\\dana <b>.")
    assert core.load_allowlist()["users"] == []
    fill(page, "#allow-bucket", "ips")
    fill(page, "#allow-value", "not an address")
    page.click("#allow-add")
    says(page, "Not done:")
    drawn_anew(line)
    assert page.value("document.getElementById('allow-value').value") == "not an address"


# ------------------------------------------------------------- the AI firewall
def test_a_suggestion_is_approved_and_lifted(line):
    page, blocks = line.page, sentinel_app.responder.blocks
    suggest(BAD, WORSE)
    page.until("document.querySelectorAll('[data-approve]').length === 2")
    assert page.text("[data-approve]").lower() == "block for an hour"
    page.click("[data-approve]")
    says(page, "It ends by itself, also when FirewallMate stops")
    assert len(blocks.held) == 1
    ip = next(iter(blocks.held))
    page.click(f'[data-lift="{ip}"]')
    says(page, f"No longer blocked: {ip}.")
    assert blocks.held == {}
    page.until("!document.querySelector('[data-lift]')")
    blocks.error = "Windows refused"
    page.click("[data-approve]")
    says(page, "Not done:")
    drawn_anew(line)
    assert blocks.held == {} and page.value("document.querySelectorAll('[data-lift]').length") == 0


def test_used_up_questions_do_not_look_like_a_short_wait(line):
    page, responder = line.page, sentinel_app.responder
    rows = [{"name": n, "state": "ready", "why": "", "test": None} for n in sentinel_app.ADVISOR_PRESETS]
    line.post("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True, "choices": rows})
    responder.consider([finding(BAD)], lambda ip: "")
    page.until("document.getElementById('resp-cases').textContent.includes('waiting for the AI')")
    assert "all the questions" not in page.text("#resp-help") and "No AI is answering" not in page.text("#resp-help")
    responder._asked = [responder._clock() - n for n in range(respond.ASKS_PER_HOUR)]
    page.until("document.getElementById('resp-cases').textContent.includes('not judged yet, limit reached')")
    assert "had all the questions it may get for now" in page.text("#resp-help")


def test_the_mode_in_use_is_always_said(line, monkeypatch):
    page, responder = line.page, sentinel_app.responder
    page.until("document.getElementById('resp-now').textContent === 'In use now: Ask first: I approve each block'")
    assert "No AI is answering now" in page.text("#resp-help")      # nobody is there to suggest one
    page.value("(() => { const e = document.getElementById('resp-mode'); e.value = 'advise'; "
               "e.dispatchEvent(new Event('change')); })()")
    page.until("document.getElementById('resp-now').textContent.includes('not in use yet')")
    assert responder.mode == "ask"
    page.click("#resp-use")
    says(page, "In use: Advice only: never block.")
    page.until("document.getElementById('resp-now').textContent === 'In use now: Advice only: never block'")
    assert responder.mode == "advise"
    # one that is refused is not left standing in the list
    page.value("(() => { const e = document.getElementById('resp-mode'); e.options[2].disabled = false; "
               "e.value = 'auto'; e.dispatchEvent(new Event('change')); })()")
    page.value("document.getElementById('resp-use').click()")
    says(page, "Not done:")
    page.until("document.getElementById('resp-mode').value === 'advise'")
    assert responder.mode == "advise"


def test_a_choice_nobody_put_to_use_goes_back_by_itself(line):
    page = line.page
    page.until("document.getElementById('resp-now').textContent !== ''")
    page.value("(() => { const e = document.getElementById('resp-mode'); e.value = 'advise'; "
               "e.dispatchEvent(new Event('change')); const now = Date.now; Date.now = () => now() + 61000; })()")
    page.until("document.getElementById('resp-mode').value === 'ask'")


def test_a_key_held_down_does_not_confirm_by_itself(line, walls):
    page = line.page
    page.click("#fw-reload")
    page.until("!!document.querySelector('[data-fw-off]')")
    for button, asks in (("#resp-stop", "Click again"), ("[data-fw-off]", "Click again to switch off")):
        for _ in range(3):
            time.sleep(0.7)
            page.value(f"document.querySelector('{button}').focus()")
            began = time.monotonic()
            key(page, up=False)
            end = time.monotonic() + 2
            while time.monotonic() < end:
                key(page, repeat=True, up=False)
                time.sleep(0.03)
            said = page.value(f"document.querySelector('{button}').textContent")
            page.call("Input.dispatchKeyEvent", type="keyUp", key="Enter", code="Enter", windowsVirtualKeyCode=13)
            if asks in said or time.monotonic() - began < 5:    # it asks for six seconds, and a PC can stand still
                break
        assert asks in said
    assert line.posts == []


def test_the_block_test_is_started_for_the_network_that_was_picked(line, monkeypatch):
    asked = []
    monkeypatch.setattr(sentinel_app.proof, "start", lambda address: asked.append(address) or "http://x/")
    page = line.page
    page.until("!document.getElementById('test-go').disabled")
    text = page.text("#test-text")
    assert "not this PC" in text and "everybody who shares its address" in text and "five minutes" in text
    wanted = page.value("document.getElementById('test-address').value")
    page.click("#test-go")
    end = time.monotonic() + 60
    while not asked and time.monotonic() < end:
        page.value("1")
    assert asked == [wanted]


# ---------------------------------------------------------------- firewall rules
def test_a_firewall_rule_goes_off_with_two_clicks_and_on_with_one(line, walls, monkeypatch):
    page, rules = line.page, walls.rules._rules
    page.click("#fw-reload")
    page.until("!!document.querySelector('[data-fw-off]')")
    name = page.value("document.querySelector('[data-fw-off]').dataset.fwOff")
    button = f"[data-fw-off={json.dumps(name)}]"
    x, y = page.value(f"(() => {{ const b = document.querySelector({json.dumps(button)}); "
                      "b.scrollIntoView({ block: 'center', behavior: 'instant' }); "
                      "const r = b.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()")
    page.still()
    stop_the_clock(page)
    page.press(x, y)
    page.press(x, y)                                            # a double click is one click
    page.until(f"document.querySelector({json.dumps(button)}).textContent.includes('Click again')")
    drawn_anew(line)
    assert rules[name]["enabled"] is True and line.posts == []
    page.value("(() => { const at = Date.now() + 1000; Date.now = () => at; })()")     # a second later, not at once
    page.click(button)
    says(page, "Switched off.")
    page.value("Date.now = window.__real")
    assert rules[name]["enabled"] is False
    page.click(f"[data-fw-on={json.dumps(name)}]")
    says(page, "Switched on again.")
    assert rules[name]["enabled"] is True

    def refused(name, on, limits):
        raise sentinel_app.firewall.FirewallError("Windows did not switch the rule")
    monkeypatch.setattr(sentinel_app.firewall, "_switch_rule", refused)
    page.click(button)
    page.click(button)
    says(page, "Not done: Windows did not switch the rule")
    page.until(f"!!document.querySelector({json.dumps(button)})")   # still listed as on
    assert rules[name]["enabled"] is True


def test_a_finding_leads_to_its_rule_and_the_search_finds_and_misses(line, walls):
    page = line.page
    page.click("#fw-reload")
    page.until("!!document.querySelector('[data-fw-off]')")
    name, label = page.value("(() => { const b = document.querySelector('[data-fw-off]'); return [b.dataset.fwOff, "
                             "b.closest('tr').querySelector('.fw-name').firstChild.data.trim()]; })()")
    sentinel_app._latest_events.append({"key": "fw:x", "severity": "warning", "kind": "inbound-rule", "source": None,
                                        "title": "Inbound allowed", "detail": "x",
                                        "meta": {"name": name, "rule": label}})
    page.click("[data-fw-find]")
    page.until("document.querySelector('[data-fw-off]').textContent.includes('Click again')")
    assert page.value("document.getElementById('fw-search').value") == label and line.posts == []
    fill(page, "#fw-search", "no such rule at all")
    assert "No rule matches that search" in page.text("#fw-rows")
    fill(page, "#fw-search", "")
    few = page.value("document.querySelectorAll('#fw-rows tr').length")
    page.click("#fw-all")
    page.until(f"document.querySelectorAll('#fw-rows tr').length > {few}")


def test_a_rule_for_one_service_says_so_and_is_not_offered_first(line, walls):
    rows = walls.rules._rules
    first = next(r for r in rows.values() if r["source"] == "Local")
    for name, service in (("For-One", "ExampleService"), ("For-All", "Any")):
        rows[name] = {**first, "name": name, "displayName": name, "enabled": True, "profile": "Public", "program": "",
                      "localPorts": ["Any"], "protocol": "Any", "owned": False, "known": True, "service": service}
    page = line.page
    page.click("#fw-reload")
    page.until("document.getElementById('fw-rows').innerText.includes('For-All')")
    assert "For-One" not in page.text("#fw-rows")               # nothing in it is worth a look
    fill(page, "#fw-search", "ExampleService")
    page.until("document.getElementById('fw-rows').innerText.includes('For-One')")
    said = page.text("#fw-rows")
    assert "one Windows service" in said and "service ExampleService" in said and "anything listening" not in said


# --------------------------------------------------- history, hiding, notifications
def test_a_known_sign_in_is_hidden_and_shown_again(line, monkeypatch):
    one = dict(finding("192.168.50.9", kind="remote-logon", severity="warning"), title="Sign-in SUCCEEDED")
    one["mark"] = 1000.5                                    # its newest entry in the sign-in log
    sentinel_app._latest_events.append(one)
    page = line.page
    page.until("document.querySelectorAll('.alert').length === 3")
    page.click("[data-hide]")
    says(page, "It comes back if it happens again.")
    page.until("document.querySelectorAll('.alert').length === 2")
    page.click("[data-show]")
    page.until("document.querySelectorAll('.alert').length === 3")


def test_a_sign_in_that_happened_again_meanwhile_is_not_hidden_with_the_first(line):
    one = dict(finding("192.168.50.9", kind="remote-logon", severity="warning"), title="Sign-in SUCCEEDED", mark=1000)
    sentinel_app._latest_events.append(one)
    page = line.page
    page.until("!!document.querySelector('[data-hide]')")
    real = sentinel_app._mark

    def mark(event):
        # the program learns of the second one while the click is on its way
        newer = event is one and has_request_context() and request.path == "/api/hide"
        return {**real(event), "mark": 1001} if newer else real(event)
    sentinel_app._mark = mark
    try:
        page.value("document.querySelector('[data-hide]').click()")
        says(page, "Not done: this happened again, or got worse, since the page showed it.")
    finally:
        sentinel_app._mark = real
    assert core.load_settings()["hidden"] == {}
    page.click("[data-hide]")
    says(page, "It comes back if it happens again.")


# ------------------------------------------- a program that lets somebody else in
# The least contrast between a text and what is behind it, over all texts of a part.
CONTRAST = """(() => {
  const rgba = (t) => { const n = t.match(/[\\d.]+/g).map(Number); return n.length < 4 ? [...n, 1] : n; };
  const light = (c) => {
    const [r, g, b] = c.map((v) => (v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
    return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
  let least = 99;
  for (const el of document.querySelectorAll(".scam, .scam *")) {
    if (![...el.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim())) continue;
    const behind = [];
    for (let at = el; at; at = at.parentElement) behind.unshift(rgba(getComputedStyle(at).backgroundColor));
    const under = behind.reduce((b, c) => b.map((v, i) => v * (1 - c[3]) + c[i] * c[3]), [0, 0, 0]);
    const [a, b] = [light(rgba(getComputedStyle(el).color).slice(0, 3)), light(under)];
    least = Math.min(least, (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05));
  }
  return least;
})()"""


@pytest.fixture
def pc(line, another_number, monkeypatch):
    """A pretend Windows on which nothing of the kind runs yet; `starts` starts a program and looks."""
    pretend = test_remote.Pretend()
    tools = sentinel_app.remote.RemoteTools(pretend, folders=("c:\\program files\\", "c:\\windows\\"))
    tools.scan()
    monkeypatch.setattr(sentinel_app, "tools", tools)
    monkeypatch.setattr(sentinel_app.listener, "problem", None)     # connections are told as they happen

    def starts(pid, path, *facts):
        pretend.start(pid, path, *facts)
        tools.scan()
        sentinel_app._on_tool()
    pretend.starts = starts
    return pretend


def test_many_copies_of_one_program_do_not_fill_the_page_and_can_still_be_closed(line, pc):
    page = line.page
    page.until("document.querySelectorAll('.alert').length === 2")
    for n in range(30):
        pc.start(100 + n, f"C:\\Users\\someone\\Downloads\\{n}\\AnyDesk.exe", test_remote.Facts())   # by its name only
    pc.start(10, "C:\\Users\\someone\\Downloads\\invoice.exe")
    pc.starts(11, "C:\\Users\\someone\\Downloads\\TeamViewer.exe", test_remote.Facts())
    page.until("document.querySelectorAll('.scam').length > 1")
    assert page.value("document.querySelectorAll('.scam').length") == 4
    heads = page.value("[...document.querySelectorAll('.scam h2')].map((h) => h.innerText).join('|')")
    assert heads.count("TeamViewer") == 1
    assert "28 more of that name are running and not shown here." in page.text("#tools")
    assert "invoice.exe" in page.text("#tools")
    assert page.value("document.querySelectorAll('[data-tool=\"stop\"]').length") == 1


def test_a_remote_control_program_is_told_about_first_and_closed_on_a_click(line, pc):
    page = line.page
    page.until("document.querySelectorAll('.alert').length === 2")
    pc.starts(10, "C:\\Users\\someone\\Downloads\\invoice.exe")
    page.until("!!document.querySelector('.scam')")
    said = page.text(".scam")
    assert "AnyDesk has just started" in said and "Then hang up." in said and "Downloads" in said
    assert "you lose the connection" in said and "scam" not in said.lower()
    assert page.value("document.querySelector('.scam').getBoundingClientRect().top + scrollY") < page.value(
        "document.querySelector('.alert').getBoundingClientRect().top + scrollY")
    assert 10 in pc.programs and page.value(CONTRAST) >= 4.5
    for wide in (360, 1400):
        page.width(wide)
        page.until(f"innerWidth === {wide}")
        assert page.value(
            "(() => { const b = document.querySelector('.scam').getBoundingClientRect(); return b.left >= 0 "
            "&& b.right <= innerWidth && [...document.querySelectorAll('.scam *')].every((e) => "
            "e.getBoundingClientRect().right <= b.right + 1); })()"), f"cut off at {wide} pixels"
    page.click('[data-tool="stop"]')
    page.until("!!document.querySelector('.scam.is-done')")
    assert 10 not in pc.programs and "AnyDesk is closed" in page.text(".scam") and page.value(CONTRAST) >= 4.5
    assert "Phone your bank" in page.text(".scam")
    assert "To uninstall it, disconnect from the internet, press Undo here" in " ".join(page.text(".scam").split())
    page.click('[data-tool="read"]')
    page.until("document.getElementById('tools-known').textContent.includes('Kept closed: AnyDesk')")
    page.click('#tools-known [data-tool="steps"]')                      # opened again, and put away again
    page.until("!!document.querySelector('.scam.is-done')")
    assert "Phone your bank" in page.text(".scam") and "Kept closed" not in page.text("#tools-known")
    page.click('[data-tool="fold"]')
    page.until("document.getElementById('tools-known').textContent.includes('Kept closed: AnyDesk')")
    pc.starts(11, "C:\\Users\\someone\\Downloads\\again.exe")
    assert 11 not in pc.programs
    page.click('#tools-known [data-tool="undo"]')
    page.until("!document.getElementById('tools-known').textContent.trim()")
    pc.starts(12, "C:\\Users\\someone\\Downloads\\again.exe")
    page.until("!!document.querySelector('.scam')")
    assert 12 in pc.programs and page.errors == []


def test_a_click_in_the_instant_the_warning_appears_is_answered_and_the_next_one_counts(line, pc):
    """It was meant for what stood there before. Whoever clicks in a hurry must see that nothing was done."""
    page = line.page
    page.until("document.querySelectorAll('.alert').length === 2")
    stop_the_clock(page)
    pc.starts(10, "C:\\Users\\someone\\Downloads\\AnyDesk.exe")
    stop = '[data-tool="stop"]'
    page.until(f"!!document.querySelector('{stop}')")
    page.press(*page.value(MIDDLE % f"'{stop}'"))
    page.until("document.getElementById('notice').textContent.startsWith('Nothing was done: ')")
    assert page.value("(() => { const r = document.getElementById('notice').getBoundingClientRect(); return r.top >= 0 "
                      "&& r.bottom <= innerHeight && document.elementFromPoint(r.x + 20, r.y + r.height / 2).id; })()"
                      ) == "notice"
    assert 10 in pc.programs and line.posts == [] and page.value(f"!document.querySelector('{stop}').disabled")
    page.value("Date.now = window.__real")
    page.press(*page.value(MIDDLE % f"'{stop}'"))
    page.until("!!document.querySelector('.scam.is-done')")
    assert 10 not in pc.programs and len(line.posts) == 1


def test_a_program_the_owner_uses_is_quiet_until_they_want_to_be_warned_again(line, pc):
    page = line.page
    pc.starts(10, "C:\\Program Files\\AnyDesk\\AnyDesk.exe")
    page.click('[data-tool="mine"]')
    page.until("!document.querySelector('.scam') && document.getElementById('tools-known').textContent"
               ".includes('you use it yourself')")
    assert 10 in pc.programs
    page.click('[data-tool="notmine"]')
    page.until("!!document.querySelector('.scam')")


def test_with_somebody_perhaps_connected_the_page_asks_once_more_before_it_closes(line, pc):
    page = line.page
    pc.starts(10, "C:\\Users\\someone\\Downloads\\AnyDesk.exe")
    sentinel_app._heard("tcp", "out", 10, "192.168.50.20", 50000, "8.8.8.8", 443)
    asked = "!!document.querySelector('[data-tool=\"sure\"]')"
    page.click('[data-tool="stop"]')
    page.until(asked)
    said = page.text(".scam")
    assert "Somebody may be connected through it now." in said and "only undo this at the PC itself" in said
    assert "Stop it now" not in said
    assert "Once closed, it stays closed until you undo it, while FirewallMate runs." in said
    assert "Not done" not in page.text("#notice") and page.value(CONTRAST) >= 4.5 and 10 in pc.programs
    page.click('[data-tool="leave"]')
    page.until("!!document.querySelector('[data-tool=\"stop\"]')")
    assert 10 in pc.programs and page.value(asked) is False
    page.click('[data-tool="stop"]')
    page.until(asked)
    page.click('[data-tool="sure"]')
    page.until("!!document.querySelector('.scam.is-done')")
    assert 10 not in pc.programs and page.errors == []
    assert [said.get("sure") for _, said in line.posts] == [False, False, True]


def test_a_program_that_only_has_the_name_has_no_button_that_closes_it(line, pc):
    page = line.page
    pc.starts(10, "C:\\Users\\someone\\Downloads\\anydesk-export.exe", test_remote.Facts())
    page.until("!!document.querySelector('.scam')")
    said = page.text(".scam")
    assert "Only the name of the file says that this is AnyDesk" in said and "Ctrl+Shift+Esc" in said
    assert "anydesk-export.exe" in said and page.value("!document.querySelector('[data-tool=\"stop\"]')")


def test_a_program_that_cannot_be_closed_is_not_called_closed(line, pc):
    page = line.page
    pc.starts(10, "C:\\Users\\someone\\Downloads\\AnyDesk.exe")
    pc.holds.add(10)
    page.click('[data-tool="stop"]')
    page.until("document.querySelector('.scam h2').innerText.includes('could not be closed')")
    assert "Switch off the Wi-Fi" in page.text(".scam") and "is closed" not in page.text(".scam")


# ------------------------------------------------------------- how often it checks
def test_the_pause_is_chosen_on_the_page_and_the_text_says_what_was_measured(line, monkeypatch):
    page, poller = line.page, sentinel_app.poller
    real = "document.getElementById('check-real').textContent"
    monkeypatch.setattr(poller, "_took", [])
    page.until(f"{real}.startsWith('How long one check takes on this PC is being measured.')")
    offered = page.value("[...document.querySelectorAll('#check-after option')].map((o) => o.value).join()")
    assert offered == "5,10,20,60"
    assert page.value("document.getElementById('check-after').value") == "20"
    choose = ("(() => { const s = document.getElementById('check-after'); s.value = '%s'; "
              "s.dispatchEvent(new Event('change', { bubbles: true })); })()")
    page.value(choose % 5)
    says(page, "From now on it rests 5 seconds after each check.")
    assert line.posts == [("check-after", {"seconds": 5})] and core.check_after() == 5
    monkeypatch.setattr(poller, "_took", [17300])
    monkeypatch.setattr(poller, "_begun_with", 5)
    monkeypatch.setattr(poller, "_begun", [0.0, 22.4])
    page.until(f"{real}.startsWith('One check takes about 17 s on this PC, so there is one about every 22 s. "
               "With this pause it is checking most of the time.')")
    assert "can still be missed" in page.value(real)

    def full(*_):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(core, "_atomic_write", full)
    page.value(choose % 60)
    says(page, "Not done: could not be saved: No space left on device")
    page.until("document.getElementById('check-after').value === '5'")          # what is in force


def events(n, severity, title, start):
    return [{"ts": (start - timedelta(seconds=i)).astimezone().isoformat(), "kind": "x", "severity": severity,
             "key": f"{title}{i}", "title": title} for i in range(n)]


def test_thousands_of_notes_do_not_push_an_alert_out_of_the_week(line):
    page, now = line.page, datetime.now()
    rows = events(2100, "info", "A small note", now)
    core.EVENTS_LOG.write_text("".join(json.dumps(r) + "\n" for r in reversed(rows)), encoding="utf-8")
    old = events(1, "critical", "The one that matters <img src=x>", now - timedelta(days=3))
    core.ALERTS_LOG.write_text(json.dumps(old[0]) + "\n", encoding="utf-8")
    page.click("#past > summary")
    page.until("document.getElementById('past-rows').textContent.includes('The one that matters <img src=x>')")
    text = page.text("#past-rows")
    assert "Notes from before" in text and "there are too many" in text and "Alerts from before" not in text
    assert page.text("#past-count").lower() == "2001+ entries"


def test_an_alert_written_while_the_clock_was_wrong_is_listed_and_an_old_one_is_not(line):
    now = datetime.now().astimezone()
    for title, ts in (("Long ago", now - timedelta(days=30)), ("Clock behind", now - timedelta(days=9000)),
                      ("Clock ahead", now + timedelta(days=9000)), ("Right again", now - timedelta(days=2))):
        core.append_event({"ts": ts.isoformat(), "kind": "x", "severity": "critical", "key": title, "title": title})
    core.append_event({"ts": "?", "kind": "x", "severity": "info", "key": "n", "title": "A note without a time"})
    line.page.click("#past > summary")
    line.page.until("document.getElementById('past-rows').textContent.includes('Right again')")
    rows = [" ".join(row.split()) for row in line.page.value(
        "[...document.querySelectorAll('#past-rows .past-row')].map((e) => e.innerText)")]
    said = "When exactly is not known: its time cannot be right. It was on this day or before."
    assert [row[:1] == "?" for row in rows] == [True, False, True, True] == [said in row for row in rows]
    for row, title in zip(rows, ("without a time", "Right again", "Clock ahead", "Clock behind"), strict=True):
        assert title in row
    assert line.page.text("#past-count").lower() == "4 entries"


def test_an_old_alarm_that_was_most_likely_false_says_so(line):
    row = {"ts": datetime.now().astimezone().isoformat(), "kind": "unusual", "severity": "warning",
           "key": "unusual:slow-scan:8.8.4.4", "source": "8.8.4.4", "meta": {"problem": "slow-scan"},
           "title": "8.8.4.4 is trying one port after another"}
    core.ALERTS_LOG.write_text(json.dumps(row) + "\n", encoding="utf-8")
    line.page.click("#past > summary")
    line.page.until("document.getElementById('past-rows').textContent.includes('8.8.4.4 is trying')")
    assert "Most likely a false alarm: the version of then" in line.page.text("#past-rows")


def test_a_line_that_others_may_have_written_says_so_and_hides_no_other(line):
    row = {"ts": datetime.now().astimezone().isoformat(), "kind": "inbound", "severity": "warning", "key": "k",
           "source": "203.0.113.9", "title": "Somebody came in"}
    core.ALERTS_LOG.write_text("".join(json.dumps(one) + "\n" for one in ({**row, "unverified": True}, row)),
                               encoding="utf-8")
    line.page.click("#past > summary")
    line.page.until("document.querySelectorAll('#past-rows .past-row').length === 2")
    rows = line.page.value("[...document.querySelectorAll('#past-rows .past-row')].map((e) => e.innerText)")
    assert sorted("Unverified: carried over from an old folder" in row for row in rows) == [False, True]


@pytest.mark.parametrize("down", [True, 500])
def test_a_history_that_cannot_be_read_is_not_an_empty_one(line, down):
    line.down = down
    line.page.click("#past > summary")
    line.page.until("document.getElementById('past-rows').textContent.includes('could not be read just now')")
    assert "Nothing was found" not in line.page.text("#past-rows")
    line.down = False
    line.page.click("#past > summary")
    line.page.click("#past > summary")
    line.page.until("document.getElementById('past-rows').textContent.includes('Nothing was found in the last 7 days')")


@pytest.mark.parametrize("notes", [True, False])
def test_alerts_that_cannot_be_read_are_not_said_to_be_none(line, monkeypatch, notes):
    now, tail = datetime.now(), core._tail
    for row in [*events(1, "critical", "The one that matters", now), *(events(1, "info", "A small note", now) * notes)]:
        core.append_event(row)

    def held(path, limit):
        if path == core.ALERTS_LOG:
            raise PermissionError(13, "in use")
        return tail(path, limit)
    with monkeypatch.context() as today:
        today.setattr(core, "_tail", held)
        line.page.click("#past > summary")
        line.page.until("document.getElementById('past-rows').textContent.includes('be read just now')")
        said = line.page.text("#past-rows")
        assert "Nothing was found" not in said and ("the alerts could not all be read" in said) is notes
        assert line.page.text("#past-count").lower() == ("1+ entries" if notes else "")
    line.page.click("#past > summary")
    line.page.click("#past > summary")
    line.page.until("document.getElementById('past-rows').textContent.includes('The one that matters')")
    assert "be read just now" not in line.page.text("#past-rows")


def test_notifications_off_and_on_and_what_goes_wrong(line, monkeypatch):
    page = line.page
    pressed = "document.getElementById('btn-notify').getAttribute('aria-pressed')"
    first = page.value(pressed)
    page.click("#btn-notify")
    page.until(f"{pressed} !== {json.dumps(first)}")
    page.click("#btn-notify")
    page.until(f"{pressed} === {json.dumps(first)}")

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(core, "_atomic_write", full)
    page.click("#btn-notify")
    says(page, "Not done:")
    drawn_anew(line)
    assert page.value(pressed) == first
    monkeypatch.setattr(sentinel_app, "toast", lambda *a, **k: False)
    page.click("#btn-toast")
    says(page, "Not done:")
    monkeypatch.setattr(sentinel_app, "toast", lambda *a, **k: True)
    page.click("#btn-toast")
    says(page, "Sent. It should be in the corner of your screen.")
    sentinel_app.detector.seen["fail:x"] = time.time()
    page.click("#btn-ack")
    says(page, "You will be notified again")
    assert sentinel_app.detector.seen == {}


# ------------------------------------------------------ connections, AI, signed out
def test_connections_are_filtered_and_searched(line):
    for flow in (("tcp", "out", 1, "192.168.50.20", 50001, "203.0.113.80", 443),
                 ("tcp", "in", 5, "192.168.50.20", 8080, "192.168.50.40", 50100)):
        sentinel_app.connections.add(*flow)
    page = line.page
    rows = "document.querySelectorAll('#cx-rows tr td:nth-child(6)').length"
    page.until(f"{rows} === 2")
    assert "usually web (encrypted)" in page.text("#cx-rows")             # from the port number, so not as a fact
    ways = page.value("[...document.querySelectorAll('#cx-rows tr td:first-child')].map((e) => e.textContent)")
    assert sorted(" ".join(way.split()) for way in ways) == [
        "incoming another device opened it", "outgoing this PC opened it"]
    fill(page, "#cx-which", "in")
    page.until(f"{rows} === 1")
    assert "8080" in page.text("#cx-rows")
    fill(page, "#cx-search", "nothing like this")
    page.until("document.getElementById('cx-rows').textContent.includes('No connection matches that')")
    fill(page, "#cx-search", "")
    fill(page, "#cx-which", "all")
    page.until(f"{rows} === 2")


def test_a_worrying_connection_shows_its_file_and_can_be_asked_about(line, monkeypatch):
    flow = sentinel_app.connections
    files = {7: ("C:\\Program Files\\Example\\VpnSvc.exe", "valid", "Example Security Ltd."),
             8: ("C:\\Users\\casey\\x<b>.exe", "not valid", "")}

    def facts(path, pid):
        _, signature, signer = files[pid]
        return {**dict.fromkeys(makers.FIELDS, ""), "path": path, "signature": signature, "signer": signer,
                "product": "Example <i>VPN</i>", "company": signer, "service": "Example VPN" if pid == 7 else "",
                "named": "1"}

    class Programs:
        def __call__(self, pid):
            return "VpnSvc" if pid == 7 else "x", "program files"

        def path(self, pid):
            return files[pid][0]
    monkeypatch.setattr(flow, "_programs", Programs())
    monkeypatch.setattr(flow, "_look", facts)
    monkeypatch.setattr(sentinel_app, "ADVISOR_FRESH_SECONDS", 3600)
    ready = {"enabled": True, "preset": "agy", "ready": True, "choices": [
        {"name": n, "state": "ready", "why": "", "test": None} for n in sentinel_app.ADVISOR_PRESETS]}
    line.post("/api/advisor/poll", ready)
    flow.add("tcp", "out", 7, "192.168.50.20", 50001, "203.0.113.80", 7500)
    flow.add("tcp", "out", 8, "192.168.50.20", 50002, "203.0.113.80", 443)
    flow.look_at_files()
    batch = flow.next_batch()
    flow.answered(batch["id"], [{"n": g["n"], "verdict": "suspicious" if g["program"] == "VpnSvc" else "safe",
                                 "why": "an odd name"} for g in batch["groups"]], "agy")
    page, cell = line.page, "document.getElementById('cx-rows').textContent"
    page.until(f"{cell}.includes('Opinion of agy')")
    text = page.text("#cx-rows")
    for part in ("Example <i>VPN</i>; signed by Example Security Ltd., signature valid; Windows service Example VPN",
                 "C:\\Program Files\\Example\\VpnSvc.exe", "calls itself Example <i>VPN</i>; signature not valid",
                 "It can be wrong.", "The AI called it safe"):
        assert part in text, part
    assert "From before." not in text and page.value("document.querySelectorAll('#cx-rows .cx-bad').length") == 1

    ident = next(g["id"] for g in flow.view()["groups"] if g["program"] == "VpnSvc")
    button = f'#cx-rows [data-ask="connections:{ident}"]'
    page.click(button)
    page.until(f"{cell}.includes('waiting for the AI helper')")
    assert line.posts[-1] == ("ask", {"key": f"connections:{ident}"})
    (question,) = line.post("/api/advisor/poll", ready).get_json()["questions"]
    line.post("/api/advisor/answer", {"id": question["id"], "state": "answered", "provider": "agy",
                                      "text": "It is a VPN <b>service</b>."})
    page.until(f"{cell}.includes('It is a VPN <b>service</b>.')")
    assert "It can be wrong: check it before you act on it." in page.text("#cx-rows")

    for group in flow._groups.values():                 # as an earlier version left it
        del group["verdict"]["basis"]
    drawn_anew(line)
    page.until(f"{cell}.includes('From before.')")
    assert "The AI is asked again; until then this stays" in page.text("#cx-rows")


def test_nothing_that_a_program_or_an_ai_wrote_becomes_a_part_of_the_page(line, monkeypatch):
    flow = sentinel_app.connections
    bad = "\"'><img src=x onerror=\"document.title='PWNED'\"><script>document.title='PWNED'</script>"

    class Programs:
        def __call__(self, pid):
            return bad, "program files"

        def path(self, pid):
            return f"C:\\Program Files\\{bad}\\{pid}.exe"
    monkeypatch.setattr(flow, "_programs", Programs())
    monkeypatch.setattr(flow, "_look", lambda path, pid: {
        **dict.fromkeys(makers.FIELDS, ""), "named": "3", "path": path,
        "signature": "valid" if pid == 7 else "not valid", "signer": bad, "product": bad, "company": f"{bad}2",
        "about": bad, "service": bad, "tool": bad if pid == 7 else ""})
    monkeypatch.setattr(sentinel_app, "ADVISOR_FRESH_SECONDS", 3600)
    line.post("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True, "choices": [
        {"name": n, "state": "ready", "why": "", "test": None} for n in sentinel_app.ADVISOR_PRESETS]})
    for pid in (7, 8):
        flow.add("tcp", "out", pid, "192.168.50.20", 50000 + pid, "203.0.113.80", 7500)
    flow.look_at_files()
    batch = flow.next_batch()
    assert line.post("/api/advisor/connections", {"id": batch["id"], "state": "answered", "provider": bad, "verdicts": [
        {"n": 1, "verdict": "suspicious", "why": bad}]}).status_code == 200
    (group,) = flow.view()["groups"]
    line.post("/api/ask", {"key": f"connections:{group['id']}"})
    reply = line.post("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True})
    (question,) = reply.get_json()["questions"]
    line.post("/api/advisor/answer", {"id": question["id"], "state": "answered", "provider": bad, "text": bad})
    page = line.page
    drawn_anew(line)
    page.until("document.getElementById('cx-rows').textContent.split('onerror=').length > 12")
    assert page.value("document.title.includes('PWNED')") is False
    assert page.value("document.querySelectorAll('#cx-rows img, #cx-rows script, #cx-rows [onerror]').length") == 0


def test_the_connections_card_says_what_is_missing_and_what_is_a_guess(line, monkeypatch):
    flow = sentinel_app.connections
    flow.began()
    flow.add("udp", "in", 2, "192.168.50.20", 50000, "203.0.113.80", 53)
    for port in range(1, 103):
        flow.add("tcp", "out", 3, "192.168.50.20", 50001, "203.0.113.80", port)
    monkeypatch.setattr(sentinel_app.listener, "problem", None)
    monkeypatch.setattr(sentinel_app.listener, "lost", 7)
    page = line.page
    page.until("document.getElementById('cx-help').textContent.includes('Windows dropped at least 7 before')")
    assert "looked like an answer; its start was not seen" in page.text("#cx-rows")
    assert "many ports" in page.text("#cx-rows") and page.text("#cx-live").lower() == "live: tcp and udp connections"
    flow.unlisted, flow.unlisted_at = 3, time.time()
    page.until("document.getElementById('cx-live').textContent === 'list full: something was left out'")
    assert "3 did not fit in this list, the last one just now." in page.text("#cx-help")


def test_the_row_says_when_the_name_may_be_that_of_another_program(line, monkeypatch):
    flow, cell = sentinel_app.connections, "document.getElementById('cx-rows').textContent"

    class Programs:
        certain = False

        def __call__(self, pid):
            return "System" if pid == 4 else "curl", "windows"

        def sure(self, pid):
            return self.certain

        def started_by(self, pid):
            line = [(3, "C:\\Program Files\\Git\\bash.exe"), (4, "C:\\Users\\casey\\<img src=x>.exe")]
            return line if pid == 8 else []

        def call(self, pid, started=0):
            return {7: "curl <img src=y> --password hunter2", 3: "bash -c <b>x</b>"}.get(pid, "")
    programs = Programs()
    monkeypatch.setattr(flow, "_programs", programs)
    flow.add("udp", "out", 7, "192.168.50.20", 50001, "203.0.113.80", 443)
    line.page.until(f"{cell}.includes('Name not confirmed: this may have been another program.')")
    assert "What started it is not known." in line.page.text("#cx-rows")
    assert "Command line" not in line.page.text("#cx-rows")             # nobody has said that it needs a look
    assert line.page.value("document.querySelectorAll('#cx-rows .cx-bad').length") == 0
    (group,) = flow._groups.values()
    group["verdict"] = {"verdict": "suspicious", "why": "Odd.", "by": "Claude", "at": time.time(), "basis": []}
    line.page.until("document.querySelectorAll('#cx-rows .cx-bad').length === 1")
    programs.certain = True
    flow.add("udp", "out", 8, "192.168.50.20", 50002, "203.0.113.80", 443)
    line.page.until(f"{cell}.includes('Name not confirmed for 1 of 2: those may have been another program.')")
    assert ("Started by bash (program files, maker not known), started by <img src=x> (user-writable folder, "
            "maker not known)") in line.page.text("#cx-rows")
    assert "Command line of curl: curl <img src=y> --password ***" in line.page.text("#cx-rows")
    assert "Command line of bash: bash -c <b>x</b>" in line.page.text("#cx-rows")
    assert line.page.value("document.querySelectorAll('#cx-rows img, #cx-rows code b').length") == 0
    group["verdict"]["verdict"] = "safe"
    line.page.until(f"{cell}.includes('safe') && !{cell}.includes('not confirmed') && !{cell}.includes('Started by')")
    flow.add("tcp", "in", 4, "192.168.50.20", 445, "203.0.113.80", 50003)
    line.page.until(f"{cell}.includes('System')")
    assert "What started it" not in line.page.text("#cx-rows")          # nothing starts Windows itself
    fill(line.page, "#cx-search", "casey")                              # found by what started it
    line.page.until(f"{cell}.includes('curl') && !{cell}.includes('System')")


def test_no_ai_is_a_choice(line):
    rows = [{"name": n, "state": "ready", "why": "", "test": None} for n in sentinel_app.ADVISOR_PRESETS]
    line.post("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True, "choices": rows})
    page = line.page
    page.until("!document.querySelector('[data-fixed=\"ask:wrong\"]').disabled")
    page.click("#ai-setup > summary")
    page.click('[data-ai-use="none"]')
    says(page, "No AI from now on.")
    assert line.posts[-1] == ("advisor/choose", {"preset": "none", "backup": "none"})


def test_another_ai_for_when_ollama_cannot_answer_is_a_choice_of_its_own(line, monkeypatch):
    monkeypatch.setattr(sentinel_app, "ADVISOR_FRESH_SECONDS", 3600)
    page = line.page
    rows = [{"name": n, "state": "ready", "why": "", "test": None} for n in sentinel_app.ADVISOR_PRESETS]
    choice = """document.querySelector('[data-ai-backup="ollama"]')"""

    def helper(**says):
        line.post("/api/advisor/poll", {"enabled": True, "ready": True, "choices": rows, **says})

    def pick(name):
        page.value(f"{choice}.value = '{name}'; {choice}.dispatchEvent(new Event('change'))")
    helper(preset="agy")
    page.until("!document.querySelector('[data-fixed=\"ask:wrong\"]').disabled")
    page.click("#ai-setup > summary")
    assert page.value(f"{choice}.value") == "none"              # nothing leaves the PC unless the owner says so
    assert "what is asked is sent to its maker whenever Ollama cannot answer" in page.text("#ollama-note")
    assert "Claude Code uses your Claude plan" in page.text("#ollama-note")
    pick("claude")
    drawn_anew(line)
    assert line.posts == [] and page.value(f"{choice}.value") == "claude"       # Ollama is not in use yet
    page.click('[data-ai-use="ollama"]')
    says(page, "Chosen: Ollama, and Claude Code when it cannot answer.")
    assert line.posts[-1] == ("advisor/choose", {"preset": "ollama", "backup": "claude"})
    helper(preset="ollama", backup="claude", backupFor="ollama", standin="<b>Ollama</b> is not running.")
    page.until("document.getElementById('ai-status').textContent === 'AI helper: Claude Code, for Ollama'")
    assert page.text("#ai-help") == "<b>Ollama</b> is not running."             # as text
    helper(preset="ollama", backup="claude", backupFor="ollama", standin="Ollama does not answer.", error="Out of time")
    page.until("document.getElementById('ai-help').textContent.includes('Out of time')")
    # who gets what is asked is said all the same
    assert page.value("document.getElementById('ai-status').textContent") == "AI helper: Claude Code, for Ollama"
    assert page.text("#ai-help") == "Something is wrong: Out of time. Ollama does not answer."
    line.down = 500
    pick("none")
    says(page, "Not done:")
    line.down = False
    drawn_anew(line)
    page.until(f"{choice}.value === 'claude'")                  # it is still in use, so the list may not say otherwise
    pick("none")
    says(page, "Chosen: Ollama.")
    assert line.posts[-1] == ("advisor/choose", {"preset": "ollama", "backup": "none"})


def test_a_signed_out_page_says_so_and_comes_back(line):
    page = line.page
    line.down = 401
    page.until("document.getElementById('headline').textContent === 'Locked'")
    assert "out of date" in page.text("#banners") and page.value("document.title").startswith("Signed out")
    page.value("document.getElementById('block-value').value = '198.51.100.9'")
    page.click("#block-add")
    says(page, "This window is signed out")
    line.down = False
    page.until("document.getElementById('headline').textContent !== 'Locked'")
    assert page.value("document.body.dataset.locked") is None


def test_the_first_days_of_learning_are_not_an_all_clear(line):
    line.page.until("document.getElementById('resp-help').textContent.includes('Still learning')")
    assert "does not prove a clean PC" in line.page.text("#resp-help")


# ------------------------------------------------------------- Active Sessions
@pytest.fixture
def sessions(tmp_path, monkeypatch):
    state = {"down": None, "body": {}}
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    app.add_url_rule("/", "page", sessions_app.index)

    @app.route("/api/sessions")
    def answer():
        assert request.method == "GET"
        if state["down"]:
            return Response(state.get("said", "no"), state["down"])
        with sessions_app.app.test_request_context():
            return Response(json.dumps(dict(json.loads(sessions_app.api_sessions().get_data()), **state["body"])),
                            content_type="application/json")
    page = Browser(browser_program(), tmp_path / "profile", f"http://127.0.0.1:{served(app)}/")
    page.state = state
    try:
        yield page
        assert page.errors == []
    finally:
        page.close()


def test_the_sessions_page_tabs_filter_and_failure_states(sessions, snap, monkeypatch):
    snap.update(ok=True, tcp=[
        {"state": "Listen", "local": "0.0.0.0", "lport": 22, "proc": "sshd"},
        {"state": "Established", "local": "192.168.50.20", "lport": 22, "remote": "192.168.50.77", "rport": 50100,
         "proc": "sshd"},
        {"state": "Established", "local": "192.168.50.20", "lport": 50001, "remote": "203.0.113.80", "rport": 3389,
         "proc": "<b>odd</b>"}])
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    page, state = sessions, sessions.state
    page.until("document.querySelectorAll('#conn-rows tr').length === 2")
    for tab in page.value("[...document.querySelectorAll('.tab')].map((t) => t.dataset.panel)"):
        page.click(f'.tab[data-panel="{tab}"]')
        assert page.value("[...document.querySelectorAll('[role=tabpanel]')].filter((p) => p.offsetParent)"
                          ".map((p) => p.id)") == [tab]
    cells = page.value("[...document.querySelectorAll('#conn-rows tr')].map((r) => [...r.cells].slice(2, 6)"
                       ".map((c) => c.textContent.replace(/\\s+/g, ' ').trim()))")
    inbound = next(c for c in cells if "192.168.50.20:22" in c[1])
    outbound = next(c for c in cells if c is not inbound)
    assert "usually SSH" in inbound[1] and "usually" not in inbound[0]      # beside the port it speaks of
    assert "usually RDP" in outbound[0] and outbound[3] == "<b>odd</b>"
    fill(page, "#conn-filter", "50100")
    page.until("document.querySelectorAll('#conn-rows tr').length === 1")
    fill(page, "#conn-filter", "zzz")
    page.until("document.getElementById('conn-rows').textContent.includes('Nothing matches that filter')")
    fill(page, "#conn-filter", "")
    state["body"] = {"stale": True, "ageSeconds": 300, "staleReason": "timed out"}
    page.until("document.getElementById('banners').textContent.includes('5 minutes old')")
    assert page.text("#foot-live").lower() == "stale" and "failed" in page.text("#headline")
    state["body"] = {}
    state["down"] = 502
    page.until("document.getElementById('headline').textContent === 'Not connected'")
    state["down"] = 401
    page.until("document.getElementById('headline').textContent === 'Locked'")
    assert "out of date" in page.text("#banners")
    state["down"] = 500                                                     # still signed out, whatever else fails
    time.sleep(5)
    assert page.text("#headline") == "Locked"
    state["down"] = None
    page.until("document.getElementById('headline').textContent !== 'Locked' && !document.body.dataset.locked")


def test_the_top_of_the_sessions_page_says_who_is_in_and_what_could_not_be_read(sessions, snap, monkeypatch):
    listening = {"state": "Listen", "local": "0.0.0.0", "lport": 3389, "proc": "svchost"}
    guest = {"state": "Established", "local": "192.168.50.20", "lport": 3389, "remote": "198.51.100.7", "rport": 50100,
             "proc": "svchost"}
    snap.update(ok=True, elevated=True, tcp=[listening, guest], errors={"smbSessions": "busy"})
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    page = sessions
    page.until("document.getElementById('headline').textContent === '1 connection in from other machines'")
    assert page.value("document.body.dataset.threat") == "warning"
    assert "share sessions could not be read" in page.text("#note") and "0 share" not in page.text("#note")
    snap.update(tcp=[listening], errors={})
    page.until("document.getElementById('headline').textContent === '0 connections, none over ZeroTier'")
    assert page.value("document.body.dataset.threat") == "clear" and "0 share sessions" in page.text("#note")


def test_the_sessions_page_marks_who_came_from_elsewhere(sessions, snap, monkeypatch):
    snap.update(ok=True, elevated=True, logonSessions=[
        {"account": "PC\\alex", "typeNum": 2, "type": "Interactive"},
        {"account": "PC\\sam", "typeNum": 8, "type": "Clear"}],
        rdpEvents=[{"kind": "logon", "address": "LOCAL", "msg": "a"},
                   {"kind": "logon", "address": "198.51.100.7", "msg": "b"}])
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    page = sessions
    page.until("document.querySelectorAll('#rdp-rows tr').length === 2")
    amber = "[...document.querySelectorAll('%s .chip.c-warn')].map((c) => c.closest('tr').textContent)"
    [signed_in], [came] = page.value(amber % "#logon-rows"), page.value(amber % "#rdp-rows")
    assert "sam" in signed_in and "b" in came and "at this PC" not in came
    assert page.value("document.getElementById('c-remote').textContent") == "1"
    assert "at this PC" in page.value("document.getElementById('rdp-rows').textContent")


def test_a_flood_of_connections_is_counted_and_not_all_drawn(sessions, snap, monkeypatch):
    flood = [{"state": "Established", "local": "127.0.0.1", "lport": 9000, "remote": "127.0.0.1", "rport": n,
              "proc": "flood"} for n in range(1024, 3024)]
    guest = {"state": "Established", "local": "192.168.50.20", "lport": 22, "remote": "192.168.50.77", "rport": 50100,
             "proc": "sshd"}
    ports = [{"state": "Listen", "local": "0.0.0.0", "lport": n, "proc": "many"} for n in range(1, 422)]
    snap.update(ok=True, tcp=[*flood, guest, *ports])
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    page = sessions
    page.until("document.getElementById('c-conns').textContent === '2001'")
    assert page.value("document.querySelectorAll('#conn-rows tr').length") == 301
    assert "192.168.50.77" in page.value("document.querySelector('#conn-rows tr').textContent")     # who came in, first
    assert "1701 more are not shown" in page.value("document.querySelector('#conn-rows tr:last-child').textContent")
    assert page.value("document.querySelectorAll('#listen-rows tr').length") == 301
    fill(page, "#conn-filter", "3023")                                      # one that is not drawn is still found
    page.until("document.querySelectorAll('#conn-rows tr').length === 1")
    assert "127.0.0.1" in page.value("document.getElementById('conn-rows').textContent")


def test_a_list_that_is_being_read_is_asked_for_again_soon(line, walls, monkeypatch):
    """It used to come up to a minute later, with the old list on the page meanwhile."""
    page, busy = line.page, [True]
    page.until("document.getElementById('fw-status').textContent.includes('Read at')")
    real = sentinel_app.firewall.snapshot
    monkeypatch.setattr(sentinel_app.firewall, "snapshot", lambda force=False: (
        dict(real(force=False), busy=True, rules=[], off=[]) if busy else real(force=True)))
    page.click("#fw-reload")
    says(page, "The rules are being read already")
    busy.clear()
    page.until("!!document.querySelector('[data-fw-off]')", 30)
