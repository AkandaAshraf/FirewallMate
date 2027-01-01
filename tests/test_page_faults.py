"""What both pages do when a part, a reply or the program fails, and while nothing happens, in a real browser."""
import json
import re
import threading
from datetime import datetime

import pytest
from test_page_buttons import says, sessions, walls  # noqa: F401
from test_page_clicks import BAD, drawn_anew, finding, line, stop_the_clock  # noqa: F401

import sentinel_app
import sessions_app
from ztmon import core, window

# ruff: noqa: F811 - `line` and `sessions` are fixtures from the other page tests
pytestmark = pytest.mark.integration
UNDRAWN = "document.getElementById('undrawn').textContent"

# Put before the page's own scripts. window.__net: `hold` names a request whose answers are kept in `open`
# until let() gives them to the page (as a failure, if `fails` says which), `limit` is how long a request may
# take instead of what the page says, `sent` counts them, and `endless` names those that would wait for ever.
# window.__tick(ms) does what
# the page does every so many milliseconds, so that no test has to wait for it.
SPY = """(() => {
  const real = window.fetch, limit = AbortSignal.timeout.bind(AbortSignal), every = window.setInterval, ticks = {};
  const net = window.__net = { hold: "", fails: 0, open: [], limit: 0, sent: {}, endless: [] };
  net.let = () => { net.hold = ""; net.open.splice(0).forEach((go) => go()); };
  AbortSignal.timeout = (ms) => limit(net.limit || ms);
  window.fetch = async (url, options = {}) => {
    const path = String(url).split("?")[0];
    net.sent[path] = (net.sent[path] || 0) + 1;
    if (!options.signal) net.endless.push(path);
    const held = net.hold === path, fails = held && net.fails, answer = await real(url, options);
    if (held) await new Promise((go) => net.open.push(go));
    return fails ? new Response("{}", { status: fails }) : answer;
  };
  window.setInterval = (does, ms) => { (ticks[ms] ??= []).push(does); return every(does, ms); };
  window.__tick = (ms) => ticks[ms].forEach((does) => does());
})()"""


def spied(page, ready):
    """The page once more from the start, with SPY in it."""
    page.call("Page.addScriptToEvaluateOnNewDocument", source=SPY)
    page.call("Page.reload")
    page.until(f"!!window.__tick && document.readyState === 'complete' && {ready}")
    return page


# ------------------------------------------------------ one part that cannot be drawn
def test_cards_that_cannot_be_drawn_take_no_finding_with_them_and_are_named(line):
    page = line.page
    assert page.value(UNDRAWN) == ""
    odd = {"checkAfter": {}, "lists": {}, "hidden": [None], "remote": {}, "ztConnections": [None], "vpns": [None],
           "response": {"mode": "ask", "cases": [None]}}
    line.state = lambda state: {**state, **odd}
    sentinel_app._latest_events.append(finding("203.0.113.47"))
    page.until("document.querySelectorAll('.alert').length === 3")
    page.until(f"{UNDRAWN}.includes('AI firewall')")                    # the last one of them
    said = page.value(UNDRAWN)
    for name in ("Check again after", "Threat lists", "hidden findings", "remote-control programs", "Reaching in now",
                 "VPNs on this PC"):
        assert name in said, name
    assert "Trusted" not in said and "what was found" not in said
    assert page.value("document.title").startswith("(3) ")
    line.state = lambda state: state
    page.until(f"{UNDRAWN} === ''")


def test_a_finding_that_cannot_be_drawn_leaves_no_all_clear_behind(line):
    page = line.page
    sentinel_app._latest_events.clear()
    page.until("document.getElementById('alerts').textContent.includes('No alert right now')")
    odd = {k: v for k, v in finding(BAD, kind="listed").items() if k != "meta"}
    odd["title"] = "An odd one <b>"
    line.state = lambda state: {**state, "events": [odd]}
    page.until(f"{UNDRAWN}.includes('what was found')")
    said = page.text("#alerts")
    assert "critical: An odd one <b>" in said and "No alert right now" not in said
    line.state = lambda state: state
    page.until("document.getElementById('alerts').textContent.includes('No alert right now')")
    assert page.value(UNDRAWN) == ""


def test_a_table_of_the_sessions_page_that_cannot_be_drawn_takes_no_other_with_it(sessions, snap, monkeypatch):
    snap.update(ok=True, tcp=[{"state": "Established", "local": "192.168.50.20", "lport": 22, "remote": "192.168.50.77",
                               "rport": 50100, "proc": "sshd"}])
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    page = sessions
    page.state["body"] = {"counts": None, "logonSessions": [None], "processes": [None]}
    page.until("document.querySelectorAll('#conn-rows tr').length === 1"
               " && document.getElementById('conn-rows').textContent.includes('192.168.50.77')")
    page.until(f"{UNDRAWN}.includes('the top of the page, Logon sessions, Talkative processes')")
    page.state["body"] = {}
    page.until(f"{UNDRAWN} === ''")


# ---------------------------------------------------- answers that come late, or not at all
ALERTS = "document.querySelectorAll('.alert').length"


WATCH = """(() => { const at = document.getElementById('%s'); window.__seen = [];
    new MutationObserver(() => __seen.push(%s)).observe(at, { childList: true, subtree: true, characterData: true });
})()"""


def test_an_old_answer_that_comes_late_does_not_replace_a_newer_one(line):
    page = spied(line.page, f"{ALERTS} === 2")
    page.value("__net.hold = '/api/state'")
    page.until("__net.open.length === 1")               # answered, but on its way for a long time
    sentinel_app._latest_events.append(finding("203.0.113.47"))
    page.value("__net.hold = ''; document.getElementById('btn-ack').click()")       # what follows a click does not wait
    page.until(f"{ALERTS} === 3")
    page.value(WATCH % ("alerts", ALERTS))
    page.value("__net.let()")
    drawn_anew(line)
    assert page.value("__seen.filter((n) => n !== 3)") == [] and page.value(ALERTS) == 3


@pytest.mark.parametrize("fails", [401, 500])
def test_an_old_failure_that_comes_late_is_not_shown_over_a_good_answer(line, fails):
    page = spied(line.page, f"{ALERTS} === 2")
    good = page.text("#headline")
    page.value(f"__net.hold = '/api/state'; __net.fails = {fails}")
    page.until("__net.open.length === 1")
    asked = line.asked                                  # read before the click: while one is held, only a click asks
    page.value("__net.hold = ''; document.getElementById('btn-ack').click()")
    page.until(f"Number(document.getElementById('foot-host').textContent.match(/^answer (\\d+) /)?.[1]) > {asked}")
    page.value(WATCH % ("headline", "at.textContent"))
    page.value("__net.let()")
    drawn_anew(line)
    assert set(page.value("__seen")) <= {good} and page.text("#headline") == good


def test_a_slow_program_is_not_asked_again_before_it_has_answered(line):
    page = spied(line.page, f"{ALERTS} === 2")
    page.value("__net.hold = '/api/state'")
    page.until("__net.open.length === 1")
    before = page.value("__net.sent['/api/state']")
    page.value("for (let i = 0; i < 9; i += 1) __tick(4000)")
    assert page.value("__net.sent['/api/state']") == before
    page.value("__net.let()")
    drawn_anew(line)                                    # and after that it goes on


def test_connections_that_do_not_come_leave_the_findings_their_line(line):
    page = spied(line.page, f"{ALERTS} === 2 && document.getElementById('cx-count').textContent")
    page.value("__net.hold = '/api/connections'")
    page.until("__net.open.length === 1")
    sent = page.value("__net.sent['/api/connections']")
    for ip in ("203.0.113.47", "203.0.113.48", "203.0.113.49"):
        sentinel_app._latest_events.append(finding(ip))
        page.until(f"document.getElementById('alerts').textContent.includes('{ip}')")
    assert page.value("__net.sent['/api/connections']") == sent
    page.value("__net.let()")
    page.until(f"__net.sent['/api/connections'] > {sent}")


def test_connections_that_do_not_come_are_named_until_they_do(line):
    page = spied(line.page, f"{ALERTS} === 2 && document.getElementById('cx-count').textContent")
    page.value("__net.hold = '/api/connections'; __net.fails = 500")
    page.until("__net.open.length === 1")
    page.value("__net.open.splice(0).forEach((go) => go())")
    page.until(f"{UNDRAWN}.includes('All connections')")
    page.value("__net.let()")
    page.until(f"{UNDRAWN} === ''")


def test_firewall_rules_that_do_not_come_at_first_are_asked_for_again_and_the_card_says_so(line):
    page = line.page
    # without what the page does every minute, which would hide that nothing else asks again
    calm = """(() => { const every = window.setInterval;
        window.setInterval = (does, ms) => ms < 60000 && every(does, ms); })()"""
    for source in (SPY, calm, "window.__net.hold = '/api/firewall'; window.__net.fails = 500"):
        page.call("Page.addScriptToEvaluateOnNewDocument", source=source)
    page.call("Page.reload")
    page.until("window.__net && __net.open.length === 1 && document.readyState === 'complete'")
    page.value("__net.open.splice(0).forEach((go) => go())")
    page.until("document.getElementById('fw-status').textContent.includes('did not answer')")
    assert not page.value("!!document.querySelector('.fw-verdict')")
    page.until("__net.open.length === 1")               # asked again by itself
    page.value("__net.let()")                           # that one fails too, and the next does not
    page.until("!!document.querySelector('.fw-verdict')")
    assert "did not answer" not in page.text("#fw-status")


def test_a_rule_that_could_not_be_switched_on_can_be_tried_again(line, walls, monkeypatch):
    page, rules = line.page, walls.rules._rules
    page.click("#fw-reload")
    page.until("!!document.querySelector('[data-fw-off]')")
    name = page.value("document.querySelector('[data-fw-off]').dataset.fwOff")
    sentinel_app.firewall.switch_off(name)
    button = f"[data-fw-on={json.dumps(name)}]"
    page.click("#fw-reload")
    page.until(f"!!document.querySelector({json.dumps(button)})")
    label = page.text(button)

    def refused(name, on, limits):
        raise sentinel_app.firewall.FirewallError("Windows did not switch the rule")
    with monkeypatch.context() as patch:
        patch.setattr(sentinel_app.firewall, "_switch_rule", refused)
        patch.setattr(sentinel_app.firewall, "snapshot", refused)       # so the list does not come again either
        page.click(button)
        says(page, "Not done: Windows did not switch the rule")
        page.until(f"document.querySelector({json.dumps(button)}).disabled === false")     # nothing else changed
    assert page.text(button) == label and rules[name]["enabled"] is False
    page.click(button)
    says(page, "Switched on again.")
    assert rules[name]["enabled"] is True


def test_a_list_that_could_not_be_made_is_not_an_empty_one(line):
    page = line.page
    line.state = lambda state: {**state, "ztConnections": [], "inboundElsewhere": [], "vpns": [],
                                "zt": {**state["zt"], "networks": [], "peers": []},
                                "errors": {"zerotier": "x", "connections": "x", "vpns": "x"}}
    page.until("document.getElementById('conn-rows').textContent.trim() === 'Not known: this list could not be made.'")
    for card in ("net-rows", "peer-rows", "vpn-rows", "schematic-canvas"):
        assert page.text(f"#{card}").strip() == "Not known: this list could not be made.", card


def test_no_request_waits_for_ever(line):
    page = spied(line.page, f"{ALERTS} === 2")
    page.click("#past > summary")
    page.until("document.getElementById('past-count').textContent")
    page.click("#fw-reload")
    page.until("!document.getElementById('notice').hidden")
    page.until("!!__net.sent['/api/connections']")
    assert set(page.value("Object.keys(__net.sent)")) == {f"/api/{name}" for name in (
        "connections", "events", "firewall", "state")}
    assert page.value("__net.endless") == []


def test_rules_that_take_longer_to_read_than_a_request_may_are_shown_when_they_are_there(line, monkeypatch):
    page = spied(line.page, f"{ALERTS} === 2 && document.getElementById('fw-status').textContent.startsWith('Read at')")
    done, real = threading.Event(), sentinel_app.firewall.snapshot

    def slow(force=False):
        if force:
            done.wait(90)
        return dict(real(), readAt=86400.0 if done.is_set() else 1.0, busy=not done.is_set())
    monkeypatch.setattr(sentinel_app.firewall, "snapshot", slow)
    page.value("__net.limit = 300")
    try:
        page.click("#fw-reload")
        says(page, "The rules are still being read.")
    finally:
        done.set()
    page.value("__net.limit = 0")
    page.until("document.getElementById('fw-status').textContent === "
               "`Read at ${new Date(86400000).toLocaleTimeString()}`")


def test_the_sessions_page_asks_one_question_at_a_time(sessions, snap, monkeypatch):
    snap.update(ok=True)
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    page = spied(sessions, "document.getElementById('foot-host').textContent")
    page.value("__net.hold = '/api/sessions'")
    page.until("__net.open.length === 1")
    before = page.value("__net.sent['/api/sessions']")
    page.value("for (let i = 0; i < 9; i += 1) __tick(4000)")
    assert page.value("__net.sent['/api/sessions']") == before and page.value("__net.endless") == []
    page.value("__net.let()")
    page.until(f"__net.sent['/api/sessions'] > {before}")


# --------------------------------------------------------------- a fault in the program
def test_a_page_that_could_not_be_made_does_not_say_that_the_program_is_gone(line, monkeypatch):
    page = line.page
    with monkeypatch.context() as broken:
        broken.setattr(sentinel_app, "_questions_view", lambda: {}["x"])
        broken.setattr(sentinel_app, "toast", lambda *a: {}["x"])
        page.until("document.getElementById('headline').textContent === 'This page could not be made'")
        said = page.text("#note")
        assert "FirewallMate runs" in said and "KeyError at sentinel_app.py:" in said and "out of date" in said
        assert page.value("document.body.dataset.offline") == "1"
        assert re.fullmatch(window.TITLE % "FirewallMate", page.value("document.title"))    # the shortcut finds it
        page.click("#btn-toast")
        says(page, "Not done: a fault in FirewallMate, KeyError at sentinel_app.py:")
        assert "not known whether this was done" in page.text("#notice")
    page.until("document.getElementById('headline').textContent === 'Something needs your attention now'")
    assert page.value("document.body.dataset.offline") is None


def test_the_sessions_page_tells_a_fault_from_a_program_that_is_gone(sessions, snap, monkeypatch):
    monkeypatch.setattr(sessions_app.poller, "_snapshot", dict(snap, ok=True))
    page, headline = sessions, "document.getElementById('headline').textContent"
    page.state.update(down=500, said='{"ok": false, "error": "a fault in FirewallMate, KeyError at sessions_app.py:1"}')
    page.until(f"{headline} === 'This page could not be made'")
    assert "KeyError at sessions_app.py:1" in page.text("#note")
    assert re.fullmatch(window.TITLE % "Active Sessions", page.value("document.title"))
    page.state.update(down=502)
    page.until(f"{headline} === 'Not connected'")
    page.state.update(down=None)
    page.until(f"{headline}.includes('connections')")


# ------------------------------------------------------------- text that is being copied
SELECT = """(() => { const text = document.querySelector('%s').firstChild, range = document.createRange();
    range.selectNodeContents(text); getSelection().removeAllRanges(); getSelection().addRange(range);
    return getSelection().toString(); })()"""
SELECTED = "getSelection().toString()"


def test_an_address_in_the_connections_can_be_selected_while_they_go_on(line):
    flow = ("tcp", "out", 1, "192.168.50.20", 50001, "203.0.113.80", 443)
    page, count = line.page, "document.querySelector('#cx-rows td:nth-child(5) .faint')?.textContent"
    sentinel_app.connections.add(*flow)
    page.until(f"{count} === '1 seen'")
    stop_the_clock(page)                                        # a selection holds the table for a minute only
    assert page.value(SELECT % "#cx-rows .ip") == "203.0.113.80"
    page.value("window.__node = document.querySelector('#cx-rows .ip'); 1")
    sentinel_app.connections.add(*flow[:4], 50002, *flow[5:])   # from another port: seen once more
    sentinel_app.connections.add("tcp", "in", 5, "192.168.50.20", 8080, "192.168.50.40", 50100)
    page.until("document.getElementById('cx-count').textContent.startsWith('2 of 2')")
    assert page.value(SELECTED) == "203.0.113.80" and page.value("__node.isConnected")
    # what somebody chooses here counts at once
    page.value("(() => { const e = document.getElementById('cx-search'); e.value = '8080'; "
               "e.dispatchEvent(new Event('input')); })()")
    assert "192.168.50.40" in page.text("#cx-rows") and "203.0.113.80" not in page.text("#cx-rows")


def test_a_forgotten_selection_does_not_keep_the_connections_as_they_were(line):
    flow = ("tcp", "out", 1, "192.168.50.20", 50001, "203.0.113.80", 443)
    page, count = line.page, "document.querySelector('#cx-rows td:nth-child(5) .faint')?.textContent"
    sentinel_app.connections.add(*flow)
    page.until(f"{count} === '1 seen'")
    stop_the_clock(page)
    page.value(SELECT % "#cx-rows .ip")
    sentinel_app.connections.add(*flow[:4], 50002, *flow[5:])   # from another port: seen once more
    drawn_anew(line)
    drawn_anew(line)
    assert page.value(count) == "1 seen"
    page.value("(() => { const now = Date.now; Date.now = () => now() + 61000; })()")
    page.until(f"{count} === '2 seen'")


def test_the_sessions_page_draws_nothing_again_while_nothing_changes(sessions, snap, monkeypatch):
    snap.update(ok=True, tcp=[{"state": "Established", "local": "192.168.50.20", "lport": 22, "remote": "192.168.50.77",
                               "rport": 50100, "proc": "sshd"},
                              {"state": "Listen", "local": "0.0.0.0", "lport": 22, "proc": "sshd"}])
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
    page = spied(sessions, "document.querySelectorAll('#conn-rows .ip').length === 1")
    page.value("""window.__redrawn = []; document.querySelectorAll("tbody, #banners").forEach((part) =>
                  new MutationObserver(() => __redrawn.push(part.id)).observe(part, { childList: true }))""")
    page.value("document.querySelector('[data-panel=\"p-conns\"]').click()")
    assert page.value(SELECT % "#conn-rows .ip") == "192.168.50.77"
    sent = page.value("__net.sent['/api/sessions']")
    page.until(f"__net.sent['/api/sessions'] >= {sent + 3}")    # it asks for one after the other, so two were drawn
    assert page.value("__redrawn") == [] and page.value(SELECTED) == "192.168.50.77"
    snap["tcp"] = snap["tcp"][1:]
    page.until("document.getElementById('conn-rows').textContent.includes('No established connections')")


def test_the_sessions_page_takes_signed_out_away_when_it_is_signed_in_again(sessions, snap, monkeypatch):
    monkeypatch.setattr(sessions_app.poller, "_snapshot", dict(snap, ok=True, elevated=True))
    page, said = sessions, "document.getElementById('banners').textContent"
    page.until("document.getElementById('foot-host').textContent")
    assert page.value(said) == ""
    page.state["down"] = 401
    page.until(f"{said}.includes('Signed out')")
    page.state["down"] = None
    page.value("(() => { const now = performance.now.bind(performance); performance.now = () => now() + 31000; })()")
    page.until(f"{said} === ''")


# ------------------------------------------------------------- what a screen reader hears
HEARD = """window.__heard = []; document.querySelectorAll("[role=status], [role=alert]").forEach((part) =>
  new MutationObserver(() => __heard.push(part.textContent.trim().replace(/\\s+/g, " "))).observe(part,
    { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["hidden"] }))"""


def test_a_quiet_pc_is_quiet_for_a_screen_reader_too_and_a_change_is_heard(line, snap):
    page, checked = line.page, "document.getElementById('checked').textContent"
    sentinel_app._latest_events.clear()
    page.until("document.getElementById('note').textContent === 'Watching this PC.'")
    drawn_anew(line)                                    # all of it has settled
    page.value(HEARD)
    times = set()
    for minute in (11, 12, 13):
        snap["ts"] = f"2026-01-02T10:{minute}:00+00:00"
        page.until(f"{checked} === `Last checked at ${{new Date('{snap['ts']}').toLocaleTimeString()}}.`")
        times.add(page.value(checked))
        drawn_anew(line)
    assert len(times) == 3 and page.value("__heard") == []
    sentinel_app._latest_events.append(finding(BAD))
    page.until("__heard.some((text) => text.startsWith('Something needs your attention now 1 critical'))")
    assert page.value(checked) == ""


def test_the_question_before_a_rule_is_switched_off_is_in_the_name_of_the_button_too(line, walls):
    page, button = line.page, "document.querySelector('[data-fw-off]')"
    page.click("#fw-reload")
    page.until(f"!!{button}")
    name = page.value(f"{button}.getAttribute('aria-label')")
    assert name.startswith("Switch off ")
    stop_the_clock(page)                                # the question stands for a few seconds only
    page.value(f"{button}.click()")
    assert page.value(f"{button}.textContent") == "Click again to switch off"
    assert page.value(f"{button}.getAttribute('aria-label')") == name.replace("Switch off", "Click again to switch off")


CARDS = """[...document.querySelectorAll(".card-head, .schematic-head")].map((head) => {
  const h2 = head.querySelector("h2"), look = h2 && getComputedStyle(h2);
  return h2 && look.fontSize === "10px" && look.margin === "0px" ? "" : head.textContent.trim(); }).join("|")"""


def test_each_card_has_a_heading_to_jump_to_and_signed_out_is_heard(line):
    page = line.page
    assert page.value(CARDS).strip("|") == "" and page.value("document.querySelectorAll('h2.eyebrow').length") == 15
    line.down = 401
    page.until("(document.querySelector('#banners [role=alert]')?.textContent || '').includes('Signed out')")


def test_the_sessions_page_has_headings_and_signed_out_is_heard_there_too(sessions):
    page = sessions
    assert page.value(CARDS).strip("|") == "" and page.value("document.querySelectorAll('h2.eyebrow').length") == 8
    page.state["down"] = 401
    page.until("(document.querySelector('#banners [role=alert]')?.textContent || '').includes('Signed out')")


def test_an_open_history_shows_what_was_found_since_and_a_shut_one_is_not_read(line):
    page = spied(line.page, f"{ALERTS} === 2")
    ticks = """(() => { const before = __net.sent["/api/events"] || 0; __tick(60000);
                 return (__net.sent["/api/events"] || 0) - before; })()"""
    assert page.value(ticks) == 0
    page.click("#past > summary")
    page.until("document.getElementById('past-rows').textContent.includes('Nothing was found in the last 7 days')")
    core.append_event({"ts": datetime.now().astimezone().isoformat(), "kind": "x", "severity": "critical", "key": "n",
                       "title": "It came in the night"})
    assert page.value(ticks) == 1
    page.until("document.getElementById('past-rows').textContent.includes('It came in the night')")
    assert page.text("#past-count").lower() == "1 entries"
    page.click("#past > summary")
    assert page.value(ticks) == 0


# ----------------------------------------------------------------- a page that nobody sees
def test_a_page_that_nobody_sees_has_no_rules_read_and_catches_up_when_it_is_seen(line):
    page = spied(line.page, "document.getElementById('fw-status').textContent.startsWith('Read at')")
    page.value("""window.__hide = (now) => { Object.defineProperty(document, "hidden",
                    { configurable: true, get: () => now }); document.dispatchEvent(new Event("visibilitychange")); };
                  window.__asks = (does) => { const before = __net.sent["/api/firewall"]; does();
                    return __net.sent["/api/firewall"] - before; }; 1""")
    assert page.value("__asks(() => __tick(60000))") == 1
    assert page.value("__asks(() => __hide(true))") == 0
    assert page.value("__asks(() => { __tick(60000); __tick(60000); })") == 0
    sentinel_app._latest_events.append(finding("203.0.113.47"))         # what was found still comes at once
    page.until(f"{ALERTS} === 3")
    assert page.value("__asks(() => __hide(false))") == 1
    assert page.value("__asks(() => __tick(60000))") == 1
