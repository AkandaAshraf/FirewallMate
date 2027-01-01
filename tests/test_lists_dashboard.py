"""The threat lists in the dashboard: the question, the third key, a whole download handed over by
fetch_lists.py, and the finding that comes of it. Nothing goes online; the lists are those of test_lists.py."""
import itertools
import json
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from test_limits_kept import held_by_another, windows
from test_lists import GOOD, NOON, Clock, drop, rules

import fetch_lists
import sentinel_app as app
from conftest import HELPER_KEY, LISTS_KEY, NWID, PEER, SENTINEL_KEY
from ztmon import core, lists, patterns, redact, threat, web
from ztmon.threat import Detector

REAL_START = app._start_fetching            # the fixture `sentinel` puts another in its place
OUTSIDE = "20.5.8.77"                       # on the first list
ALONE = "30.0.7.3"                          # on the second


@pytest.fixture
def ready(sentinel, snap, monkeypatch):
    """The dashboard after its first check, with a clock of its own for the lists."""
    client, headers = sentinel
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    clock = Clock()
    monkeypatch.setattr(app, "threat_lists", lists.Lists(app._lists_chosen, "2.0.1", clock))
    app.threat_lists._spread = 0
    monkeypatch.setattr(app, "hits", lists.Hits(app.threat_lists.find, lambda pid: ("viewer", "program folder"), clock))
    app._read_lists_choice()
    return client, headers, clock


def choose(ready, **body):
    client, headers, _ = ready
    return client.post("/api/lists/choose", json=body, headers=headers)


def state(ready):
    client, headers, _ = ready
    return client.get("/api/state", headers=headers).get_json()


# ------------------------------------------------------------------ the question
def test_no_list_is_downloaded_until_the_owner_says_yes(ready, monkeypatch):
    monkeypatch.setattr(app, "_patterns_daily", False)              # they have a switch of their own: see below
    started = []
    monkeypatch.setattr(app, "_start_fetching", lambda: started.append(1) or "")
    app._keep_lists()
    view = state(ready)["lists"]
    assert view["asked"] is False and view["on"] is False and started == []
    for _ in range(2):
        assert choose(ready, on=False).status_code == 200
        # it is not offered again, so the history has who may not have been the owner. Once
        assert [e["title"] for e in core.read_events()] == ["Threat lists: the offer was answered with no"]
    app._keep_lists()
    view = state(ready)["lists"]
    assert view["asked"] is True and view["on"] is False and started == []
    assert choose(ready, on=True).status_code == 200
    app._keep_lists()
    app._keep_lists()
    assert started == [1] and state(ready)["lists"]["running"] is True


def test_the_daily_check_of_the_patterns_brings_no_list_without_that_yes(ready, monkeypatch):
    client, headers, _ = ready
    started = []
    monkeypatch.setattr(app, "_start_fetching", lambda: started.append(1) or "")
    app._keep_lists()
    app._keep_lists()
    job = client.post("/api/lists/job", json={}, headers={**headers, web.HEADER: LISTS_KEY}).get_json()
    assert started == [1] and set(job) == {"ok", "patterns"}        # no list is wanted, and no version either
    assert state(ready)["lists"]["running"] is False


def test_the_answer_is_there_after_a_restart(ready):
    choose(ready, on=True, at="06:30")
    app._lists_choice, app._lists_choice_read = None, False
    assert app._lists_chosen() == (False, lists.USUAL_TIME)
    app._read_lists_choice()
    assert app._lists_chosen() == (True, "06:30")
    choose(ready, on=False)                                         # the time stays
    assert core.load_settings()["lists"] == {"on": False, "at": "06:30"}


@pytest.mark.parametrize("body", [{}, {"on": "yes"}, {"on": 1}, {"on": None}, {"on": True, "at": "24:00"},
                                  {"on": True, "at": "6:30"}, {"on": True, "at": 630}, {"on": True, "at": "06:30\n"},
                                  {"on": True, "at": None}, {"on": True, "at": "0٣:00"}])
def test_an_answer_that_is_none_changes_nothing(ready, body):
    assert choose(ready, **body).status_code == 400
    assert core.load_settings()["lists"] is None and app._lists_chosen()[0] is False


def test_settings_that_cannot_be_read_now_are_not_a_no(ready, monkeypatch):
    choose(ready, on=True)
    app._lists_choice, app._lists_choice_read = None, False
    with monkeypatch.context() as busy:
        busy.setattr(core, "read_kept", lambda path, what: (None, False))
        app._read_lists_choice()
        assert state(ready)["lists"]["asked"] is True               # it is not asked a second time
    app._read_lists_choice()
    assert app._lists_chosen()[0] is True


def test_a_trial_copy_downloads_nothing_and_does_not_ask(ready, monkeypatch):
    choose(ready, on=True)
    monkeypatch.setattr(app, "trial", app.measure.Trial())
    assert state(ready)["lists"] is None and app._lists_chosen()[0] is False
    assert choose(ready, on=True).status_code == 409


# ------------------------------------------------------------------ the third key
ROUTES = sorted({(method, rule.rule) for rule in app.app.url_map.iter_rules() if rule.endpoint != "static"
                 for method in rule.methods - {"HEAD", "OPTIONS"}} - {("GET", "/hello"), ("GET", "/logout")})
OPEN = {("POST", "/api/lists/job"), ("POST", "/api/lists/part"), ("POST", "/api/lists/done"),
        ("POST", "/api/patterns/part"), ("POST", "/api/patterns/done")}     # the pattern database comes the same way


@pytest.mark.parametrize("method, path", ROUTES)
def test_every_route_with_the_key_for_the_lists(ready, method, path):
    client, headers, _ = ready
    got = client.open(path, method=method, json={} if method != "GET" else None,
                      headers={**headers, web.HEADER: LISTS_KEY})
    text = got.get_data(as_text=True)
    refused = got.status_code == 403 and ("lists may not" in text or (path == "/" and "locked" in text))
    assert refused is ((method, path) not in OPEN), (got.status_code, text[:200])


def test_the_keys_open_what_is_theirs_and_no_more(ready):
    client, headers, _ = ready
    assert web.LISTS_ROUTES == OPEN and set(ROUTES) >= OPEN and not OPEN & web.HELPER_ROUTES
    for path in ("job", "part", "done"):
        assert client.post(f"/api/lists/{path}", json={},
                           headers={**headers, web.HEADER: HELPER_KEY}).status_code == 403
    host, nonce = {"Host": "127.0.0.1:5055"}, "ab" * 16
    said = client.get(f"/hello?n={nonce}&k=lists", headers=host).get_data(as_text=True)
    assert said == web.hello_answer(LISTS_KEY, 5055, nonce, lists=True)
    kinds = [web.hello_answer("k", 5055, nonce), web.hello_answer("k", 5055, nonce, helper=True),
             web.hello_answer("k", 5055, nonce, lists=True), web.make_ticket("k", 5055)]
    assert all(a != b for a, b in itertools.combinations(kinds, 2))
    assert len({SENTINEL_KEY, HELPER_KEY, LISTS_KEY}) == 3
    assert web.lists_key_path().parent == web.key_path().parent     # the folder whose rights setup sets


# ------------------------------------------------------------------ how it is started
class Started(list):
    def __call__(self, *args, **kwargs):
        self.append((args, kwargs))


@pytest.mark.parametrize("installed, elevated, works, said, how", [
    (True, True, True, "", "task"), (True, True, False, "run the installer again", "task"),
    (False, False, True, "", "program"), (False, True, True, "without administrator rights", "nothing")])
def test_the_part_that_downloads_never_gets_administrator_rights(monkeypatch, installed, elevated, works, said, how):
    tasks, programs = [], Started()
    monkeypatch.setattr(core, "installed", lambda: installed)
    monkeypatch.setattr(app.opener, "elevated", lambda: elevated)
    monkeypatch.setattr(app.opener, "start_task", lambda name: tasks.append(name) or works)
    monkeypatch.setattr(app.subprocess, "Popen", programs)
    why = REAL_START()
    assert (said in why if said else why == "")
    assert tasks == ([app.LISTS_TASK] if how == "task" else []) and len(programs) == (how == "program")
    if programs:
        command = programs[0][0][0]
        assert command[:3] == [sys.executable, "-E", "-s"] and command[3].endswith("fetch_lists.py")


@pytest.mark.parametrize("problem", [OSError("no"), subprocess.TimeoutExpired("schtasks", 60)])
def test_a_start_that_fails_is_said_on_the_page_and_tried_again(ready, monkeypatch, problem):
    client, headers, clock = ready
    choose(ready, on=True)

    def broken(name):
        raise problem
    monkeypatch.setattr(core, "installed", lambda: True)
    monkeypatch.setattr(app.opener, "start_task", broken)
    monkeypatch.setattr(app, "_start_fetching", REAL_START)
    got = client.post("/api/lists/now", json={}, headers=headers)
    assert got.status_code == 409 and "could not be started" in got.get_json()["error"]
    view = state(ready)["lists"]
    assert view["running"] is False and "could not be started" in view["groups"][0]["problem"]
    clock.now += lists.NO_START
    assert app.threat_lists.due()


def test_by_hand_says_why_not(ready, monkeypatch):
    client, headers, clock = ready
    monkeypatch.setattr(app, "_start_fetching", lambda: "")

    def now():
        got = client.post("/api/lists/now", json={}, headers=headers)
        return got.status_code, got.get_json()["error"]
    assert now() == (409, "the threat lists are switched off")
    choose(ready, on=True)
    assert now() == (200, "") and now() == (409, "a download is going on")
    app.threat_lists.job()
    clock.now += lists.RUN_SECONDS
    status, said = now()
    assert status == 409 and "again in 56 minutes" in said


@windows
def test_by_hand_is_refused_while_another_program_holds_the_lists(ready, monkeypatch):
    client, headers, _ = ready
    started = []
    monkeypatch.setattr(app, "_start_fetching", lambda: started.append(1) or "")
    choose(ready, on=True)
    app.threat_lists._save()
    with held_by_another(core.DATA / "lists.json"):
        app.threat_lists._load()                                    # as at a start in that moment
        got = client.post("/api/lists/now", json={}, headers=headers)
        assert (got.status_code, got.get_json()["error"], started) == (409, patterns.HELD, [])
    assert client.post("/api/lists/now", json={}, headers=headers).status_code == 200 and started == [1]


# ------------------------------------------------------------------ a whole download
FILES = {lists.SOURCES["drop4"].url: drop(GOOD["drop4"], timestamp=int(NOON) - 3600),
         lists.SOURCES["drop6"].url: drop(GOOD["drop6"], timestamp=int(NOON) - 3600),
         lists.SOURCES["hosts"].url: rules([h[:-3] for h in GOOD["hosts"]], "2026_06_14"),
         lists.RELEASE_URL: '{"tag_name": "v2.1.0", "body": "<script>alert(1)</script>"}'}


@pytest.fixture
def handed_over(ready, monkeypatch):
    """Run fetch_lists.py against this dashboard, with `files` for the internet; returns its exit code."""
    client, headers, _ = ready
    choose(ready, on=True)
    asked = []

    def tell(self, path, payload):
        body = json.dumps(payload)
        got = client.post(path, data=body, content_type="application/json",
                          headers={**headers, web.HEADER: self._key})
        if got.status_code == 409:
            raise lists.ListError("not taken")
        if got.status_code == 410:
            raise fetch_lists.NoDashboard("the dashboard answered 410")
        assert got.status_code == 200 and len(body) <= web.MAX_BODY
        return got.get_json()

    def run(files, elevated=False):
        def get(url, limit):
            asked.append(url)
            if isinstance(files[url], Exception):
                raise files[url]
            return files[url]
        monkeypatch.setattr(fetch_lists, "elevated", lambda: elevated)
        assert app._fetch_lists() == ""
        return fetch_lists.main(get)
    web.lists_key_path().write_text(LISTS_KEY, encoding="ascii")
    monkeypatch.setattr(fetch_lists, "elevated", lambda: False)         # also where the tests run as administrator
    monkeypatch.setattr(fetch_lists.Dashboard, "tell", tell)
    monkeypatch.setattr(app, "_start_fetching", lambda: "")
    monkeypatch.setattr(sys, "argv", ["fetch_lists.py"])
    run.asked = asked
    return run


def test_a_whole_download(ready, handed_over, monkeypatch):
    told = []
    monkeypatch.setattr(app.threat, "_toast_async", lambda title, text: told.append((title, text)))
    assert handed_over(FILES) == 0 and set(handed_over.asked) == set(FILES)
    view = state(ready)["lists"]
    assert [(g["entries"], g["inUse"], g["problem"]) for g in view["groups"]] == [(340, True, ""), (300, True, "")]
    assert view["groups"][0]["note"].endswith("(c) 2026 The Spamhaus Project SLU")
    assert view["release"] == {"latest": "2.1.0", "newer": True, "problem": ""} and view["running"] is False
    assert [t for t, _ in told] == ["FirewallMate 2.1.0 is out"] and "script" not in str(told) + str(view)
    assert app.threat_lists.find(OUTSIDE) and app.threat_lists.find("2a0f:1::1") and app.threat_lists.find(ALONE)
    assert app.threat_lists.due() is False


def test_one_list_that_is_wrong_does_not_harm_the_others(ready, handed_over):
    _, _, clock = ready
    assert handed_over(FILES) == 0
    clock.now += lists.DAY + 60
    later = {**FILES, lists.SOURCES["drop4"].url: drop([*GOOD["drop4"], "0.0.0.0/1"], timestamp=int(clock.now)),
             lists.SOURCES["hosts"].url: "<html>We are moving</html>",
             lists.RELEASE_URL: fetch_lists.FetchError("refused", "403")}
    assert handed_over(later) == 0
    view = state(ready)["lists"]
    assert "too large to be right (0.0.0.0/1)" in view["groups"][0]["problem"] and view["groups"][0]["inUse"]
    assert view["groups"][1]["problem"] == lists.REASONS["form"] and view["groups"][1]["inUse"]
    assert view["release"]["problem"] == lists.REASONS["refused"] and view["release"]["latest"] == "2.1.0"
    assert app.threat_lists.find(OUTSIDE) and app.threat_lists.find(ALONE)


def test_switched_off_in_the_middle_of_it_nobody_else_is_asked(ready, handed_over, monkeypatch):
    fetched = fetch_lists.bring

    def bring(dashboard, run, ident, get):
        fetched(dashboard, run, ident, get)
        choose(ready, on=False)
    monkeypatch.setattr(fetch_lists, "bring", bring)
    assert handed_over(FILES) == 1 and len(handed_over.asked) == 2      # the one that was under way is not taken
    choose(ready, on=True)
    assert [g["entries"] for g in state(ready)["lists"]["groups"]] == [300, 0]


def test_as_administrator_it_asks_nobody_and_says_so(ready, handed_over):
    assert handed_over(FILES, elevated=True) == 0 and handed_over.asked == []
    assert "administrator" in state(ready)["lists"]["groups"][0]["problem"]


def test_with_nothing_to_do_it_goes_online_for_nothing(ready, handed_over, capsys):
    handed_over(FILES)
    before = len(handed_over.asked)
    assert fetch_lists.main(lambda url, limit: pytest.fail("asked")) == 0
    assert len(handed_over.asked) == before and "Nothing is wanted" in capsys.readouterr().out


def test_lists_that_are_wanted_while_the_patterns_are_fetched_come_in_the_same_start(ready, handed_over, monkeypatch):
    """Windows makes no second start while the first one runs."""
    jobs: list = []
    assert app.pattern_set.begin(by_hand=True)

    def patterns_first(dashboard, run, get):
        assert app._fetch_lists(by_hand=True) == ""                 # Download now, pressed in this moment
        jobs.append(run)
    monkeypatch.setattr(fetch_lists, "bring_patterns", patterns_first)
    assert fetch_lists.main(lambda url, limit: FILES[url]) == 0
    view = state(ready)["lists"]
    assert len(jobs) == 1 and view["running"] is False
    assert [(g["inUse"], g["problem"]) for g in view["groups"]] == [(True, ""), (True, "")]


# ------------------------------------------------------------------ the finding
def hit(remote=OUTSIDE, direction="out", port=443, proc="viewer", ident="drop4", **more):
    return {"direction": direction, "protocol": "tcp", "remote": remote, "port": port, "proc": proc, "list": ident,
            "network": f"{remote}/32", "first": NOON, "last": NOON, "more": 0, **more}


def found(snap, *rows, **more):
    return [e for e in Detector(notify=False).analyse({**snap, "listed": list(rows), **more}) if e["kind"] == "listed"]


@pytest.mark.parametrize("row, severity", [
    (hit(), "warning"), (hit(direction="in", port=8080), "warning"),
    (hit(ALONE, ident="hosts"), "info"), (hit(ALONE, "in", 443, ident="hosts"), "info"),
    (hit(ALONE, "in", 3389, ident="hosts"), "warning"), (hit(ALONE, "in", 22, ident="hosts"), "warning"),
    (hit(ALONE, "in", 2222, proc="sshd", ident="hosts"), "warning")])
def test_how_bad_it_is(snap, row, severity):
    event, = found(snap, row)
    assert event["severity"] == severity and event["source"] == row["remote"]
    assert "Nothing was blocked." in event["detail"] or severity == "info"
    assert lists.GROUPS[lists.SOURCES[row["list"]].group].name in event["detail"]


def test_a_route_of_a_zerotier_network_hides_no_address_on_the_internet(snap):
    snap["zt"] = {"networks": [{"nwid": NWID, "routes": ["20.0.0.0/8", "0.0.0.0/1", "10.77.0.0/16"]}]}
    called = {"id": "address-example", "kind": "address", "severity": "warning", "name": "Example network", "text": "x",
              "direction": "out", "port": 443, "proc": "viewer"}
    behind = "10.77.3.4"                                    # and what is at home there is left out as before
    event, = found(snap, hit(), hit(behind))
    assert event["source"] == OUTSIDE and event["severity"] == "warning"
    snap["patterns"] = {"version": 2, "rows": [{**called, "remote": OUTSIDE}, {**called, "remote": behind}]}
    event, = [e for e in Detector(notify=False).analyse(snap) if e["kind"] == "pattern"]
    assert event["source"] == OUTSIDE and event["severity"] == "warning"


def test_lists_that_are_too_old_are_a_warning_of_their_own(snap, ready, handed_over):
    _, _, clock = ready
    assert handed_over(FILES) == 0 and app._with_news(snap)["listsTooOld"] == []
    clock.now += lists.MAX_AGE - 60
    assert app._with_news(snap)["listsTooOld"] == []
    clock.now += 120
    told = app._with_news(snap)
    assert told["listsTooOld"] == [g.name for g in lists.GROUPS.values()]
    event, = [e for e in Detector(notify=False).analyse(told) if e["kind"] == "listed"]
    assert event["severity"] == "warning" and "Spamhaus DROP" in event["detail"] and "14 days" in event["detail"]
    choose(ready, on=False)                                         # the owner's choice, so nothing to say
    assert app._with_news(snap)["listsTooOld"] == []


def test_the_yes_after_a_month_is_not_answered_with_that_warning(snap, ready, handed_over):
    _, _, clock = ready
    assert handed_over(FILES) == 0
    choose(ready, on=False)
    clock.now += 30 * lists.DAY
    choose(ready, on=True)
    assert app._with_news(snap)["listsTooOld"] == []
    clock.now += lists.NO_WORD - 1
    choose(ready, on=True, at="07:00")                              # another time of the day is no new yes
    clock.now += 1
    assert len(app._with_news(snap)["listsTooOld"]) == 2


def test_lists_that_never_came_are_a_warning_of_their_own(snap, ready, handed_over):
    _, _, clock = ready
    bad = {url: fetch_lists.FetchError("proof") for url in FILES}
    assert handed_over(bad) == 0
    clock.now += lists.NONE_FOR
    event, = [e for e in Detector(notify=False).analyse(app._with_news(snap)) if e["kind"] == "listed"]
    assert event["severity"] == "warning" and "never came" in event["title"] and "3 days" in event["detail"]
    assert "Spamhaus DROP and Emerging Threats" in event["detail"]
    assert handed_over(FILES) == 0
    assert not [e for e in Detector(notify=False).analyse(app._with_news(snap)) if e["kind"] == "listed"]


@pytest.mark.parametrize("what", ["settings", "lists"])
def test_a_file_that_stays_shut_is_a_warning_and_a_moment_is_not(snap, ready, monkeypatch, what):
    choose(ready, on=True)
    monkeypatch.setattr(app, "_start_fetching", lambda: "")
    monkeypatch.setattr(app, "_lists_shut", None)
    held, now = core.SETTINGS if what == "settings" else core.DATA / "lists.json", [1000.0]
    monkeypatch.setattr(app, "time", SimpleNamespace(monotonic=lambda: now[0], time=time.time))
    real, shut = core.read_kept, [True]
    monkeypatch.setattr(core, "read_kept", lambda path, name: (None, False) if shut[0] and path == held
                        else real(path, name))
    if what == "settings":
        app._lists_choice, app._lists_choice_read = None, False     # as at a start in that moment
    app.threat_lists._load()

    def look(seconds):
        now[0] += seconds
        app._keep_lists()
        return [e for e in Detector(notify=False).analyse(app._with_news(snap)) if e["kind"] == "listed"]
    assert look(0) == [] and look(app.LISTS_SHUT - 1) == []
    event, = look(1)
    assert event["severity"] == "warning" and "cannot read" in event["title"] and "is not noticed" in event["detail"]
    assert ("settings" in event["detail"]) is (what == "settings") is not state(ready)["lists"]["known"]
    shut[0] = False
    assert look(30) == [] and state(ready)["lists"]["on"] is True
    shut[0] = True
    assert look(app.LISTS_SHUT) == []                               # read once is enough


def test_without_the_page_what_was_held_is_read_again_and_told_and_nothing_is_fetched(snap, ready, handed_over,
                                                                                      monkeypatch):
    _, _, clock = ready
    assert handed_over(FILES) == 0
    clock.now += 2 * lists.DAY                                      # so it is time for the next download
    started, now, real, shut = [], [1000.0], core.read_kept, [True]
    monkeypatch.setattr(app, "_start_fetching", lambda: started.append(1) or "")
    monkeypatch.setattr(app, "_lists_shut", None)
    monkeypatch.setattr(app, "time", SimpleNamespace(monotonic=lambda: now[0], time=time.time))
    monkeypatch.setattr(core, "read_kept", lambda path, name: (None, False) if shut[0] and path.name == "lists.json"
                        else real(path, name))
    monkeypatch.setattr(app, "threat_lists", lists.Lists(app._lists_chosen, "2.0.1", clock))    # a start just then
    monkeypatch.setattr(app, "hits", lists.Hits(app.threat_lists.find, lambda pid: ("viewer", "program folder"), clock))

    def look(seconds):
        now[0] += seconds
        app._keep_lists(page=False)
        return [e["title"] for e in Detector(notify=False).analyse(app._with_news(snap)) if e["kind"] == "listed"]
    assert look(0) == [] and app.threat_lists.find(OUTSIDE) is None
    [title] = look(app.LISTS_SHUT)
    assert "cannot read" in title
    shut[0] = False
    assert look(30) == [] and app.threat_lists.find(OUTSIDE) and not started
    app._keep_lists()
    assert started == [1]


def news(events):
    return [e["source"] for e in events if e["kind"] == "listed" and e.get("new")]


def with_dns(snap, *addresses, ident="hosts"):
    return {**snap, "lifelines": list(addresses),
            "listedLifelines": [{"remote": a, "list": ident, "network": f"{a}/32"} for a in addresses]}


def test_a_listed_dns_server_is_a_warning_of_its_own(snap):
    many = [hit(f"20.{n}.8.1") for n in range(9)]
    calls = hit(ALONE, port=53, proc="svchost", ident="hosts")
    for rows in ([], [calls], [*many, calls]):                      # also when nothing was seen to call it
        event, = [e for e in found(with_dns(snap, ALONE), *rows) if e["source"] == ALONE]
        assert event["severity"] == "warning" and "check the DNS setting" in event["detail"] and event["new"]
        assert event["meta"]["lifeline"] is True and "Nothing was blocked." in event["detail"]
    # an AI is told of a setting, not of a connection that nobody saw, and not of the address
    row, called = (redact.finding(e, redact.Redactor()) for e in (event, found(snap, hit())[0]))
    assert row["is_this_pcs_router_or_dns_server"] is True and not {"direction", "port", "process"} & set(row)
    assert (called["direction"], called["port"]) == ("out", 443) and ALONE not in json.dumps(row)
    core.save_allowlist({**core.load_allowlist(), "ips": [ALONE]})
    assert found(with_dns(snap, ALONE), calls) == []                # the owner trusts it


def test_a_dns_server_that_was_put_right_is_not_told_once_more(snap, monkeypatch):
    clock = [NOON]
    monkeypatch.setattr(threat.time, "time", lambda: clock[0])
    detector, calls = Detector(notify=False), {"listed": [hit(ALONE, port=53, proc="svchost")]}
    told = []
    for minute in range(60):
        wrong = minute < 30 and minute % 15 != 14                   # now and then it cannot be read
        told += news(detector.analyse({**(with_dns(snap, ALONE) if wrong else snap), **calls}))
        clock[0] += 60
    assert told == [ALONE]
    assert ALONE in {e["source"] for e in detector.analyse({**snap, **calls})}      # and still on the page


def test_the_dns_server_is_looked_up_without_waiting_for_a_program(ready, handed_over, snap):
    handed_over(FILES)
    app._on_snapshot(dict(snap, lifelines=["192.168.50.1", ALONE, "::ffff:" + ALONE, "nonsense"]))
    shown = [e for e in state(ready)["events"] if e["kind"] == "listed"]
    assert [(e["source"], e["severity"]) for e in shown] == [(ALONE, "warning")] and app.hits.recent() == []
    choose(ready, on=False)
    app._on_snapshot(dict(snap, lifelines=[ALONE]))
    assert not [e for e in state(ready)["events"] if e["kind"] == "listed"]


def test_addresses_the_owner_trusts_and_own_networks_are_left_out(snap):
    core.save_allowlist({**core.load_allowlist(), "ips": [OUTSIDE]})
    near = dict(snap, localNets=["20.6.0.0/16"])
    assert found(near, hit(), hit("20.6.1.1"), hit(PEER), hit("nonsense")) == []
    assert [e["source"] for e in found(near, hit("20.7.8.1"))] == ["20.7.8.1"]
    # whoever gives this PC its address must not be able to call half the internet its own network
    wide = dict(snap, localNets=["20.6.0.0/15", "2001:db8::5/47", "10.10.10.201/1"])
    six = "2001:db8::9"
    assert [e["source"] for e in found(wide, hit("20.6.1.1"), hit(six))] == ["20.6.1.1", six]
    assert found(dict(snap, localNets=["2001:db8::5/48"]), hit(six)) == []


def test_many_of_one_program_are_one_finding(snap):
    three = [hit(f"20.{n}.8.1") for n in range(3)]
    assert len(found(snap, *three)) == 3
    event, = found(snap, *three, hit("20.3.8.1"))
    assert event["title"] == "viewer and 4 addresses on a threat list" and event["source"] is None
    assert event["meta"]["addresses"] == 4 and "file-sharing program" in event["detail"]
    event, = found(snap, *[hit(f"20.{n}.8.1", more=7) for n in range(20)])
    assert event["title"] == "viewer and 20 or more addresses on a threat list"
    assert "15 or more others" in event["detail"]
    assert len(found(snap, *three, hit("20.3.8.1", proc="other"), hit("20.3.8.1", "in"))) == 5


@pytest.fixture
def told(snap, monkeypatch):
    """What is news in the checks of the next minutes, with these connections."""
    clock, detector = [NOON], Detector(notify=False)
    monkeypatch.setattr(threat.time, "time", lambda: clock[0])

    def told(rows, minutes=30):
        out = []
        for _ in range(minutes):
            out += news(detector.analyse({**snap, "listed": rows if isinstance(rows, list) else rows()}))
            clock[0] += 60
        return out
    return told


def test_what_is_told_together_is_no_news_when_it_stands_alone_again(told):
    rows = [hit(f"20.{n}.8.1") for n in range(4)]
    assert told(rows) == [None]
    assert told(rows[1:], 5) == [] and told(rows, 5) == []          # one is a day old and gone; it comes again
    assert told([*rows[1:3], hit("20.9.8.1")]) == ["20.9.8.1"]
    assert told(rows, 24 * 60) == [None]                            # two that were gone are back: once


def test_a_few_more_are_told_within_the_hour_and_many_within_minutes(told):
    first = [hit(f"20.{n}.8.1") for n in range(4)]
    assert told(first, 20) == [None]
    few = [*first, *[hit(f"20.{n}.8.1") for n in range(100, 103)]]
    assert told(few, 39) == [] and told(few, 5) == [None] and told(few, 24 * 60) == []
    many = [*few, *[hit(f"20.{n}.8.1") for n in range(110, 114)]]
    assert told(many, 1) == [None] and told(many, 24 * 60) == []


def test_one_that_waited_for_the_others_is_told_when_they_are_gone(told):
    rows = [hit(f"20.{n}.8.1") for n in range(4)]
    assert told(rows, 5) == [None] and told([*rows, hit("20.9.8.1")], 5) == []
    assert told([rows[0], hit("20.9.8.1")]) == ["20.9.8.1"]         # the day of the other three is over


def test_a_file_sharing_program_does_not_wear_the_owner_out(snap, monkeypatch):
    """New listed addresses all day, for days: all in the history, and a notification now and then."""
    clock, toasts = Clock(), []
    monkeypatch.setattr(threat.time, "time", clock)
    monkeypatch.setattr(threat, "_toast_async", lambda title, text: toasts.append(clock.now))
    whole = lists.Hits(lambda address: ("drop4", f"{address}/32"), lambda pid: ("share", "program folder"), clock)
    detector, days = Detector(notify=True), 4
    history = 0
    for n in range(days * 24 * 6):                                  # one every ten minutes
        whole.add("tcp", "out", 1, 50000, f"20.{n // 250}.{n % 250}.1", 443)
        history += len(news(detector.analyse({**snap, "listed": whole.recent()})))
        clock.now += 600
    by_day = [sum(1 for t in toasts if day <= (t - NOON) / 86400 < day + 1) for day in range(days)]
    assert by_day[0] == 5 and all(count <= 2 for count in by_day[1:]) and history > 20
    # a program that nobody was told of yet still notifies at once, and so does a first one from the worse list
    before = len(toasts)
    detector.analyse({**snap, "listed": [*whole.recent(), hit("40.1.1.1", proc="other")]})
    assert len(toasts) == before + 1


def test_a_few_more_go_to_the_history_without_a_notification(snap, monkeypatch):
    clock, toasts = Clock(), []
    monkeypatch.setattr(threat.time, "time", clock)
    monkeypatch.setattr(threat, "_toast_async", lambda title, text: toasts.append(title))
    detector, rows = Detector(notify=True), [hit(f"20.{n}.8.1") for n in range(4)]
    detector.analyse({**snap, "listed": rows})
    clock.now += 3700
    more = detector.analyse({**snap, "listed": [*rows, hit("20.9.8.1")]})
    assert news(more) == [None] and len(toasts) == 1
    assert [e["title"] for e in core.read_events() if e["kind"] == "listed"] == [
        f"viewer and {n} addresses on a threat list" for n in (5, 4)]
    clock.now += 3700
    detector.analyse({**snap, "listed": [*rows, *[hit(f"20.{n}.8.1") for n in range(50, 54)]]})
    assert len(toasts) == 2                                         # but many do


def test_the_worse_list_is_heard_whatever_was_told_before(snap, monkeypatch):
    clock, toasts = Clock(), []
    monkeypatch.setattr(threat.time, "time", clock)
    monkeypatch.setattr(threat, "_toast_async", lambda title, text: toasts.append(title))
    detector, notes = Detector(notify=True), [hit(f"30.0.7.{n}", ident="hosts") for n in range(1, 6)]
    detector.analyse({**snap, "listed": notes})
    assert toasts == []                                             # a note
    detector.analyse({**snap, "listed": [*notes, hit()]})
    assert len(toasts) == 1 and "6 addresses on a threat list" in toasts[0]


def test_the_worse_list_is_heard_again_when_the_first_one_is_long_gone(snap, monkeypatch):
    """A browser meets machines of the second list every day, and one of the worse list now and then."""
    clock, toasts = Clock(), []
    monkeypatch.setattr(threat.time, "time", clock)
    monkeypatch.setattr(threat, "_toast_async", lambda title, text: toasts.append(text))
    detector, notes = Detector(notify=True), [hit(f"30.0.7.{n}", ident="hosts") for n in range(1, 9)]
    for day in range(3):
        for rows in (notes, [*notes, hit(f"20.{day}.8.1")]):
            for _ in range(6):
                detector.analyse({**snap, "listed": rows})
                clock.now += 300
        assert len(toasts) == day + 1 and f"to 20.{day}.8.1, 30.0.7.1," in toasts[-1]
    # and what is written down without a notification names what is new
    detector.analyse({**snap, "listed": [*notes, hit("20.2.8.1"), hit("20.77.8.1")]})
    clock.now += 3700
    detector.analyse({**snap, "listed": [*notes, hit("20.2.8.1"), hit("20.77.8.1")]})
    assert len(toasts) == 3 and "to 20.77.8.1, 20.2.8.1, 30.0.7.1," in core.read_events()[0]["detail"]


def test_a_known_scanner_that_gets_in_at_remote_desktop_is_heard_once(snap, monkeypatch):
    clock, toasts = Clock(), []
    monkeypatch.setattr(threat.time, "time", clock)
    monkeypatch.setattr(threat, "_toast_async", lambda title, text: toasts.append(title))
    detector, lines = Detector(notify=True), 0
    notes = [hit(f"30.0.7.{n}", "in", 443, "svchost", "hosts") for n in range(1, 6)]
    for check in range(200):                                        # its port here is the one it came to last
        rows = [hit("30.0.7.9", "in", 3389 if check % 2 else 443, "svchost", "hosts"), *notes]
        lines += len(news(detector.analyse({**snap, "listed": rows})))
        clock.now += 60
        assert len(toasts) == (1 if check else 0)
    assert lines == 2                                               # the notes, and that it got in


def test_a_second_known_scanner_that_gets_in_is_written_down(snap, monkeypatch):
    clock, toasts = Clock(), []
    monkeypatch.setattr(threat.time, "time", clock)
    monkeypatch.setattr(threat, "_toast_async", lambda title, text: toasts.append(title))
    detector, lines = Detector(notify=True), []

    def an_hour(*got_in):
        rows = [hit(f"30.0.7.{n}", "in", 3389 if n in got_in else 443, "svchost", "hosts") for n in range(1, 7)]
        before = len(lines)
        for _ in range(65):
            if news(detector.analyse({**snap, "listed": rows})):
                lines.append(core.read_events()[0]["detail"])
            clock.now += 60
        return len(lines) - before

    assert an_hour() == 1 and toasts == []                          # six notes
    assert an_hour(1) == 1 and len(toasts) == 1 and lines[-1].startswith("30.0.7.1, ")
    assert an_hour(1, 2) == 1 and lines[-1].startswith("30.0.7.2, 30.0.7.1, ")
    assert an_hour(1, 2) == an_hour(1) == an_hour(1, 2) == 0 and len(toasts) == 1


def test_one_after_the_other_does_not_stay_untold(told):
    rows = [hit(f"20.{n}.8.1") for n in range(4)]
    told(rows, 60)

    def one_more():
        if len(rows) < 20:                                          # as many as are kept
            rows.append(hit(f"20.{len(rows)}.8.1"))
        return rows
    # sixteen in as many minutes: not each of them, but every ten minutes at most, and the rest in an hour
    assert told(one_more, 180) == [None] * 3


def test_a_time_of_yesterday_is_not_taken_for_one_of_today(snap, monkeypatch):
    noon = threat.time.mktime((2026, 6, 15, 12, 0, 0, 0, 0, -1))
    monkeypatch.setattr(threat.time, "time", lambda: noon)
    clock = threat.time.localtime
    monkeypatch.setattr(threat.time, "localtime", lambda moment=None: clock(noon if moment is None else moment))
    late, = found(snap, hit(last=noon - 20 * 3600))
    early, = found(snap, hit(last=noon - 3600))
    assert "last at 16:00 yesterday." in late["detail"] and "last at 11:00." in early["detail"]


def test_a_port_that_another_program_has_on_this_pc_alone_does_not_turn_it_round(ready, handed_over, snap):
    handed_over(FILES)
    rows = [{"state": "Listen", "local": "127.0.0.1", "lport": 50123, "remote": "0.0.0.0", "rport": 0, "pid": 4},
            {"state": "Established", "local": "192.168.50.20", "lport": 50123, "remote": OUTSIDE, "rport": 443,
             "pid": 7}]
    app._on_snapshot(dict(snap, tcp=rows))
    assert [r["direction"] for r in app.hits.recent()] == ["out"]
    app._on_snapshot(dict(snap, tcp=[dict(rows[0], local="0.0.0.0"), rows[1]]))
    assert {r["direction"] for r in app.hits.recent()} == {"out", "in"}


def test_what_was_found_between_two_checks_stays_when_the_next_check_of_it_fails(snap, monkeypatch):
    detector = Detector(notify=False)
    before = detector.listed({**snap, "listed": [hit()]}, [])
    assert [e["source"] for e in before] == [OUTSIDE]

    def failing(*_):
        raise ValueError("odd")
    monkeypatch.setattr(detector, "_on_a_list", failing)
    kinds = [e["kind"] for e in detector.analyse({**snap, "listed": [hit()]})]
    assert "listed" in kinds and "part-blind" in kinds


def test_it_is_told_at_once_once_and_gone_when_switched_off(ready, handed_over, snap, monkeypatch):
    told = []
    handed_over(FILES)
    monkeypatch.setattr(app.threat, "_toast_async", lambda title, text: told.append(title))
    app._on_snapshot(dict(snap))
    app._heard("tcp", "out", 7, "192.168.50.20", 50000, OUTSIDE, 443)
    assert app.hits.news.is_set()
    app._on_listed()
    app._on_snapshot(dict(snap))
    app._on_listed()
    assert len(told) == 1 and told[0].endswith("viewer contacted an address on a threat list")
    shown = [e for e in state(ready)["events"] if e["kind"] == "listed"]
    assert [e["source"] for e in shown] == [OUTSIDE] and app.responder.next_case() is None
    choose(ready, on=False)
    assert not [e for e in state(ready)["events"] if e["kind"] == "listed"]


def test_so_many_that_they_would_fill_the_history_are_counted(snap):
    detector = Detector(notify=False)
    rows = [hit(proc=f"program-{n}") for n in range(detector.FLOOD_LIMIT + 25)]
    detector.analyse({**snap, "listed": rows})
    kinds = [e["kind"] for e in core.read_events(500)]
    assert kinds.count("listed") == detector.FLOOD_LIMIT and "summary" in kinds
