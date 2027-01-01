"""How long it rests after a check: what may be chosen, that it counts at once,
that two checks never overlap, and that nothing else is counted in checks.

No test here waits: the pauses are taken from a clock that the test moves on.
"""
import copy
import json
from itertools import pairwise
from types import SimpleNamespace

import pytest
from test_not_seeing import blind
from test_when_refused import refuse

import sentinel_app
import sessions_app
from ztmon import core, threat, web


@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(t=5000.0)
    monkeypatch.setattr(core.time, "monotonic", lambda: now.t)
    return now


# --------------------------------------------------------------- what may be chosen
@pytest.mark.parametrize("seconds", [5, 10, 20, 60])
def test_a_choice_is_kept_and_both_programs_follow_it(sentinel, seconds):
    client, headers = sentinel
    got = client.post("/api/check-after", json={"seconds": seconds}, headers=headers)
    assert got.status_code == 200 and got.get_json() == {"ok": True, "checkAfter": seconds}
    assert json.loads(core.SETTINGS.read_text(encoding="utf-8"))["checkAfter"] == seconds       # after a restart too
    assert sentinel_app.poller.every() == seconds and sessions_app.poller.every() == max(seconds, 20)
    said = client.get("/api/state", headers=headers).get_json()["checkAfter"]
    assert (said["seconds"], said["choices"], said["fixed"]) == (seconds, [5, 10, 20, 60], False)


@pytest.mark.parametrize("seconds", [0, 1, 4, 6, 19, 61, 3600, -5, 5.0, True, "5", None, [5], {}])
def test_nothing_else_is_accepted(sentinel, seconds):
    client, headers = sentinel
    got = client.post("/api/check-after", json={"seconds": seconds}, headers=headers)
    assert got.status_code == 400 and "one of 5, 10, 20, 60" in got.get_json()["error"]
    assert not core.SETTINGS.exists() and sentinel_app.poller.every() == 20


@pytest.mark.parametrize("text", [None, "", "{", "[]", "{}", '{"checkAfter": 1}', '{"checkAfter": "5"}',
                                  '{"checkAfter": 5.0}', '{"checkAfter": true}', '{"checkAfter": null}'])
def test_a_damaged_choice_is_twenty_seconds(text):
    if text is not None:
        core.SETTINGS.write_text(text, encoding="utf-8")
    assert core.check_after() == 20 and sentinel_app.poller.every() == 20


def test_a_choice_that_cannot_be_kept_is_not_claimed(sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(core, "_atomic_write", refuse)
    got = client.post("/api/check-after", json={"seconds": 5}, headers=headers)
    assert got.status_code == 500 and "could not be saved" in got.get_json()["error"]
    assert sentinel_app.poller.every() == 20


def test_settings_that_cannot_be_read_just_now_are_not_written_over(sentinel, monkeypatch):
    """What else is in there, such as a hidden sign-in, would be lost."""
    client, headers = sentinel
    core.change_settings(lambda data: data.update(notify=False, hidden={"k": {"mark": 1, "rank": 1}}))
    before, real = core.SETTINGS.read_text(encoding="utf-8"), core.Path.read_text
    with monkeypatch.context() as held:
        held.setattr(core.time, "sleep", lambda seconds: None)
        held.setattr(core.Path, "read_text",
                     lambda path, **how: refuse() if path == core.SETTINGS else real(path, **how))
        got = client.post("/api/check-after", json={"seconds": 5}, headers=headers)
        assert got.status_code == 500 and "held by another program" in got.get_json()["error"]
    assert core.SETTINGS.read_text(encoding="utf-8") == before


def test_a_file_that_is_held_just_after_it_was_read_costs_no_choice(monkeypatch):
    """Also what a change is judged by has to be what the owner chose."""
    core.change_settings(lambda data: data.update(checkAfter=5, lists={"on": True, "at": "07:30"}))
    real, reads, seen = core.Path.read_text, [], []

    def once(path, **how):
        if path == core.SETTINGS:
            reads.append(path)
            if len(reads) > 1:
                raise PermissionError(13, "in use by another program")
        return real(path, **how)

    def change(data):
        seen.append(dict(data))
        data.update(notify=True)
    with monkeypatch.context() as held:
        held.setattr(core.Path, "read_text", once)
        core.change_settings(change)
    now = core.load_settings()
    assert seen == [now] and now["checkAfter"] == 5 and now["lists"] == {"on": True, "at": "07:30"}


def test_a_pause_given_at_the_start_is_not_changed_from_the_page(sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.poller, "interval", 5.0)
    assert client.get("/api/state", headers=headers).get_json()["checkAfter"]["fixed"] is True
    assert client.post("/api/check-after", json={"seconds": 60}, headers=headers).status_code == 409
    assert sentinel_app.poller.every() == 5


def test_the_ai_helper_cannot_make_it_look_less_often():
    assert ("POST", "/api/check-after") not in web.HELPER_ROUTES


# ------------------------------------------------------------------ the pause itself
class Line:
    """Runs the poller's own loop here, and writes down what happens when."""

    def __init__(self, monkeypatch, clock, takes, interval):
        self.clock, self.takes, self.said, self.passes = clock, takes, [], 0
        self.poller = core.Poller(interval=interval, firewall_rules_seconds=0)
        self.poller._stop = self
        monkeypatch.setattr(core, "run_collector", self.collect)

    def collect(self, **kwargs):
        self.said.append(("begin", self.clock.t))
        self.clock.t += self.takes
        self.said.append(("end", self.clock.t))
        return {"ok": True, "errors": {}}

    def is_set(self):
        return len(self.said) >= 2 * self.passes

    def wait(self, seconds):
        assert seconds > 0
        self.clock.t += seconds

    def run(self, passes):
        self.said, self.passes = [], passes
        self.poller._loop()
        return self.said


@pytest.mark.parametrize("takes", [0.5, 17, 200])
@pytest.mark.parametrize("pause", [5, 10, 20, 60])
def test_two_checks_never_overlap_and_there_is_a_rest_after_each(monkeypatch, clock, pause, takes):
    said = Line(monkeypatch, clock, takes, pause).run(4)
    assert [what for what, _ in said] == ["begin", "end"] * 4
    ends, begins = [t for what, t in said if what == "end"], [t for what, t in said if what == "begin"]
    assert [b - a for a, b in zip(ends, begins[1:], strict=False)] == [pause] * 3


def test_a_shorter_pause_counts_during_the_one_that_is_running(monkeypatch, clock):
    chosen = [60]
    line = Line(monkeypatch, clock, 1, lambda: chosen[0])
    wait = line.wait

    def and_then_the_owner_changes_it(seconds):
        wait(seconds)
        if clock.t >= line.said[1][1] + 6:
            chosen[0] = 5
    line.wait = and_then_the_owner_changes_it
    said = line.run(3)
    rests = [said[i + 1][1] - said[i][1] for i in (1, 3)]
    assert rests == [6, 5]                                  # not the full minute


def test_a_pause_that_cannot_be_read_does_not_end_the_watch(monkeypatch, clock):
    def short_of_memory():
        raise MemoryError
    said = Line(monkeypatch, clock, 1, short_of_memory).run(3)
    assert [what for what, _ in said] == ["begin", "end"] * 3
    assert [said[i + 1][1] - said[i][1] for i in (1, 3)] == [core.CHECK_AFTER_USUAL] * 2


def test_what_is_shown_is_what_this_pc_reaches(monkeypatch, clock):
    chosen = [5]
    line = Line(monkeypatch, clock, 17, lambda: chosen[0])
    assert line.poller.reached() == {"passSeconds": None, "everySeconds": None}
    monkeypatch.setattr(core.time, "time", lambda: clock.t)
    line.run(4)
    assert line.poller.reached() == {"passSeconds": 17.0, "everySeconds": 22}       # 5 seconds cannot mean every 5
    chosen[0] = 60
    assert line.poller.reached() == {"passSeconds": 17.0, "everySeconds": None}     # not measured yet
    line.run(3)
    assert line.poller.reached()["everySeconds"] == 77


def test_one_slow_check_does_not_change_what_is_shown(monkeypatch, clock):
    line = Line(monkeypatch, clock, 10, 20)
    monkeypatch.setattr(core.time, "time", lambda: clock.t)
    real = line.collect

    def collect(**kwargs):
        line.takes = 90 if len(line.said) == 4 else 10
        return real(**kwargs)
    monkeypatch.setattr(core, "run_collector", collect)
    line.run(5)
    assert line.poller.reached() == {"passSeconds": 10.0, "everySeconds": 30}


# -------------------------------------------------- what used to be counted in checks
@pytest.mark.parametrize("pause", [5, 60])
def test_the_rules_are_read_every_half_hour_whatever_the_pause(monkeypatch, clock, pause):
    asked = []

    def collect(include_firewall_rules, **kwargs):
        if include_firewall_rules:
            asked.append(clock.t)
        return {"ok": True, "errors": {}, "firewallRulesScanned": include_firewall_rules}
    monkeypatch.setattr(core, "run_collector", collect)
    poller = core.Poller(interval=pause, firewall_rules_seconds=1800)
    for _ in range(4 * 3600 // pause):
        poller._pass()
        clock.t += pause
    assert len(asked) == 8 and all(1800 <= b - a < 1800 + pause for a, b in pairwise(asked))


def failing(monkeypatch, clock, pause, passes):
    told = []
    monkeypatch.setattr(core, "run_collector", lambda **_: {"ok": False, "fatal": "x", "errors": {}})
    poller = core.Poller(interval=pause, firewall_rules_seconds=0, on_health=lambda what, info: told.append(clock.t))
    began = clock.t
    for _ in range(passes):
        poller._pass()
        clock.t += pause
    return [t - began for t in told]


def test_three_failed_checks_in_a_few_seconds_are_no_alarm_yet(monkeypatch, clock):
    assert failing(monkeypatch, clock, 5, 20) == [35]                   # not after 10 seconds
    assert failing(monkeypatch, clock, 20, 20) == [40]                  # the third, as before
    assert failing(monkeypatch, clock, 60, 20) == [120]


def test_one_sense_that_fails_for_a_few_seconds_is_no_alarm_yet(clock, snap):
    det, seen = threat.Detector(notify=False), []
    det.analyse(copy.deepcopy(snap))
    began = clock.t
    for _ in range(12):
        events = det.analyse(blind(copy.deepcopy(snap), tcp="x"))
        if any(e["kind"] == "part-blind" for e in events):
            seen.append(clock.t - began)
        clock.t += 5
    assert seen[0] == 35 and len(seen) == 5                             # and then it stays


def test_a_port_is_remembered_for_five_minutes_not_for_a_number_of_checks(clock, snap):
    det = threat.Detector(notify=False)
    det.analyse({**copy.deepcopy(snap), "tcp": [{"state": "Listen", "local": "0.0.0.0", "lport": 8080, "proc": "x"}]})
    for _ in range(59):
        clock.t += 5
        det.analyse({**copy.deepcopy(snap), "tcp": []})
    assert ("0.0.0.0", 8080) in det._listened
    clock.t += 10
    det.analyse({**copy.deepcopy(snap), "tcp": []})
    assert not det._listened


# ------------------------------------------------------------------ the second page
def test_the_sessions_page_is_quick_only_while_it_is_open(monkeypatch, clock):
    def looks():                    # not with a client: after its first request the app takes no key check any more
        with sessions_app.app.test_request_context("/api/sessions"):
            sessions_app.api_sessions()
    monkeypatch.setattr(sessions_app, "_asked_at", float("-inf"))
    core.change_settings(lambda data: data.update(checkAfter=5))
    assert sessions_app.poller.every() == 20                            # nobody looks
    looks()
    assert sessions_app.poller.every() == 5
    clock.t += 61
    assert sessions_app.poller.every() == 20
    core.change_settings(lambda data: data.update(checkAfter=60))
    looks()
    assert sessions_app.poller.every() == 60
