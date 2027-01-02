"""Poller resilience around slow and failed collector passes.

The regression this guards took both dashboards down: an audit pass is slow,
and the poller used to retry it on every pass until it had succeeded once. A
single timeout meant the flag never got set, so every pass stayed an audit
pass, every one timed out, and the dashboard served nothing at all - a
permanent failure from one slow minute.
"""
import threading
import time

import pytest

from ztmon import core
from ztmon.threat import Detector

GOOD = {"ok": True, "ts": "T1", "host": "PC", "firewallAllowPorts": [{"port": 1}],
        "firewallWideAllows": [{"rule": "r"}], "firewallRulesScanned": True}


def run_poller(monkeypatch, fake, **kwargs):
    monkeypatch.setattr(core, "run_collector", fake)
    poller = core.Poller(interval=1.0, firewall_rules_seconds=3600, **kwargs)
    monkeypatch.setattr(poller._stop, "wait", lambda _t: time.sleep(0.01))
    poller.start()
    give_up = time.monotonic() + 20
    while poller._poll_count < 8 and time.monotonic() < give_up:        # a number of passes, not a time
        time.sleep(0.01)
    poller.stop()
    time.sleep(0.1)
    return poller


def test_failed_passes_keep_the_last_good_snapshot(monkeypatch):
    calls = []

    def fake(lookback_minutes=0, include_firewall_rules=False, **_kw):
        calls.append(include_firewall_rules)
        if len(calls) in (2, 3):
            return {"ok": False, "fatal": "collector timed out after 90s", "errors": {}}
        return dict(GOOD)

    poller = run_poller(monkeypatch, fake)
    snap = poller.snapshot
    assert len(calls) > 6
    assert sum(1 for c in calls if c) < len(calls) / 2, "audits must be spaced out"
    assert snap["ok"] is True
    assert snap["firewallWideAllows"] == [{"rule": "r"}], "audit result is carried forward"


def test_a_crashing_pass_does_not_kill_the_loop(monkeypatch):
    calls = []

    def fake(**_kw):
        calls.append(1)
        if len(calls) % 2:
            raise RuntimeError("boom")
        return dict(GOOD)

    poller = run_poller(monkeypatch, fake)
    assert len(calls) > 6, "the loop must survive an exception"
    assert poller.snapshot["ok"] is True


def test_a_crashing_detector_is_reported_not_fatal(monkeypatch):
    def explode(_snap):
        raise ValueError("detector bug")

    poller = run_poller(monkeypatch, lambda **_kw: dict(GOOD), on_snapshot=explode)
    assert "detector" in poller.snapshot["errors"]


def test_start_is_idempotent_and_stop_ends_the_thread(monkeypatch):
    monkeypatch.setattr(core, "run_collector", lambda **_kw: dict(GOOD))
    poller = core.Poller(firewall_rules_seconds=0)
    monkeypatch.setattr(poller._stop, "wait", lambda _t: time.sleep(0.01))
    assert poller.snapshot["ok"] is False and "starting" in poller.snapshot["fatal"]
    poller.start()
    first = poller._thread
    poller.start()                                           # a second start does nothing
    assert poller._thread is first
    give_up = time.monotonic() + 20
    while not poller.snapshot["pollCount"] and time.monotonic() < give_up:
        time.sleep(0.01)
    poller.stop()
    first.join(timeout=20)
    assert not first.is_alive() and poller.snapshot["pollCount"] > 0


def test_firewall_audit_can_be_switched_off(monkeypatch):
    asked = []

    def fake(include_firewall_rules=False, **_kw):
        asked.append(include_firewall_rules)
        return {"ok": True}

    monkeypatch.setattr(core, "run_collector", fake)
    poller = core.Poller(firewall_rules_seconds=0)
    for _ in range(4):
        poller._pass()
    assert asked == [False] * 4 and "firewallRulesScanned" not in poller.snapshot


def test_a_check_that_ran_out_of_time_gets_longer_until_one_is_quick_again(monkeypatch):
    took, asked = iter([0, 70, 70, 10, 10]), []
    now = [1000.0]

    def fake(timeout=None, **_kw):
        asked.append(timeout)
        now[0] += next(took)
        return {"ok": len(asked) > 1, "slow": len(asked) == 1, "errors": {}}

    monkeypatch.setattr(core, "run_collector", fake)
    monkeypatch.setattr(core.time, "time", lambda: now[0])
    poller = core.Poller(firewall_rules_seconds=0)
    for _ in range(5):
        poller._pass()
    assert asked == [None, 180, 180, 180, None]
    assert max(asked[1:4]) + poller.WATCH_EVERY < poller.STUCK_AFTER          # patient, but not called stuck
    poller._patient = True
    poller.firewall_rules_seconds = 1800
    took = iter([1])
    poller._pass()
    assert asked[-1] is None                                                  # reading the rules has more anyway


def test_first_snapshot_failure_is_served_as_is(monkeypatch):
    monkeypatch.setattr(core, "run_collector",
                        lambda **_kw: {"ok": False, "fatal": "no powershell", "errors": {}})
    poller = core.Poller(firewall_rules_seconds=0)
    poller._pass()
    snap = poller.snapshot
    assert snap["ok"] is False and snap["fatal"] == "no powershell" and not snap.get("stale")
    assert isinstance(snap["pollDurationMs"], int) and snap["pollCount"] == 1


def test_rules_are_read_again_on_the_next_pass_when_asked(monkeypatch):
    asked = []

    def collect(**kwargs):
        asked.append(kwargs["include_firewall_rules"])
        return {"ok": True, "errors": {}, "firewallRulesScanned": kwargs["include_firewall_rules"]}
    monkeypatch.setattr(core, "run_collector", collect)
    poller = core.Poller(firewall_rules_seconds=3600)
    for _ in range(3):
        poller._pass()
    poller.rescan_rules()
    for _ in range(3):
        poller._pass()
    assert asked == [True, False, False, True, False, False]


def blocks_after(times, now, value=1.0):
    """A pause that is read from a file: after so many reads another program holds that file, and the reader waits.
    `now` is called just before."""
    held, reads = threading.Event(), []

    def pause():
        reads.append(1)
        if len(reads) > times:
            now()
            held.wait(120)
        return value
    return pause, held


@pytest.mark.parametrize("reads, good, said", [
    (0, True, "late"), (1, True, "late"),               # before the first pass, and in the pause after one
    (1, False, "has not come back")])                   # and while a pass that failed is being counted
def test_a_settings_file_that_does_not_answer_is_told_like_a_pass_that_does_not_end(monkeypatch, reads, good, said):
    # stuck counts from there on only: what came before may take its time
    pause, held = blocks_after(reads, lambda: setattr(poller, "STUCK_AFTER", 0.3))
    told = []
    monkeypatch.setattr(core, "run_collector", lambda **_kw: dict(GOOD) if good else {"ok": False, "fatal": "x"})
    monkeypatch.setattr(core.Poller, "WATCH_EVERY", 0.05)
    poller = core.Poller(interval=pause, on_health=lambda change, info: told.append((change, info)))
    poller.start()
    try:
        give_up = time.monotonic() + 30
        while not told and time.monotonic() < give_up:
            time.sleep(0.02)
        time.sleep(0.5)                                 # once, however long it lasts
        assert [change for change, _ in told] == ["blind"] and said in told[0][1]["reason"]
        state = poller.snapshot
        assert state["blind"] and state["stale"] and said in state["staleReason"]
        said_so = Detector(notify=False).health(*told[0])
        assert "The checks have stopped" in said_so["detail"] and "0 collector" not in said_so["detail"]
    finally:
        poller.stop()
        held.set()


def test_a_long_pause_alone_is_not_called_stuck(monkeypatch):
    """The watch counts its own wake-ups, so this needs no clock."""
    poller, told = core.Poller(interval=60.0), []
    monkeypatch.setattr(poller, "_stuck", lambda running, seconds: told.append((running, seconds)))
    poller._begun_with, poller._running = 60.0, 2
    wakes = []

    def wait(seconds):
        wakes.append(seconds)
        return len(wakes) > 1 + (360 + 60) / poller.WATCH_EVERY
    monkeypatch.setattr(poller._stop, "wait", wait)
    poller._watch()
    assert told == [(2, 360)] and len(told) < len(wakes) - 27           # only the last of them


def test_that_the_checks_go_on_again_counts_no_failed_ones():
    back = Detector(notify=False).health("recovered", {"failedPasses": 0, "blindSeconds": 400})
    assert "The checks go on again" in back["detail"] and "about 7 min" in back["detail"]
