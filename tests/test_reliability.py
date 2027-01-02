"""Faults that show only over time: false alarms, silence and growth.

Each test shows a fault that an audit found, as somebody would have met it.
"""
import copy
import threading
import time

import pytest

import sentinel_app
import sessions_app
from conftest import LAN_IP, PEER, ZT_IP
from ztmon import core, novelty, threat
from ztmon.threat import Detector

NEIGHBOUR = "192.168.50.77"
DAY = 86400.0


class Clock:
    now = 1_800_000_000.0

    def stamp(self, at):
        return time.strftime("%Y-%m-%dT%H:%M:%S.0000000+00:00", time.gmtime(at))


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(time, "time", lambda: c.now)
    return c


# ------------------------------------------------------------------ false alarms
def _coming_back(clock, snap, failures, days):
    """Whether "keeps coming back" is shown, with the log read 24 hours back on every pass."""
    detector, began, found = Detector(notify=False), clock.now, []
    while clock.now < began + days * DAY:
        snap["failedLogons"] = [
            {"srcIp": NEIGHBOUR, "logonType": "3", "user": "alex", "id": n, "time": clock.stamp(began + at * DAY)}
            for n, at in enumerate(failures) if 0 <= clock.now - began - at * DAY < DAY]
        found += [e for e in detector.analyse(copy.deepcopy(snap)) if e["meta"].get("problem") == "returns"]
        clock.now += 3600
    return bool(found)


def test_failures_on_three_different_days_are_still_pointed_out(clock, snap):
    assert _coming_back(clock, snap, [0.5, 3.5, 6.5], 8)


def _neighbour_on(snap, port):
    snap["netAdapters"] = [{"name": "Ethernet", "description": "Intel", "status": "Up", "ips": [LAN_IP], "ifIndex": 5}]
    snap["tcp"] = [{"local": "0.0.0.0", "lport": port, "remote": "0.0.0.0", "rport": 0, "state": "Listen",
                    "pid": 9, "proc": "svchost"},
                   {"local": LAN_IP, "lport": port, "remote": NEIGHBOUR, "rport": 50123, "state": "Established",
                    "pid": 9, "proc": "svchost"}]
    return copy.deepcopy(snap)


def test_another_temporary_port_is_not_a_new_port(clock, snap):
    detector = Detector(notify=False)
    detector.analyse(_neighbour_on(snap, 49670))
    clock.now += novelty.LEARN_SECONDS + 1
    assert [e["title"] for e in detector.analyse(_neighbour_on(snap, 49702)) if e["kind"] == "unusual"] == []


def test_another_programs_temporary_port_is_still_pointed_out(clock, snap):
    detector = Detector(notify=False)
    detector.analyse(_neighbour_on(snap, 49670))
    snap["tcp"] = []
    clock.now += novelty.LEARN_SECONDS + 1
    other = _neighbour_on(snap, 49702)
    for row in other["tcp"]:
        row["proc"] = "python"
    found = [e["meta"]["problem"] for e in detector.analyse(other) if e["kind"] == "unusual"]
    assert "new-port" in found


def test_a_new_ordinary_port_is_still_pointed_out(clock, snap):
    detector = Detector(notify=False)
    detector.analyse(_neighbour_on(snap, 49670))
    clock.now += novelty.LEARN_SECONDS + 1
    found = [e["meta"]["problem"] for e in detector.analyse(_neighbour_on(snap, 8080)) if e["kind"] == "unusual"]
    assert "new-port" in found


def test_trusting_one_address_does_not_repeat_the_other_alerts(sentinel, snap):
    client, headers = sentinel
    snap["firewall"][0]["enabled"] = False
    sentinel_app.poller._snapshot = snap
    assert [e["key"] for e in sentinel_app.detector.analyse(copy.deepcopy(snap)) if e.get("new")] == ["fw:Public"]
    body = {"action": "add", "bucket": "ips", "value": NEIGHBOUR}
    assert client.post("/api/allowlist", json=body, headers=headers).status_code == 200
    assert [e["key"] for e in sentinel_app.detector.analyse(copy.deepcopy(snap)) if e.get("new")] == []


@pytest.mark.parametrize("turn", ["one", "the other"])
def test_a_test_knows_nothing_of_the_one_before(sentinel, turn):
    """Each of the two leaves something behind, so the later one fails if it is still there, in either order."""
    detector, sessions = sentinel_app.detector, sessions_app
    assert not detector.mesh.devices and not detector._came_in and sentinel_app._health_event is None
    assert sessions._asked_at == float("-inf") and sessions.poller.interval is sessions._rest
    detector.mesh.devices["89e92ceee5"] = {"first": 0.0, "seen": 1.0, "nwid": "", "ip": ""}
    detector._came_in.add((NEIGHBOUR, 445))
    sentinel_app._health_event = {"key": turn}
    sessions._asked_at, sessions.poller.interval = 1.0, 5.0


# ------------------------------------------------------------- silence
def test_a_clock_set_back_does_not_silence_an_alert(clock, snap):
    detector, quiet = Detector(notify=False), copy.deepcopy(snap)
    snap["tcp"] = [{"local": ZT_IP, "lport": 3389, "remote": PEER, "rport": 50123, "state": "Established", "pid": 9,
                    "proc": "svchost", "onZt": True}, {"local": ZT_IP, "lport": 3389, "state": "Listen"}]

    def raised():
        return any(e.get("new") and e["key"] == f"conn:{PEER}:3389" for e in detector.analyse(copy.deepcopy(snap)))
    assert raised()
    clock.now -= DAY
    for _ in range(12):                     # the peer is gone for two hours
        detector.analyse(copy.deepcopy(quiet))
        clock.now += threat.Detector.REARM_AFTER
    assert raised()


def test_a_clock_set_right_does_not_silence_the_next_sign_in(clock, snap):
    detector, rows = Detector(notify=False), []

    def raised(sign_in=False):
        if sign_in:
            when = clock.stamp(clock.now)
            rows.append({"id": len(rows) + 1, "time": when, "user": "alex", "srcIp": PEER, "logonType": "10"})
        [event] = [e for e in detector.analyse(dict(copy.deepcopy(snap), netLogons=copy.deepcopy(rows)))
                   if e["kind"] == "remote-logon"]
        shown = clock.stamp(clock.now)[:19].replace("T", " ")
        return bool(event.get("new")), shown in event["detail"]
    clock.now += 5 * 3600                   # another system left it five hours ahead
    assert raised(True) == (True, True)
    clock.now -= 5 * 3600
    assert raised()[0] is False
    clock.now += 2 * 3600
    assert raised(True) == (True, True)
    clock.now += 300
    assert raised(True) == (False, True)    # within ten minutes it is the same visit


def test_a_collector_that_never_returns_is_noticed(monkeypatch, snap):
    calls, release, told = [], threading.Event(), []

    def collect(**_):
        calls.append(1)
        if len(calls) > 1:
            poller.STUCK_AFTER = 0.3        # from here on: the first one may take its time
            release.wait(120)
        return copy.deepcopy(snap)
    monkeypatch.setattr(core, "run_collector", collect)
    monkeypatch.setattr(core.Poller, "WATCH_EVERY", 0.05)
    poller = core.Poller(interval=1.0, on_health=lambda change, info: told.append(change))
    poller.start()
    try:
        end = time.monotonic() + 60
        while time.monotonic() < end and not told:
            time.sleep(0.05)
        assert len(calls) == 2 and told == ["blind"]
        assert poller.snapshot["stale"] and poller.snapshot["blind"]
    finally:
        poller.stop()
        release.set()


def test_a_failed_rule_scan_after_a_switch_is_tried_again(monkeypatch):
    scans = []

    def collect(lookback_minutes, include_firewall_rules):
        scans.append(include_firewall_rules)
        return {"ok": len(scans) != 3, "fatal": "timed out", "firewallRulesScanned": include_firewall_rules
                and len(scans) != 3}
    monkeypatch.setattr(core, "run_collector", collect)
    poller = core.Poller(firewall_rules_seconds=3600)
    poller._pass()
    poller._pass()
    poller.rescan_rules()
    for _ in range(12):
        poller._pass()
    assert scans[2] and any(scans[3:]) and sum(scans[3:]) == 1


# ------------------------------------------------------------------- growth
def test_a_flood_does_not_hide_a_slow_scan(clock, monkeypatch):
    base, found = novelty.Baseline(), []
    monkeypatch.setattr(base, "save", lambda: None)
    for n in range(12):
        rows = [{"remote": f"fd00::{n:x}:{k:x}", "port": 445, "via": "zt", "proc": "System"} for k in range(1000)]
        if n % 2 == 0:
            rows.append({"remote": PEER, "port": 1000 + n, "via": "zt", "proc": "demo"})
        found += base.look(rows, [], set(), set(), frozenset({445}), 49152)
        clock.now += 20
    assert any(e["meta"]["problem"] == "slow-scan" and e["source"] == PEER for e in found)
