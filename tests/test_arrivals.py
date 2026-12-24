"""Alerts for who comes in between two checks (ztmon/arrivals.py). No event is
real here: Windows gives them to administrators only, so each test hands over
what Windows would say."""
import copy
import time

import pytest

import sentinel_app as app
from conftest import LAN_IP, PEER, ZT_IP
from ztmon import arrivals, etw, redact
from ztmon.threat import CONTROL_PORTS, Detector

FAR, NEAR = "203.0.113.9", "192.168.50.7"


class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def heard(clock):
    return arrivals.Arrivals(lambda pid: ("sshd", "windows"), clock)


def looked(heard, snap, detector=None):
    rows, left_out = heard.recent()
    return (detector or Detector(notify=False)).analyse({**snap, "heard": rows, "heardLeftOut": left_out})


def by(source):
    return [e for e in app._latest_events if e["source"] == source]


@pytest.fixture
def running(sentinel, snap, monkeypatch, heard):
    """The dashboard with a first check behind it, and the notifications it raised."""
    told = []
    monkeypatch.setattr(app, "visitors", heard)
    monkeypatch.setattr(app.threat, "_toast_async", lambda title, message: told.append(title))
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    app._on_snapshot(copy.deepcopy(snap))
    return told


# ------------------------------------------------------------ told soon, and once
def test_a_short_connection_between_two_checks_alerts_once_and_stays_on_the_page(running, heard, snap, sentinel, clock):
    heard.add("tcp", "in", 500, ZT_IP, 22, PEER, 50111)         # over before anybody looks
    app._on_arrival()
    assert len(running) == 1 and "SSH" in running[0]
    app._on_snapshot(copy.deepcopy(snap))                       # the regular check: not in the list any more
    app._on_arrival()
    client, headers = sentinel
    events = client.get("/api/state", headers=headers).get_json()["events"]
    mine = [e for e in events if e["source"] == PEER]
    assert len(mine) == 1 and len(running) == 1
    assert mine[0]["severity"] == "critical" and "may have ended already" in mine[0]["detail"]
    clock.now += arrivals.KEEP_SECONDS + 1
    app._on_snapshot(copy.deepcopy(snap))
    assert by(PEER) == []


def test_a_connection_still_open_at_the_next_check_is_not_told_twice(running, heard, snap):
    heard.add("tcp", "in", 500, ZT_IP, 22, PEER, 50111)
    app._on_arrival()
    snap["tcp"] = [{"local": "0.0.0.0", "lport": 22, "state": "Listen"},
                   {"local": ZT_IP, "lport": 22, "remote": PEER, "rport": 50111, "state": "Established",
                    "proc": "sshd"}]
    app._on_snapshot(copy.deepcopy(snap))
    assert len(running) == 1
    assert [e["detail"].split(" on ")[0] for e in by(PEER)] == [f"{PEER} is connected to your SSH"]


def test_the_alert_comes_without_waiting_for_a_check(running, heard):
    watcher = arrivals.Watcher(heard, app._on_arrival)
    watcher.start()
    try:
        heard.add("tcp", "in", 500, ZT_IP, 22, PEER, 50111)
        end = time.monotonic() + 15                             # it takes one second; a busy PC gets more
        while not running and time.monotonic() < end:
            time.sleep(0.02)
        assert running
    finally:
        watcher.stop()
        watcher.join(5)
    assert not watcher.is_alive()


def test_somebody_who_comes_before_the_first_check_is_kept_for_it(sentinel, snap, heard, monkeypatch):
    monkeypatch.setattr(app, "visitors", heard)
    heard.add("tcp", "in", 5, ZT_IP, 22, PEER, 50000)
    app._on_arrival()
    assert app._latest_events == []
    app._on_snapshot(snap)
    assert [e["source"] for e in app._latest_events] == [PEER]


def test_what_a_check_found_stays_while_visitors_are_judged(running, heard, snap):
    snap["smbSessions"] = [{"clientIp": NEAR, "clientUser": "sam", "numOpens": 1}]
    app._on_snapshot(copy.deepcopy(snap))
    before = [e["key"] for e in app._latest_events]
    assert before
    heard.add("tcp", "in", 500, ZT_IP, 22, PEER, 50111)
    app._on_arrival()
    assert {*before, f"conn:{PEER}:22"} == {e["key"] for e in app._latest_events}


def test_an_accepted_connection_outweighs_a_doubt_about_who_opened_it(heard, snap):
    """From a service port of the other side a connection could be one of ours; Windows' word settles it."""
    snap["tcp"] = [{"local": ZT_IP, "lport": 3389, "remote": PEER, "rport": 443, "state": "Established", "pid": 9,
                    "proc": "tool"}]
    assert [e["severity"] for e in looked(heard, snap) if e["source"] == PEER] == ["info"]
    heard.add("tcp", "in", 9, ZT_IP, 3389, PEER, 443)
    assert [e["severity"] for e in looked(heard, snap) if e["source"] == PEER] == ["critical"]


def test_the_events_reach_both_the_card_and_the_alerts_but_not_from_the_block_test(sentinel, monkeypatch, heard):
    monkeypatch.setattr(app, "visitors", heard)
    app._heard("tcp", "in", 5, ZT_IP, 22, PEER, 50000)
    assert len(heard.recent()[0]) == 1 and len(app.connections.view()["groups"]) == 1
    monkeypatch.setattr(app.proof, "own_door", lambda port: port == 50123)
    app._heard("tcp", "in", 5, ZT_IP, 50123, PEER, 50001)       # the phone the owner was asked to use
    assert len(heard.recent()[0]) == 1 and len(app.connections.view()["groups"]) == 2


def test_the_door_of_the_block_test_is_known_only_while_it_is_open(sentinel):
    assert not app.proof.own_door(0)
    url = app.proof.start("127.0.0.1")
    port = int(url.split(":")[2].split("/")[0])
    try:
        assert app.proof.own_door(port) and not app.proof.own_door(port + 1)
    finally:
        app.proof.cancel()
        end = time.monotonic() + 15
        while app.proof.view()["url"] and time.monotonic() < end:
            time.sleep(0.05)
    assert app.proof.own_door(port)                             # Windows tells of a connection a moment later
    app.proof._closed -= 11
    assert not app.proof.own_door(port)


# --------------------------------------------------------------------------- UDP
def test_a_single_udp_packet_is_told_with_its_doubt_and_never_blocked(running, heard):
    heard.add("udp", "in", 500, ZT_IP, 3389, PEER, 50111)
    app._on_arrival()
    (event,) = by(PEER)
    assert event["severity"] == "warning" and "over UDP" in event["title"] and "forged" in event["detail"]
    assert app.responder.next_case() is None                    # an AI is not even asked
    heard.add("tcp", "in", 500, ZT_IP, 3389, PEER, 50112)       # the real thing follows: that is news
    app._on_arrival()
    assert len(running) == 2 and PEER in app.responder.next_case()["key"]
    assert [e["severity"] for e in by(PEER)] == ["critical"]    # and says more than the packet did


def test_the_udp_half_of_a_visit_is_not_a_second_alert(running, heard):
    heard.add("tcp", "in", 500, ZT_IP, 3389, PEER, 50111)
    heard.add("udp", "in", 500, ZT_IP, 3389, PEER, 50112)
    app._on_arrival()
    assert len(by(PEER)) == len(running) == 1


@pytest.mark.parametrize("before,flow", [
    ([("udp", "out", 5, ZT_IP, 4000, PEER, 7000)], ("udp", "in", 5, ZT_IP, 4000, PEER, 7000)),      # an answer
    ([], ("udp", "in", 5, ZT_IP, 27015, PEER, 27015)),                                              # a game
    ([], ("udp", "in", 5, "224.0.0.251", 5353, PEER, 5353)), ([], ("udp", "in", 5, ZT_IP, 5353, PEER, 5353)),
    ([], ("udp", "in", 5, "10.10.10.255", 3389, PEER, 7000)), ([], ("udp", "in", 5, "239.1.1.1", 3389, PEER, 7000)),
    ([], ("tcp", "out", 5, ZT_IP, 50000, PEER, 22)), ([], ("tcp", "in", 5, ZT_IP, 7680, PEER, 50000)),
    ([], ("tcp", "in", 5, LAN_IP, 8080, NEAR, 50000)), ([], ("tcp", "in", 5, ZT_IP, 22, ZT_IP, 50000))])
def test_what_is_nobody_reaching_in_raises_nothing(heard, snap, before, flow):
    for each in (*before, flow):
        heard.add(*each)
    assert [e for e in looked(heard, snap) if e["key"].startswith(("conn", "doors"))] == []


def test_a_packet_long_after_the_question_is_a_visitor_again(heard, snap, clock):
    heard.add("udp", "out", 5, ZT_IP, 4000, PEER, 7000)
    clock.now += arrivals.ASKED_SECONDS + 1
    heard.add("udp", "in", 5, ZT_IP, 4000, PEER, 7000)
    assert [e["key"] for e in looked(heard, snap)] == [f"conn:{PEER}:udp4000"]


# ------------------------------------------------------------- who is left alone
def test_a_trusted_address_stays_quiet_here_too(heard, snap):
    app.save_allowlist({"ips": [PEER]})
    heard.add("tcp", "in", 5, ZT_IP, 22, PEER, 50000)
    assert [e for e in looked(heard, snap) if e["source"] == PEER] == []


def test_a_neighbour_at_remote_desktop_is_told_and_one_at_a_web_page_takes_no_place(heard, snap):
    heard.learn(snap)
    for n in range(2 * arrivals.MAX_ROWS):                      # a web server on this PC with many visitors
        heard.add("tcp", "in", 5, LAN_IP, 8080, f"198.51.{n // 250}.{n % 250 + 1}", 50000)
    heard.add("tcp", "in", 5, LAN_IP, 3389, NEAR, 50000)
    heard.add("tcp", "in", 5, LAN_IP, 3389, FAR, 50000)
    assert [(e["key"], e["severity"]) for e in looked(heard, snap)] == [
        (f"conn:{FAR}:3389", "critical"), (f"conn:{NEAR}:3389", "warning")]


# ------------------------------------------------------------- a scan and a flood
def test_a_port_scan_is_one_alert_and_worse_when_it_reaches_remote_desktop(running, heard):
    for port in range(1000, 1400):
        heard.add("tcp", "in", 5, ZT_IP, port, PEER, 50000)
    app._on_arrival()
    (event,) = by(PEER)
    assert event["key"] == f"doors:{PEER}" and event["meta"]["ports"][:2] == [1000, 1001]
    assert "400 ports" in event["title"] and event["severity"] == "warning" and len(running) == 1
    heard.add("tcp", "in", 5, ZT_IP, 3389, PEER, 50000)
    app._on_arrival()
    (event,) = by(PEER)
    assert event["severity"] == "critical" and len(running) == 2
    assert "ten minutes: 3389 (RDP), 1000" in event["detail"] and "forged" not in event["detail"]


def test_a_few_ports_become_one_line_when_there_are_many(running, heard):
    for port in range(1000, 1000 + Detector.DOORS):
        heard.add("tcp", "in", 5, ZT_IP, port, PEER, 50000)
    app._on_arrival()
    assert len(by(PEER)) == Detector.DOORS
    heard.add("tcp", "in", 5, ZT_IP, 2000, PEER, 50000)
    app._on_arrival()
    assert [e["key"] for e in by(PEER)] == [f"doors:{PEER}"]


def test_a_scan_over_udp_is_told_with_its_doubt_and_never_blocked(running, heard):
    for port in sorted(CONTROL_PORTS)[:10]:
        heard.add("udp", "in", 5, ZT_IP, port, PEER, 50000)
    app._on_arrival()
    (event,) = by(PEER)
    assert event["key"] == f"doors:{PEER}" and "forged" in event["detail"] and event["severity"] == "warning"
    assert app.responder.next_case() is None


@pytest.mark.parametrize("protocol,port", [("tcp", 8080), ("udp", 4000)])
def test_a_flood_from_everywhere_stays_small_and_does_not_hide_the_one_that_matters(running, heard, protocol, port):
    for i in range(20_000):
        heard.add(protocol, "in", 5, ZT_IP, port, f"10.10.{i // 250 + 11}.{i % 250 + 1}", 1000)
    heard.add("tcp", "in", 5, ZT_IP, 3389, "10.10.10.99", 50000)
    app._on_arrival()
    assert sum(map(len, heard._rows.values())) <= 2 * arrivals.MAX_ROWS
    found = [e for e in app._latest_events if e["key"].startswith("conn")]
    assert len(found) == Detector.VISITORS + 1 and found[0]["source"] == "10.10.10.99"
    many = next(e for e in found if e["key"] == "conn:many")
    assert many["meta"]["count"] > 19_000 and many["source"] is None and many["kind"] == "conn-flood"
    assert len(running) <= 2 * Detector.MAX_TOASTS_PER_PASS and "10.10.10.99" not in running[0] and "RDP" in running[0]
    told = len(running)
    app._on_arrival()                                           # nothing new: nothing is told again
    assert len(running) == told


def test_in_a_flood_of_ordinary_ports_remote_desktop_still_gets_a_place(heard, clock):
    for i in range(arrivals.MAX_ROWS):
        heard.add("tcp", "in", 5, ZT_IP, 8080, f"10.10.{i // 250 + 11}.{i % 250 + 1}", 1000)
    heard.add("tcp", "in", 5, ZT_IP, 8080, FAR, 1000)
    heard.add("tcp", "in", 5, ZT_IP, 3389, PEER, 1000)
    rows, left_out = heard.recent()
    assert len(rows) == arrivals.MAX_ROWS and left_out == 2     # who was not taken, and who made room
    assert PEER in {r["remote"] for r in rows} and FAR not in {r["remote"] for r in rows}
    clock.now += arrivals.KEEP_SECONDS
    assert heard.recent() == ([], 0)


def test_a_steady_flood_is_not_a_notification_a_second_and_nothing_is_kept_quiet(running, heard, snap, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(app.threat.time, "monotonic", lambda: now[0])
    for n in range(1, 21):                                      # a new one every second
        heard.add("tcp", "in", 5, ZT_IP, 8080, f"10.10.10.{n}", 1000)
        app._on_arrival()
        now[0] += 1
    assert len(running) == Detector.MAX_TOASTS_PER_PASS
    heard.add("tcp", "in", 5, ZT_IP, 3389, "10.10.10.99", 1000)     # a serious one does not wait behind them
    app._on_arrival()
    assert len(running) == Detector.MAX_TOASTS_PER_PASS + 1 and "RDP" in running[-1]
    app._on_snapshot(copy.deepcopy(snap))                       # the next check tells of the rest
    assert "more warnings" in running[-1] and "13 more" in running[-1]
    assert len(running) == 2 * Detector.MAX_TOASTS_PER_PASS + 1
    app._on_snapshot(copy.deepcopy(snap))
    assert len(running) == 2 * Detector.MAX_TOASTS_PER_PASS + 1


def test_with_notifications_off_nothing_piles_up_for_later(running, heard, snap, monkeypatch):
    monkeypatch.setattr(app.detector, "notify", False)
    for n in range(1, 21):
        heard.add("tcp", "in", 5, ZT_IP, 8080, f"10.10.10.{n}", 1000)
        app._on_arrival()
    monkeypatch.setattr(app.detector, "notify", True)
    app._on_snapshot(copy.deepcopy(snap))
    assert running == [] and app.detector._untold == []


# ------------------------------------------------------------------ when it fails
def test_a_visitor_who_comes_back_to_a_restarted_program_is_listed_with_that_one(heard, monkeypatch):
    monkeypatch.setattr(arrivals, "MAX_ROWS", 1)
    for pid in (500, 500, 600):
        heard.add("tcp", "in", pid, LAN_IP, 3389, NEAR, 50111)
    rows, left_out = heard.recent()
    assert [r["pid"] for r in rows] == [600] and left_out == 0


def test_without_the_events_the_page_is_told_so_and_why(sentinel, monkeypatch):
    client, headers = sentinel

    def state():
        return client.get("/api/state", headers=headers).get_json()["checkAfter"]
    broken = etw.Listener(app._heard, set)
    monkeypatch.setattr(etw, "_library", lambda: (_ for _ in ()).throw(OSError("not on this PC")))
    assert broken.start() is False
    monkeypatch.setattr(app, "listener", broken)
    assert state()["atOnce"] is False and state()["atOnceProblem"] == "not on this PC"
    broken.problem = None
    assert state()["atOnce"] is True


def test_a_failing_look_does_not_end_the_watcher(heard, capsys):
    looks = []

    def look():
        looks.append(1)
        raise ValueError("x")
    watcher = arrivals.Watcher(heard, look)
    watcher.PAUSE = 0.01
    watcher.start()
    try:
        for port in (22, 23):
            before = len(looks)
            heard.add("tcp", "in", 5, ZT_IP, port, PEER, 50000)
            end = time.monotonic() + 15
            while len(looks) == before and time.monotonic() < end:
                time.sleep(0.01)
    finally:
        watcher.stop()
        watcher.join(5)
    assert len(looks) == 2 and not watcher.is_alive()
    assert "ValueError" in capsys.readouterr().out


def test_an_ai_is_told_what_kind_of_visit_it_was_and_no_more(heard, snap):
    for port in range(1000, 1010):
        heard.add("tcp", "in", 5, ZT_IP, port, PEER, 50000)
    heard.add("udp", "in", 5, LAN_IP, 3389, FAR, 50000)
    rows = [redact._finding(e, redact.Redactor({})) for e in looked(heard, snap)]
    scan = next(r for r in rows if r["kind"] == "zt-inbound")
    packet = next(r for r in rows if r["kind"] == "inbound")
    assert scan["ports_reached_in_ten_minutes"] == 10 and scan["may_have_ended"] and "udp_packet_only" not in scan
    assert packet["udp_packet_only"] and "ports_reached_in_ten_minutes" not in packet
    assert PEER not in str(rows) and FAR not in str(rows)
