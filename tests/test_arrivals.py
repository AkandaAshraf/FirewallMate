"""Alerts for who comes in between two checks (ztmon/arrivals.py). No event is
real here: Windows gives them to administrators only, so each test hands over
what Windows would say."""
import copy
import struct
import time
from ipaddress import ip_address

import pytest

import sentinel_app as app
from conftest import LAN_IP, PEER, ZT_IP
from ztmon import arrivals, core, etw, redact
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
    return arrivals.Arrivals(lambda pid: ({22: "sshd", 9: "svchost", 4: "System"}.get(pid, "demo"), "windows"), clock)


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
        end = time.monotonic() + 60                             # it takes one second; a busy PC gets more
        while not running and time.monotonic() < end:
            time.sleep(0.02)
        assert running
    finally:
        watcher.stop()
        watcher.join(60)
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


def test_an_address_of_this_pc_that_looks_like_everybody_on_the_network_is_reached_like_any_other(heard, snap):
    own = "10.10.10.255"                                    # in a network larger than the usual one
    heard.add("udp", "in", 5, own, 3389, PEER, 7000)
    assert heard.recent() == ([], 0)                                    # not known to be ours
    snap["localIps"] = [*snap["localIps"], own]
    snap["ztInterfaces"][0]["ips"] = [*snap["ztInterfaces"][0]["ips"], own]
    heard.learn(snap)
    heard.add("udp", "in", 5, own, 3389, PEER, 7000)
    assert [e["source"] for e in looked(heard, snap) if e["key"].startswith("conn")] == [PEER]


@pytest.mark.parametrize("before,flow", [
    ([("udp", "out", 5, ZT_IP, 4000, PEER, 7000)], ("udp", "in", 5, ZT_IP, 4000, PEER, 7000)),      # an answer
    ([], ("udp", "in", 5, ZT_IP, 27015, PEER, 27015)),                                              # a game
    ([], ("udp", "in", 5, "224.0.0.251", 5353, PEER, 5353)), ([], ("udp", "in", 5, ZT_IP, 5353, PEER, 5353)),
    ([], ("udp", "in", 5, "10.10.10.255", 3389, PEER, 7000)), ([], ("udp", "in", 5, "239.1.1.1", 3389, PEER, 7000)),
    ([], ("tcp", "out", 5, ZT_IP, 50000, PEER, 22)), ([], ("tcp", "in", 9, ZT_IP, 7680, PEER, 50000)),
    ([], ("tcp", "in", 4, ZT_IP, 5357, PEER, 50000)),
    ([], ("tcp", "in", 5, LAN_IP, 8080, NEAR, 50000)), ([], ("tcp", "in", 5, ZT_IP, 22, ZT_IP, 50000))])
def test_what_is_nobody_reaching_in_raises_nothing(heard, snap, before, flow):
    for each in (*before, flow):
        heard.add(*each)
    assert [e for e in looked(heard, snap) if e["key"].startswith(("conn", "doors"))] == []


@pytest.mark.parametrize("port", [7680, 5357, 2869, 5040])
def test_a_program_at_a_port_of_windows_is_heard_like_at_any_other(heard, snap, port):
    snap["netAdapters"] = [{"name": "Ethernet", "description": "Ethernet", "status": "Up", "ips": [LAN_IP]}]
    heard.learn(snap)
    heard.add("tcp", "in", 5, ZT_IP, port, PEER, 50000)
    heard.add("tcp", "in", 22, LAN_IP, port, NEAR, 50000)
    found = {e["source"]: e["severity"] for e in looked(heard, snap)}
    assert found == {PEER: "warning", NEAR: "warning"}
    heard.add("tcp", "in", 9, LAN_IP, port, FAR, 50000)         # Windows' own, but not by a neighbour
    assert f"reached:svchost|{port}" in {e["key"] for e in looked(heard, snap)}


def test_a_program_that_only_has_the_name_of_windows_own_is_heard(heard, snap):
    heard._program = lambda pid: ("svchost", "user-writable folder")
    heard.add("tcp", "in", 9, ZT_IP, 7680, PEER, 50000)
    assert [e["key"] for e in looked(heard, snap)] == [f"conn:{PEER}:7680"]
    assert [r["folder"] for r in heard.visits()] == ["user-writable folder"]


def test_remote_control_at_a_port_of_windows_is_heard(heard, snap):
    heard.remote_control = lambda pid: {"name": "Example"}
    heard.add("tcp", "in", 9, ZT_IP, 7680, PEER, 50000)
    assert [r["control"] for r in heard.recent()[0]] == [True]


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
        (f"conn:{FAR}:3389", "critical"), (f"conn:{NEAR}:3389", "warning"), ("reached:demo|8080", "warning")]
    assert len(heard.recent()[0]) == 3                          # the last visitor speaks for all of them


def test_a_service_that_was_moved_is_heard_like_one_at_its_usual_port(heard, snap):
    heard.learn({**snap, "remoteDesktopPorts": [3390]})
    heard.add("tcp", "in", 22, LAN_IP, 2222, FAR, 50000)
    heard.add("tcp", "in", 9, LAN_IP, 3390, FAR, 50001)
    heard.add("udp", "in", 9, LAN_IP, 3390, NEAR, 50002)
    heard.add("tcp", "in", 9, LAN_IP, 3391, NEAR, 50003)        # another service of Windows
    found = {e["key"]: (e["severity"], e["title"]) for e in looked(heard, {**snap, "remoteDesktopPorts": [3390]})}
    assert found == {f"conn:{FAR}:2222": ("critical", "Internet host connected to SSH on port 2222"),
                     f"conn:{FAR}:3390": ("critical", "Internet host connected to RDP on port 3390"),
                     f"conn:{NEAR}:udp3390": ("warning", "LAN host sent something to RDP on port 3390 over UDP")}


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
    assert event["key"] == f"doors:udp:{PEER}" and "forged" in event["detail"] and event["severity"] == "warning"
    assert app.responder.next_case() is None


def test_what_somebody_sends_in_the_name_of_a_device_is_not_counted_with_what_it_did(running, heard):
    ports = sorted(CONTROL_PORTS)[:10]
    heard.add("tcp", "in", 5, ZT_IP, ports[0], PEER, 50000)
    for port in ports:
        heard.add("udp", "in", 5, ZT_IP, port, PEER, 50000)
    app._on_arrival()
    found = {e["key"]: e for e in by(PEER)}
    assert set(found) == {f"conn:{PEER}:{ports[0]}", f"doors:udp:{PEER}"}
    assert found[f"doors:udp:{PEER}"]["meta"]["protocol"] == "udp" and "forged" in found[f"doors:udp:{PEER}"]["detail"]
    assert app.responder.next_case()["key"] == f"conn:{PEER}:{ports[0]}"
    for port in range(1000, 1010):                              # and what it did itself is told without that doubt
        heard.add("tcp", "in", 5, ZT_IP, port, PEER, 50000)
    app._on_arrival()
    (scan,) = [e for e in by(PEER) if e["key"] == f"doors:{PEER}"]
    assert scan["meta"]["portCount"] == 11 and "protocol" not in scan["meta"] and "forged" not in scan["detail"]


def test_senders_that_can_be_forged_do_not_take_the_place_of_a_real_visitor(running, heard):
    for i in range(Detector.VISITORS + 5):
        heard.add("udp", "in", 5, LAN_IP, 3389, f"192.168.1.{i + 100}", 50000)
    app._on_arrival()                                           # they are listed, and told about already
    heard.add("tcp", "in", 5, LAN_IP, 3389, NEAR, 50000)
    app._on_arrival()
    assert [e["severity"] for e in by(NEAR)] == ["warning"] and "over UDP" not in by(NEAR)[0]["title"]
    assert NEAR in core.ALERTS_LOG.read_text(encoding="utf-8")
    listed = [e["key"] for e in app._latest_events if e["key"].startswith("conn")]
    heard.add("udp", "in", 5, LAN_IP, 3389, "192.168.1.100", 50001)
    app._on_arrival()                                           # one of them again: nobody else takes its place
    assert sorted(listed) == sorted(e["key"] for e in app._latest_events if e["key"].startswith("conn"))
    assert len(listed) == Detector.VISITORS + 1 and "conn:many" in listed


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
    for i in range(arrivals.MAX_ROWS):                          # and so does one that was moved, and is not pushed out
        heard.add("tcp", "in", 22 if i == 0 else 5, ZT_IP, 2222, f"10.10.{i // 250 + 11}.{i % 250 + 1}", 1000)
    heard.add("tcp", "in", 22, ZT_IP, 2222, PEER, 1000)
    assert {PEER, "10.10.11.1"} <= {r["remote"] for r in heard.recent()[0]}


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


def test_who_comes_in_while_a_programs_file_is_slow_to_read_is_told_at_once(running, heard, snap, monkeypatch):
    files = app.flows.Flows(type("Programs", (), {
        "__call__": lambda self, pid: ("tool", "another folder"), "path": lambda self, pid: "C:\\Tools\\tool.exe"})())
    told = []

    def slow(path, pid):
        assert not app._looking.locked()                        # or whoever comes in now would have to wait
        heard.add("tcp", "in", 500, ZT_IP, 22, PEER, 50111)
        app._on_arrival()
        told.extend(running)
        return {**dict.fromkeys(app.makers.FIELDS, ""), "path": path, "signature": app.makers.NONE}
    files._look = slow
    monkeypatch.setattr(app, "connections", files)
    files.add("tcp", "out", 7, LAN_IP, 50001, FAR, 443)
    app._on_snapshot(copy.deepcopy(snap))
    assert len(told) == 1 and "SSH" in told[0]
    assert files.view()["groups"][0]["files"][0]["signature"] == app.makers.NONE


def test_with_notifications_off_nothing_piles_up_for_later(running, heard, snap, monkeypatch):
    monkeypatch.setattr(app.detector, "notify", False)
    for n in range(1, 21):
        heard.add("tcp", "in", 5, ZT_IP, 8080, f"10.10.10.{n}", 1000)
        app._on_arrival()
    monkeypatch.setattr(app.detector, "notify", True)
    app._on_snapshot(copy.deepcopy(snap))
    assert running == [] and app.detector._untold == []


# ---------------------------------------------- a program the internet can reach
OPENED = "C:\\Users\\someone\\Downloads\\update.exe"


def test_a_short_visit_from_the_internet_tells_of_the_program_soon_and_once(running, heard, snap, clock, monkeypatch):
    for module in ("threat", "novelty"):
        monkeypatch.setattr(f"ztmon.{module}.time.time", clock)
    heard.learn(snap)
    heard.add("tcp", "in", 5, LAN_IP, 4444, FAR, 50111)
    app._on_arrival()
    assert running == ["⚠️ demo on this PC can be reached from the internet"]
    (event,) = [e for e in app._latest_events if e["key"].startswith("reached")]
    assert (event["severity"], event["kind"], event["source"]) == ("warning", "inbound", None)
    assert event["detail"].startswith(f"{FAR} on the internet connected to port 4444 here, last at ")
    for n in range(1, 5):                                       # others who come, an hour later and after a restart too
        clock.now += 3600
        monkeypatch.setattr(app.detector, "baseline", app.threat.Baseline())
        heard.add("tcp", "in", 5, LAN_IP, 4444, f"198.51.100.{n}", 50111)
        app._on_arrival()
        app._on_snapshot(copy.deepcopy(snap))
    assert len(running) == 1
    assert [e["severity"] for e in app._latest_events if e["key"] == "reached:demo|4444"] == ["warning"]
    heard.add("tcp", "in", 5, LAN_IP, 4445, FAR, 50111)         # another port is news
    app._on_arrival()
    assert len(running) == 2
    clock.now += 86400
    heard.add("tcp", "in", 5, LAN_IP, 4444, FAR, 50111)         # and from the next day on it is a note
    app._on_arrival()
    assert [e["severity"] for e in app._latest_events if e["key"] == "reached:demo|4444"] == ["info"]
    assert len(running) == 2
    clock.now += 91 * 86400                                     # forgotten in the end, so told again
    app._on_snapshot(copy.deepcopy(snap))
    heard.add("tcp", "in", 5, LAN_IP, 4444, FAR, 50111)
    app._on_arrival()
    assert len(running) == 3


def test_only_the_last_visitor_at_each_port_is_kept(heard, snap, clock, monkeypatch):
    monkeypatch.setattr(arrivals, "MAX_ROWS", 3)
    heard.learn(snap)
    for port in range(4000, 4010):
        for n in range(3):
            heard.add("tcp", "in", 5, LAN_IP, port, f"198.51.100.{n + 1}", 50111)
    rows, left_out = heard.recent()
    assert [(r["lport"], r["remote"]) for r in rows] == [(p, "198.51.100.3") for p in (4007, 4008, 4009)]
    assert left_out == 0
    heard.news.clear()
    heard.add("tcp", "in", 5, LAN_IP, 4009, FAR, 50111)
    assert not heard.news.is_set()                              # nobody needs to look again
    heard.add("tcp", "in", 6, LAN_IP, 4009, FAR, 50111)
    assert heard.news.is_set()                                  # but another program has the port now
    heard.add("tcp", "in", 5, LAN_IP, 4009, NEAR, 50111)
    heard.add("udp", "in", 5, LAN_IP, 4000, FAR, 50111)
    assert {r["remote"] for r in heard.recent()[0]} == {"198.51.100.3", FAR}
    clock.now += arrivals.KEEP_SECONDS + 1
    assert heard.recent() == ([], 0)


def test_an_ai_is_told_that_it_is_about_the_program(heard, snap):
    heard.learn(snap)
    heard.add("tcp", "in", 5, LAN_IP, 4444, FAR, 50111)
    snap["tcp"] = [{"state": "Listen", "local": "0.0.0.0", "lport": 4444, "pid": 5, "proc": "demo", "path": OPENED}]
    (row,) = [redact._finding(e, redact.Redactor({})) for e in looked(heard, snap) if e["kind"] == "inbound"]
    assert row["internet_addresses_that_connected"] == 1 and row["program_in_a_folder_open_to_all"] is True
    assert row["port"] == 4444 and row["process"] == "demo" and "source" not in row
    assert FAR not in str(row) and "Downloads" not in str(row)


# ------------------------------------------- one port after another, by short visits
def scanned(heard, snap, detector, *flows):
    """The next check after these visits: what it says of somebody who tries the ports."""
    for flow in flows:
        heard.add(*flow)
    rows, left_out = heard.recent()
    found = detector.analyse({**snap, "heard": rows, "heardLeftOut": left_out, "visits": heard.visits()})
    return [e for e in found if e["meta"].get("problem") == "slow-scan"]


@pytest.fixture
def day(heard, snap, clock, monkeypatch):
    monkeypatch.setattr("ztmon.novelty.time.time", clock)
    snap["netAdapters"] = [{"name": "Ethernet", "description": "Ethernet", "status": "Up", "ips": [LAN_IP]}]
    heard.learn(snap)
    return Detector(notify=False)


@pytest.mark.parametrize("source, local", [(NEAR, LAN_IP), (FAR, LAN_IP), (PEER, ZT_IP)])
def test_five_ports_within_a_day_are_told_at_the_fifth_and_once(heard, snap, clock, day, source, local):
    for port in (8080, 8443, 9000, 5000):
        assert scanned(heard, snap, day, ("tcp", "in", 5, local, port, source, 50000)) == []
        clock.now += 3600
    (event,) = scanned(heard, snap, day, ("tcp", "in", 5, local, 32400, source, 50000))
    assert event["severity"] == "warning" and event["source"] == source and event["new"]
    assert event["title"] == f"{source} is trying one port after another" and event["meta"]["ports"] == 5
    clock.now += 2 * 3600                                       # an hour later it is off the page
    assert scanned(heard, snap, day, ("tcp", "in", 5, local, 8080, source, 50000)) == []    # nothing new
    clock.now += 2 * 3600
    assert scanned(heard, snap, day, ("tcp", "in", 5, local, 81, source, 50000))[0]["meta"]["ports"] == 6


def test_what_is_no_port_scan(heard, snap, clock, day):
    for n in range(12):
        clock.now += 1200
        assert scanned(
            heard, snap, day,
            ("tcp", "out", 5, LAN_IP, 51000 + n, "192.168.50.1", 80),           # this PC asks its router
            ("udp", "in", 5, LAN_IP, 53000 + n, "192.168.50.1", 53),            # and its name server answers
            ("tcp", "in", 5, LAN_IP, 52000 + n, "192.168.50.1", 5000),          # or calls a program back
            ("tcp", "in", 5, LAN_IP, 8080, NEAR, 50000 + n),                    # somebody who reads one page
            *(("tcp", "in", pid, LAN_IP, port, NEAR, 50000) for port in (7680, 5357, 2869, 5040) for pid in (4, 9)),
            *(("udp", "in", 5, LAN_IP, 8000 + n, FAR, 50000 + k) for k in range(3))) == []      # forged, perhaps
    for n in range(5):                                          # five ports, each a day and more after the last
        clock.now += 86401
        assert scanned(heard, snap, day, ("tcp", "in", 5, LAN_IP, 9000 + n, FAR, 50000)) == []
    app.save_allowlist({"ips": ["203.0.113.10"]})
    assert scanned(heard, snap, day, *(("tcp", "in", 5, LAN_IP, 9000 + n, "203.0.113.10", 1) for n in range(9))) == []


def test_programs_at_high_ports_are_one_port_each(heard, snap, day):
    heard._program = lambda pid: (f"program{pid}", "windows")
    flows = [("tcp", "in", pid, LAN_IP, 50000 + 10 * pid + n, NEAR, 50000) for pid in range(1, 5) for n in range(3)]
    assert scanned(heard, snap, day, *flows) == []
    assert scanned(heard, snap, day, ("tcp", "in", 5, LAN_IP, 50050, NEAR, 50000))[0]["meta"]["ports"] == 5


def test_a_neighbour_that_uses_many_ports_every_day_is_learned_from_short_visits_too(heard, snap, clock, day):
    flows = [*(("tcp", "in", 5, LAN_IP, port, NEAR, 50000) for port in (8080, 8443, 9000, 5000, 32400))]
    said = []
    for n in range(6):
        found = scanned(heard, snap, day, *flows, ("tcp", "in", 5, LAN_IP, 50000 + n, NEAR, 50000))
        said.append(any(e.get("new") for e in found))
        clock.now += 86400 + 60
    assert said[0] and not any(said[-3:])
    assert set(day.baseline.peers[NEAR]["ports"]) >= {8080, 8443, 9000, 5000, 32400}
    assert scanned(heard, snap, day, *flows, ("tcp", "in", 5, LAN_IP, 81, NEAR, 50000))     # one it never used


def test_visitors_of_a_web_server_are_neither_learned_nor_do_they_hide_a_scan(heard, snap, clock, day, monkeypatch):
    monkeypatch.setattr(arrivals, "MAX_VISITS", 300)
    found = []
    for port in (8443, 9000, 5000, 32400, 81):
        heard.add("tcp", "in", 5, LAN_IP, port, NEAR, 50000)
        for i in range(2000):                                   # a crowd at one port, and forged packets everywhere
            heard.add("tcp", "in", 5, LAN_IP, 8080, f"198.51.{i // 250}.{i % 250 + 1}", 50000)
            heard.add("udp", "in", 5, LAN_IP, i + 1, f"198.18.{i // 250}.{i % 250 + 1}", 50000)
        assert sum(map(len, heard._visits.values())) == heard._visits_held == 300
        found = scanned(heard, snap, day)
        assert heard._visits_held == 0
        clock.now += 3600
    assert [e["source"] for e in found] == [NEAR]
    assert day.baseline.peers == {}


def test_the_dashboard_counts_the_visits_at_each_check(running, heard, snap):
    for port in (8080, 8443, 9000, 5000, 32400):
        heard.add("tcp", "in", 500, ZT_IP, port, PEER, 50000)
    app._on_arrival()
    assert not [e for e in by(PEER) if e["kind"] == "unusual"]
    app._on_snapshot(copy.deepcopy(snap))
    assert [e["meta"]["problem"] for e in by(PEER) if e["kind"] == "unusual"] == ["slow-scan"]
    assert heard.visits() == []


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


PARTS = {"threat lists (at once)": ("hits", "add"), "visitors (at once)": ("visitors", "add"),
         "remote control (at once)": ("tools", "tool_of"), "connections card": ("connections", "add")}


@pytest.mark.parametrize("broken", PARTS)
def test_a_fault_in_one_part_takes_nothing_from_the_others_and_is_said(sentinel, monkeypatch, broken):
    client, headers = sentinel
    told = {}

    def part(who, fails):
        def tell(*_):
            told[who] = told.get(who, 0) + 1
            if fails:
                raise ValueError("text from outside")
        return tell
    for who, (name, method) in PARTS.items():
        monkeypatch.setattr(getattr(app, name), method, part(who, who == broken))
    listener = etw.Listener(app._heard, lambda: {LAN_IP})
    monkeypatch.setattr(app, "listener", listener)
    for port in (443, 444):                 # two connections out, as Windows tells of them
        listener.take(12, struct.pack("<II4s4s", 7, 0, ip_address(FAR).packed, ip_address(LAN_IP).packed)
                      + struct.pack(">HH", port, 50000))
    assert told == dict.fromkeys(PARTS, 2) and listener.skipped == listener.failed == 0
    errors = client.get("/api/state", headers=headers).get_json()["errors"]
    assert set(errors) & set(PARTS) == {broken}
    assert "failed 2 times since the start, first with ValueError at sentinel_app.py:" in errors[broken]
    assert "outside" not in errors[broken]


@pytest.mark.parametrize("name, method, who", [
    ("hits", "snapshot", "threat lists (open connections)"),
    ("pattern_hits", "snapshot", "detection patterns (open connections)"),
    ("visitors", "learn", "visitors (at once)")])
def test_a_fault_before_the_rules_does_not_stop_the_check(sentinel, snap, monkeypatch, name, method, who):
    client, headers = sentinel
    looked = []
    for other in ("hits", "pattern_hits"):
        monkeypatch.setattr(getattr(app, other), "snapshot", lambda *_, other=other: looked.append(other))
    monkeypatch.setattr(getattr(app, name), method, lambda *_: {}["text from outside"])
    judged = []
    monkeypatch.setattr(app.detector, "analyse", lambda seen: judged.append(seen) or [])
    app._on_snapshot(snap)
    assert len(judged) == 1 and set(looked) == {"hits", "pattern_hits"} - {name}
    errors = client.get("/api/state", headers=headers).get_json()["errors"]
    assert "failed 1 time since the start, first with KeyError at" in errors[who] and "outside" not in errors[who]


def test_an_event_that_could_not_be_taken_in_is_said_and_not_called_a_flood(sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app, "listener", etw.Listener(app._heard, set))
    app.listener._event(None)
    errors = client.get("/api/state", headers=headers).get_json()["errors"]
    assert "failed 1 time since the start, first with AttributeError at etw.py:" in errors["connection events"]
    assert client.get("/api/connections", headers=headers).get_json()["skipped"] == 0


def test_the_page_does_not_say_within_seconds_while_that_look_fails(sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app, "listener", etw.Listener(app._heard, set))
    app.listener.problem = None

    def state():
        found = client.get("/api/state", headers=headers).get_json()
        return found["checkAfter"]["atOnce"], found["checkAfter"]["atOnceProblem"], found["errors"]
    assert state() == (True, "", {})
    app.visitors.problem = app.hits.problem = "ValueError at threat.py:1"
    at_once, why, errors = state()
    assert at_once is False and why == "ValueError at threat.py:1"
    assert errors == dict.fromkeys(("threat lists (at once)", "visitors (at once)"),
                                   "the last look between two checks failed with ValueError at threat.py:1")


def test_a_failing_look_does_not_end_the_watcher(heard, capsys):
    looks, works = [], []

    def look():
        looks.append(1)
        if not works:
            raise ValueError("x")
    watcher = arrivals.Watcher(heard, look)
    watcher.PAUSE = 0.01
    problems = [heard.problem]
    watcher.start()
    try:
        for port in (22, 23, 24):
            before = heard.problem
            if port == 24:
                works.append(1)
            count = len(looks)
            heard.add("tcp", "in", 5, ZT_IP, port, PEER, 50000)
            end = time.monotonic() + 60
            while (len(looks) == count or (port != 23 and heard.problem == before)) and time.monotonic() < end:
                time.sleep(0.01)
            problems.append(heard.problem.split(":")[0])
    finally:
        watcher.stop()
        watcher.join(60)
    assert len(looks) == 3 and not watcher.is_alive()
    assert "ValueError" in capsys.readouterr().out
    assert problems == ["", *["ValueError at arrivals.py"] * 2, ""]         # said, until a look works again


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


def test_the_dashboard_asks_the_programs_that_its_own_events_tell_of():
    """Else each name would be that of whoever has the number by the time the event is heard."""
    assert app.listener._programs is app.programs is app.connections._programs
    assert app.visitors._program is app.programs and app.hits._program is app.programs
