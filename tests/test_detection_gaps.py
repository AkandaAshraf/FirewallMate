"""Ways past the watch that a review of 2.0.0 found: what is taken for this PC
itself, who chooses the direction, floods, busy files, settings on a command line."""
import copy
import json
import os
import sys
import time
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from test_fwcheck_windows import COLLECTOR, between, run

import sentinel_app
from conftest import LAN_IP
from ztmon import core, etw, flows, novelty, prove, threat, vpn

windows_only = pytest.mark.skipif(os.name != "nt", reason="needs Windows")
MINE, FRIEND, SERVER = "192.168.50.20", "192.168.50.9", "203.0.113.80"
LINK, LINK2 = "fe80::20", "fe80::99"
DAY = 86400.0


@pytest.fixture(autouse=True)
def nothing_noted():
    yield
    core._storage_problems.clear()
    core._storage_notes.clear()


# ------------------------------------------------ this PC talking to itself
@pytest.mark.parametrize("local, remote, itself", [
    (MINE, MINE, True), ("10.66.0.5", MINE, True), ("127.0.0.1", "127.0.0.1", True), (MINE, FRIEND, False),
    (LINK, LINK, True), (LINK2, LINK, False), (MINE, "169.254.7.7", False), ("169.254.7.7", "169.254.7.7", True),
    (LINK2, "fe80::1", False)])
def test_a_link_local_address_is_ours_only_at_both_ends(local, remote, itself):
    mine = {MINE, "10.66.0.5", "127.0.0.1", LINK, LINK2, "169.254.7.7"}
    assert core.to_itself(local, remote, mine) is itself


@pytest.fixture
def neighbour(snap):
    """A machine on ZeroTier that has the link-local address of this PC's Wi-Fi."""
    snap["ztInterfaces"][0]["ips"] = [*snap["ztInterfaces"][0]["ips"], LINK2]
    snap["localIps"] = [*snap["localIps"], LINK, LINK2]
    row = {"lport": 3389, "pid": 9, "proc": "svchost"}
    snap["tcp"] = [{**row, "state": "Listen", "local": "::", "remote": "::", "rport": 0},
                   {**row, "state": "Established", "local": LINK2, "remote": LINK, "rport": 50123}]
    return snap


def test_a_neighbour_with_a_link_local_address_like_ours_is_no_stranger_to_the_watch(neighbour, analyse):
    found = [e for e in analyse(neighbour) if e["kind"] == "zt-inbound"]
    assert [(e["source"], e["severity"]) for e in found] == [(LINK, "critical")]
    assert [c["remote"] for c in sentinel_app._live_connections(neighbour)] == [LINK]
    neighbour["tcp"][1]["local"] = LINK                                     # this PC, twice
    assert not [e for e in analyse(neighbour) if e["kind"] in ("inbound", "zt-inbound")]
    assert sentinel_app._live_connections(neighbour) == []


def test_the_connection_events_see_it_too():
    mine = {MINE, LINK, LINK2}
    assert etw.sides("in", (LINK2, 445), (LINK, 50000), mine) == ((LINK2, 445), (LINK, 50000))
    assert etw.sides("out", (LINK, 445), (LINK2, 50000), mine) == ((LINK2, 50000), (LINK, 445))
    assert etw.sides("in", (LINK, 445), (LINK, 50000), mine) is None
    assert etw.sides("in", (MINE, 445), (MINE, 50000), mine) is None
    assert etw.sides("out", ("::1", 445), ("::1", 50000), mine) is None


# ------------------------------------------------- guesses passed on by a relay
def test_guessing_passed_on_through_any_address_of_this_pc_is_a_warning(snap, analyse):
    when = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    own = snap["localIps"][0]
    row = {"srcIp": own, "user": "admin", "logonType": "3", "time": when}
    snap["failedLogons"] = [dict(row, id=n) for n in range(20)]
    (event,) = [e for e in analyse(snap) if e["kind"] == "failed-logon"]
    assert event["severity"] == "info" and "No remote party is involved" in event["detail"]
    snap["failedLogons"] = [dict(row, id=n) for n in range(21)]
    (event,) = [e for e in analyse(snap) if e["kind"] == "failed-logon"]
    assert event["severity"] == "warning" and "passing on attempts" in event["detail"]
    assert "no remote party" not in event["detail"]


@pytest.mark.parametrize("count, accounts, severity", [(100, 1, "info"), (101, 1, "warning"), (40, 3, "info"),
                                                       (40, 4, "warning"), (20, 20, "info")])
def test_windows_trying_its_own_shares_stays_a_note(snap, analyse, count, accounts, severity):
    when = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    snap["failedLogons"] = [{"srcIp": snap["localIps"][0], "user": f"u{n % accounts}", "logonType": "3", "time": when,
                             "id": n, "workstation": "TESTPC"} for n in range(count)]
    (event,) = [e for e in analyse(snap) if e["kind"] == "failed-logon"]
    assert event["severity"] == severity


def test_trust_does_not_cover_going_back_to_a_remote_desktop_session(snap, analyse):
    when = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    core.save_allowlist({"ips": [FRIEND], "users": ["sam"]})
    snap["netLogons"] = [{"srcIp": FRIEND, "user": "sam", "logonType": "7", "time": when, "id": 1}]
    (event,) = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
    assert event["severity"] == "critical" and "does not cover Remote Desktop" in event["detail"]
    for own in ("127.0.0.1", "::1", snap["localIps"][0]):                   # unlocked at the keyboard
        snap["netLogons"][0]["srcIp"] = own
        assert not [e for e in analyse(snap) if e["kind"] == "remote-logon"]


def _row(source, when="2030-01-01T12:00:00", **more):
    return {"srcIp": source, "user": "alex", "logonType": "7", "time": when, "id": 1, **more}


def _session(address, when="2030-01-01T12:00:02", kind="reconnect", user="TESTPC\\alex"):
    return {"id": 7, "time": when, "kind": kind, "user": user, "address": address, "msg": ""}


@pytest.mark.parametrize("source, port", [("-", "-"), ("127.0.0.1", "0"), ("::1", "0"), ("127.0.0.1", None),
                                          ("127.0.0.1", "-"), ("127.0.0.1", "")])
def test_an_unlock_at_the_keyboard_is_quiet_however_it_is_written(snap, analyse, source, port):
    snap["netLogons"] = [_row(source, **({} if port is None else {"srcPort": port}))]
    snap["rdpEvents"] = [_session("LOCAL"), _session("LOCAL", kind="logon"), _session("", kind="logon"),
                         {"time": "2030-01-01T12:00:02", "kind": "reconnect", "msg": "an older row"}]
    assert not [e for e in analyse(snap) if e["kind"] == "remote-logon"]


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "::%16777216", "0.0.0.0", "192.168.50.20"])
@pytest.mark.parametrize("port", ["0", "-", None])
def test_a_session_taken_up_through_a_tunnel_is_told_though_it_looks_like_an_unlock(snap, analyse, address, port):
    assert "192.168.50.20" in snap["localIps"]
    snap["netLogons"] = [_row("127.0.0.1", **({} if port is None else {"srcPort": port}))]
    snap["rdpEvents"] = [_session(address)]
    (event,) = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
    assert event["severity"] == "critical" and event["title"] == "Remote Desktop sign-in through a local tunnel"
    assert event["meta"]["tunnel"] is True and event["meta"]["user"] == "alex" and event["source"] is None
    assert "went back to a session" in event["detail"] and "At 2030-01-01 12:00:02" in event["detail"]
    assert ("this PC's own address" in event["detail"]) != ("stands for this PC itself" in event["detail"])


def test_a_port_on_the_other_side_of_an_unlock_is_a_tunnel_without_the_other_log(snap, analyse):
    for source in ("127.0.0.1", "::1", snap["localIps"][0]):
        snap["netLogons"] = [_row(source, srcPort="51154")]
        (event,) = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
        assert event["severity"] == "critical" and event["meta"]["tunnel"] is True


def test_remote_desktop_by_the_cached_password_is_remote_desktop(snap, analyse):
    core.save_allowlist({"ips": [FRIEND], "users": ["alex"]})
    snap["logonEventsCapped"] = {"failed": False, "succeeded": True, "cap": 1}
    for ltype, words in (("12", "CachedRemoteInteractive (RDP) logon"), ("13", "(recorded as an unlock) logon")):
        snap["netLogons"] = [{**_row(FRIEND), "logonType": ltype}]
        (event,) = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
        assert event["severity"] == "critical" and words in event["detail"]
        assert "does not cover Remote Desktop" in event["detail"]
        for port in ("0", "-", "51154"):
            snap["netLogons"] = [{**_row("127.0.0.1", srcPort=port), "logonType": ltype}]
            found = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
            assert [e["meta"]["tunnel"] for e in found] == ([] if ltype == "13" and port != "51154" else [True])
    assert "13" in threat.KEYBOARD_LOGON_TYPES and "12" not in threat.KEYBOARD_LOGON_TYPES
    snap["failedLogons"] = [{**_row("127.0.0.1", srcPort="0"), "logonType": "13"}] * 5      # at the lock screen
    assert [e["meta"]["origin"] for e in analyse(snap) if e["kind"] == "failed-logon"] == ["local"]
    snap["failedLogons"] = [{**_row("127.0.0.1", srcPort="0"), "logonType": "12"}]
    assert [e["meta"]["origin"] for e in analyse(snap) if e["kind"] == "failed-logon"] == ["tunnel"]


def test_one_sign_in_in_both_logs_is_one_finding_and_a_later_one_is_told_as_well(snap, analyse):
    def said():
        return sorted(e["key"] for e in analyse(snap) if e["kind"] == "remote-logon")
    snap["netLogons"] = [{**_row("127.0.0.1"), "logonType": "10"}]
    snap["rdpEvents"] = [_session("127.0.0.1", kind="logon")]
    assert said() == ["logon:tunnel:alex:10"]
    snap["rdpEvents"] += [_session("127.0.0.1", when="2030-01-01T13:00:00")]        # an hour later, by this log only
    assert said() == ["logon:tunnel:alex:10", "logon:tunnel:alex:session"]
    snap["rdpEvents"] = [_session("127.0.0.1", user="TESTPC\\sam")]                 # and somebody else is not the same
    assert said() == ["logon:tunnel:alex:10", "logon:tunnel:sam:session"]


def test_a_session_from_elsewhere_is_told_once_from_the_security_log(snap, analyse):
    snap["netLogons"] = [_row(FRIEND)]
    snap["rdpEvents"] = [_session(FRIEND)]
    (event,) = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
    assert event["source"] == FRIEND and event["meta"]["tunnel"] is False


def test_a_session_from_elsewhere_that_the_security_log_lacks_is_told_from_the_other_log(snap, days):
    def moment(ago):
        return datetime.fromtimestamp(days.now - ago, timezone.utc).isoformat()

    def said(detector):
        return [(e["key"], bool(e.get("new"))) for e in detector.analyse(snap) if e["kind"] == "remote-logon"]
    core.save_allowlist({"ips": [FRIEND], "users": ["alex"]})
    pc, key = threat.Detector(notify=False), f"logon:{FRIEND}:alex:session"
    snap["rdpEvents"] = [_session(FRIEND, when=moment(5))]
    assert said(pc) == []                                   # it may have begun after the Security log was read
    days.now += 120
    (event,) = [e for e in pc.analyse(snap) if e["kind"] == "remote-logon"]
    assert (event["key"], event["severity"], event["source"]) == (key, "critical", FRIEND) and event.get("new")
    assert event["title"] == "Remote sign-in SUCCEEDED as alex" and "does not cover Remote Desktop" in event["detail"]
    assert event["detail"].startswith(f"RemoteInteractive (RDP) logon from {FRIEND} at ")
    assert said(pc) == [(key, False)]                       # once
    # where Windows does not record sign-ins, or its log cannot be read, there is nothing to wait for
    snap["rdpEvents"] = [_session(FRIEND, when=moment(5))]
    for more in ({"auditPolicy": {"logonSuccess": False, "logonFailure": True}}, {"errors": {"securityLog": "busy"}}):
        assert [e["key"] for e in threat.Detector(notify=False).analyse({**snap, **more})
                if e["kind"] == "remote-logon"] == [key]
    # and a sign-in over the network from there, which can come first, does not say that it was Remote Desktop
    days.now += 120
    snap["netLogons"] = [_row(FRIEND, when=moment(125), logonType="3")]
    assert said(threat.Detector(notify=False)) == [(key, True)]


def test_a_security_log_that_is_busy_for_once_tells_no_sign_in_again_from_the_other_log(snap):
    pc = threat.Detector(notify=False)
    snap["netLogons"], snap["rdpEvents"] = [_row(FRIEND)], [_session(FRIEND)]
    assert [e["key"] for e in pc.analyse(snap) if e["kind"] == "remote-logon"] == [f"logon:{FRIEND}:alex:7"]
    snap.update(netLogons=[], errors={"securityLog": "busy"})
    found = [e for e in pc.analyse(snap) if e["kind"] == "remote-logon"]
    assert [e["key"] for e in found] == [f"logon:{FRIEND}:alex:7"] and not found[0].get("new")


def test_a_tunnel_is_not_told_again_from_the_other_log_when_the_security_log_is_busy_for_once(snap):
    pc, key = threat.Detector(notify=False), "logon:tunnel:alex:10"
    snap["netLogons"] = [{**_row("127.0.0.1"), "logonType": "10"}]
    snap["rdpEvents"] = [_session("127.0.0.1", kind="logon")]
    assert [e["key"] for e in pc.analyse(snap) if e["kind"] == "remote-logon"] == [key]
    snap.update(netLogons=[], errors={"securityLog": "busy"})
    for _ in range(2):
        found = [e for e in pc.analyse(snap) if e["kind"] == "remote-logon"]
        assert [e["key"] for e in found] == [key] and not found[0].get("new")
    snap["rdpEvents"] = [_session("127.0.0.1", user="TESTPC\\sam")]                 # somebody else is told all the same
    assert "logon:tunnel:sam:session" in [e["key"] for e in pc.analyse(snap) if e.get("new")]


@pytest.mark.parametrize("source, ltype", [(FRIEND, "10"), (FRIEND, "7"), ("127.0.0.1", "10")])
@pytest.mark.parametrize("hours", [5, 24])
def test_a_sign_in_that_the_security_log_drops_first_is_not_told_again(snap, days, source, ltype, hours):
    def moment(at):
        return datetime.fromtimestamp(at, timezone.utc).isoformat()

    def fresh():
        return [e["key"] for e in pc.analyse(snap) if e["kind"] == "remote-logon" and e.get("new")]
    pc, began = threat.Detector(notify=False), days.now
    place = "tunnel" if source == "127.0.0.1" else source
    snap["netLogons"] = [_row(source, when=moment(began - 4), logonType=ltype)]
    snap["rdpEvents"] = [_session(source, when=moment(began - 2))]
    assert fresh() == [f"logon:{place}:alex:{ltype}"]
    days.now = began + hours * 3600 - 3                 # full, or a day later: the other log still has it
    snap["netLogons"] = []
    for _ in range(3):
        assert fresh() == []
        days.now += 30
    # one that only the other log has is told as before
    snap["rdpEvents"] += [_session(source, when=moment(days.now - 600))]
    assert fresh() == [f"logon:{place}:alex:session"]


def test_what_is_remembered_of_the_sign_ins_over_remote_desktop_has_an_end(snap, days):
    pc = threat.Detector(notify=False)
    old = [("192.0.2.1", days.now - 2 * DAY)]
    many = [("192.0.2.2", days.now - n) for n in range(pc.SIGN_INS_KEPT + 50)]
    assert pc._remembered(old, many[:1]) == many[:1]
    assert pc._remembered(many, many) == sorted(many[:pc.SIGN_INS_KEPT], key=lambda one: one[1])


def test_trust_does_not_cover_a_session_taken_up_through_a_tunnel(snap, analyse):
    core.save_allowlist({"ips": ["127.0.0.1"], "users": ["alex"]})
    snap["rdpEvents"] = [_session("127.0.0.1")]
    for _ in range(2):
        (event,) = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
        assert event["severity"] == "critical" and "does not cover Remote Desktop" in event["detail"]


# ------------------------------------------------------ the list of connections
class Clock:
    now = 1_800_000_000.0

    def __call__(self):
        return self.now


PROGRAMS = {1: ("browser", "program files"), 2: ("svchost", "windows"), 3: ("tool", "another folder")}


@pytest.fixture
def rig():
    clock = Clock()
    made = flows.Flows(lambda pid: PROGRAMS.get(pid, (f"p{pid}", "another folder")), clock)
    made.clock = clock
    return made


def groups(rig):
    return rig.view()["groups"]


def test_a_stranger_does_not_choose_to_be_listed_as_outgoing(rig):
    rig.add("udp", "in", 2, MINE, 50000, SERVER, 53)                         # the events did not just begin
    (row,) = groups(rig)
    assert row["direction"] == "in" and row["verdict"]["verdict"] != "safe" and row["guessed"] is False


def test_an_answer_to_a_question_from_before_the_start_is_marked_as_a_guess(rig):
    rig.began()
    rig.clock.now += flows.GUESS_SECONDS - 1
    rig.add("udp", "in", 2, MINE, 50000, SERVER, 53)
    (row,) = groups(rig)
    assert row["direction"] == "out" and row["guessed"] is True and row["port"] == 53
    assert row["verdict"]["verdict"] == "waiting"                            # never safe by a rule
    assert rig.next_batch()["groups"][0]["direction"] == "probably out"
    rig.add("udp", "out", 2, MINE, 50001, SERVER, 53)                        # one that was seen to go out
    assert sorted((g["guessed"], g["verdict"]["verdict"]) for g in groups(rig)) == [(False, "safe"), (True, "asking")]
    rig.clock.now += 1
    rig.add("udp", "in", 2, MINE, 50002, SERVER, 53)
    assert [g["direction"] for g in groups(rig)].count("in") == 1
    rig.save(always=True)
    again = flows.Flows(lambda pid: ("", ""), rig.clock)
    assert sorted(g["guessed"] for g in groups(again)) == [False, False, True]


@pytest.mark.parametrize("local, lport, rport", [
    ("224.0.0.251", 50000, 5353), (MINE, 40000, 53), (MINE, 50000, 50001), (MINE, 50000, 0)])
def test_only_what_looks_like_an_answer_is_guessed_to_be_one(rig, local, lport, rport):
    rig.began()
    rig.add("udp", "in", 1, local, lport, SERVER, rport)
    assert groups(rig)[0]["direction"] == "in" and not groups(rig)[0]["guessed"]


def test_the_guess_is_made_again_when_the_events_are_started_again(monkeypatch):
    began = []
    monkeypatch.setattr(sentinel_app, "_listened_again", float("-inf"))
    monkeypatch.setattr(sentinel_app, "listener",
                        SimpleNamespace(problem=etw.ENDED, stop=lambda: None, start=lambda: True))
    monkeypatch.setattr(sentinel_app.connections, "began", lambda: began.append(1))
    sentinel_app._listen_again()
    assert began == [1]
    sentinel_app.listener.start, sentinel_app._listened_again = lambda: False, float("-inf")
    sentinel_app._listen_again()
    assert began == [1] and sentinel_app.listener.problem == etw.ENDED


def test_one_program_cannot_fill_the_list(rig):
    for port in range(1, 1001):
        rig.add("tcp", "out", 3, MINE, 50000, SERVER, port)
    tool = groups(rig)
    assert len(tool) == flows.MAX_OF_ONE + 1 and rig.unlisted == 0
    (many,) = [g for g in tool if g["port"] == flows.MANY]
    assert many["times"] == 1000 - flows.MAX_OF_ONE and many["service"] == ""
    rig.add("tcp", "in", 3, MINE, 4444, SERVER, 50000)                       # the other way has its own
    assert [g["port"] for g in groups(rig) if g["direction"] == "in"] == [4444]
    rig.save(always=True)
    again = flows.Flows(lambda pid: PROGRAMS[pid], rig.clock)
    again.add("tcp", "out", 3, MINE, 50000, SERVER, 2000)
    assert len(groups(again)) == len(tool) + 1                               # it still counts after a restart


def test_the_last_places_are_for_what_comes_in(rig):
    for pid in range(10, 10 + flows.MAX_GROUPS):
        rig.add("tcp", "out", pid, MINE, 50000, SERVER, 443)
    free = flows.MAX_GROUPS - flows.KEPT_FREE
    assert len(groups(rig)) == free and rig.unlisted == flows.KEPT_FREE
    rig.add("udp", "in", 3, "224.0.0.251", 5353, FRIEND, 5353)               # a call to everyone is not one of those
    assert len(groups(rig)) == free
    view = rig.view()
    assert view["unlistedLately"] is True and view["unlistedAt"] == rig.clock.now
    rig.add("tcp", "in", 3, MINE, 4444, SERVER, 50000)
    assert len(groups(rig)) == free + 1
    rig.clock.now += flows.UNLISTED_SHOWN
    assert rig.view()["unlistedLately"] is False and rig.view()["unlisted"] == flows.KEPT_FREE + 1


def test_what_goes_out_never_takes_the_place_of_what_came_in(rig):
    for port in range(1, 101):
        rig.add("tcp", "in", 3, MINE, port, SERVER, 50000)
    rig.clock.now += 1
    for pid in range(10, 10 + flows.MAX_GROUPS):
        rig.add("tcp", "out", pid, MINE, 50000, SERVER, 443)
    rig.clock.now += flows.OPEN_SECONDS + 1
    rig.add("tcp", "out", 5000, MINE, 50000, SERVER, 443)
    assert sum(g["direction"] == "in" for g in groups(rig)) == 100
    assert any(g["program"] == "p5000" for g in groups(rig))


def test_when_too_many_are_open_the_older_half_is_forgotten(rig, monkeypatch):
    monkeypatch.setattr(flows, "MAX_OPEN", 10)
    for n in range(10):
        rig.clock.now += 1
        rig.add("udp", "out", 1, MINE, 50000 + n, SERVER, 443)
    rig.add("udp", "out", 1, MINE, 50100, SERVER, 443)
    rig.add("udp", "in", 1, MINE, 50009, SERVER, 443)                        # still known: an answer
    assert [g["direction"] for g in groups(rig)] == ["out"] and len(rig._open) == 6


def test_an_address_that_ends_in_255_is_not_everyone(rig):
    rig.snapshot({"localIps": [MINE, "172.16.0.5"],
                  "localNets": [f"{MINE}/24", "172.16.0.5/20", "10.1.1.1/32", "x", None]})
    rig.add("udp", "out", 2, MINE, 137, "192.168.50.255", 137)
    rig.add("udp", "out", 2, MINE, 138, "172.16.15.255", 138)
    rig.add("tcp", "out", 1, MINE, 50000, "172.16.3.255", 22)                # a machine like any other
    rig.add("tcp", "out", 1, MINE, 50000, "10.1.1.1", 23)
    kind = {g["port"]: g["network"] for g in groups(rig)}
    assert kind == {137: "group address", 138: "group address", 22: "local network", 23: "local network"}


def test_who_sent_something_is_one_machine_whatever_its_address_looks_like(rig):
    rig.snapshot({"localIps": [MINE], "localNets": [f"{MINE}/24"]})
    rig.add("udp", "in", 2, MINE, 137, "192.168.50.255", 137)
    (row,) = groups(rig)
    assert row["network"] == "local network" and row["verdict"]["verdict"] != "safe"
    rig.add("udp", "in", 2, "192.168.50.255", 137, FRIEND, 137)              # sent to everyone
    assert sorted(g["verdict"]["verdict"] for g in groups(rig)) == ["safe", "waiting"]


# ------------------------------------------------------ what Windows threw away
class Tracer:
    """advapi32's ControlTraceW, which says how much was lost."""

    def __init__(self):
        self.counts, self.code, self.asked = (0, 0, 0), 0, []

    def ControlTraceW(self, session, name, properties, what):
        self.asked.append(what)
        if what == 0 and self.code == 0:
            made = properties._obj
            made.lost, made.live_lost, made.log_lost = self.counts
        return self.code


@pytest.fixture
def ear():
    made = etw.Listener(lambda *flow: None, lambda: {MINE})
    made._dll, made._session.value = Tracer(), 7
    return made


def test_what_windows_threw_away_is_counted_over_restarts(ear):
    ear.count_lost()
    assert ear.lost == 0
    ear._dll.counts = (5, 2, 1)
    ear.count_lost()
    ear.count_lost()
    assert ear.lost == 8                                                     # not counted twice
    ear._dll.counts = (9, 2, 1)
    ear.stop()
    assert ear.lost == 12 and ear._dll.asked[-1] == 1                        # asked once more before the end
    ear._session.value, ear._dll.counts = 8, (3, 0, 0)
    ear.count_lost()
    assert ear.lost == 15


def test_not_being_told_what_was_lost_changes_nothing(ear):
    ear._dll.code, ear._dll.counts = 4201, (5, 5, 5)
    ear.count_lost()
    assert ear.lost == 0
    ear._session.value = 0
    ear._dll.asked.clear()
    ear.count_lost()
    assert ear._dll.asked == []
    etw.Listener(lambda *flow: None, set).count_lost()             # never started


def test_the_page_is_told_what_was_lost(sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.listener, "lost", 12)
    assert client.get("/api/connections", headers=headers).get_json()["lost"] == 12


# ------------------------------------------------- files that are busy or damaged
class Busy:
    """Reading `name` is refused for as long as `on` is set."""

    def __init__(self, monkeypatch, name):
        self.on, self.tries, real = True, 0, type(core.DATA).read_text

        def read(path, *args, **kwargs):
            if path.name == name and self.on:
                self.tries += 1
                raise PermissionError(13, "used by another process")
            return real(path, *args, **kwargs)
        monkeypatch.setattr(type(core.DATA), "read_text", read)
        monkeypatch.setattr(core.time, "sleep", lambda seconds: None)


def _baseline(**more):
    (core.DATA / "baseline.json").write_text(json.dumps({
        "started": time.time() - 30 * DAY, "peers": {FRIEND: {"days": [int(time.time() // DAY)], "ports": [445],
                                                             "hours": [1], "programs": []}},
        "listeners": {}, "failures": {SERVER: [int(time.time() // DAY)]}, **more}), encoding="utf-8")


def _look(base, *hits):
    return base.look([{"remote": ip, "port": port, "via": "lan", "proc": "demo.exe"} for ip, port in hits], [], set(),
                     set(), frozenset({22}), 49152)


def test_what_was_learned_is_not_thrown_away_because_the_file_was_busy(monkeypatch):
    _baseline()
    before = (core.DATA / "baseline.json").read_bytes()
    busy = Busy(monkeypatch, "baseline.json")
    base = novelty.Baseline()
    assert busy.tries == 3 and "what is normal here" in core.storage_error()
    _look(base, ("192.168.50.10", 80))
    assert (core.DATA / "baseline.json").read_bytes() == before              # nothing written over it
    busy.on = False
    assert [e["meta"]["problem"] for e in _look(base, (SERVER, 80))] == ["new-peer"]
    assert not base.learning and base.peers[FRIEND]["ports"] == [445] and len(base.failures[SERVER]) == 1
    assert core.storage_error() is None
    assert SERVER in json.loads((core.DATA / "baseline.json").read_text(encoding="utf-8"))["peers"]


def test_the_list_of_connections_is_not_thrown_away_either(monkeypatch, rig):
    rig.add("tcp", "out", 1, MINE, 50000, SERVER, 443)
    rig.next_batch()
    rig.save(always=True)
    before = rig.path.read_bytes()
    busy = Busy(monkeypatch, "flows.json")
    again = flows.Flows(lambda pid: PROGRAMS[pid], rig.clock)
    again.add("tcp", "out", 1, MINE, 50009, SERVER, 443)
    again.add("tcp", "out", 3, MINE, 50009, SERVER, 25)
    again.save(always=True)
    rig.clock.now += flows.BATCH_EVERY + 1
    assert rig.path.read_bytes() == before and again.next_batch() is None    # how often the AI was asked is not known
    busy.on = False
    again.snapshot({})
    assert sorted((g["program"], g["times"]) for g in groups(again)) == [("browser", 2), ("tool", 1)]
    assert groups(again)[0]["remotes"] and again.view()["asksLeft"] == flows.BATCHES_PER_DAY - 1
    assert again.next_batch() is not None


@pytest.mark.parametrize("text", ["", "junk", "[]", "[" * 100_000, '{"started": 1'])
@pytest.mark.parametrize("name, begin", [("baseline.json", novelty.Baseline), ("flows.json", flows.Flows)])
def test_a_damaged_file_is_kept_aside_and_said(name, begin, text):
    (core.DATA / name).write_text(text, encoding="utf-8")
    made = begin()
    assert made.readable and not (core.DATA / name).exists()
    assert (core.DATA / name.replace(".", ".damaged.")).read_text(encoding="utf-8") == text
    assert "was damaged, so it was begun again" in core.storage_error() and "installer" not in core.storage_error()


def test_a_damaged_file_that_cannot_be_moved_is_not_written_over(monkeypatch):
    (core.DATA / "baseline.json").write_text("junk", encoding="utf-8")

    def refuse(*args):
        raise PermissionError(13, "Access is denied")
    monkeypatch.setattr(core.os, "replace", refuse)
    base = novelty.Baseline()
    assert not base.readable and "cannot read what is normal here" in core.storage_error()


def test_a_file_that_is_not_there_is_a_first_start():
    assert novelty.Baseline().readable and flows.Flows().readable and core.storage_error() is None


# --------------------------------------------- somebody trying one port after another
@pytest.fixture
def day(monkeypatch):
    now = SimpleNamespace(t=1_800_000_000.0)
    monkeypatch.setattr(novelty.time, "time", lambda: now.t)
    return now


def test_a_scan_does_not_become_normal(day):
    base = novelty.Baseline()
    _look(base, (FRIEND, 445))
    day.t += novelty.LEARN_SECONDS + 1
    found = [_look(base, (FRIEND, port)) for port in (8000, 8001, 8002, 8003, 8004)]
    assert "slow-scan" in {e["meta"]["problem"] for e in found[-1]}
    assert base.peers[FRIEND]["ports"] == [445]                              # and the four before are forgotten
    _look(base, (FRIEND, 8005), (SERVER, 1), (SERVER, 2), (SERVER, 3), (SERVER, 4), (SERVER, 5), (SERVER, 6))
    assert base.peers[FRIEND]["ports"] == [445] and SERVER not in base.peers
    again = novelty.Baseline()                                               # nor by a restart
    _look(again, (FRIEND, 8006))
    assert again.peers[FRIEND]["ports"] == [445]


def test_a_neighbour_that_uses_many_ports_every_day_is_learned_in_the_end(day):
    base, said = novelty.Baseline(), []
    for _day in range(6):
        for _ in range(3):
            said.append({e["meta"]["problem"] for e in _look(base, *[(FRIEND, 8000 + n) for n in range(6)])})
            day.t += 3600
        day.t += DAY - 3 * 3600
    assert "slow-scan" in said[0] and set(base.peers[FRIEND]["ports"]) == set(range(8000, 8006))
    assert said[-1] == set()


@pytest.mark.parametrize("local, said", [("127.0.0.1", False), ("0.0.0.0", True)])
def test_what_this_pc_asks_is_no_scan_because_a_program_listens_to_itself_at_the_same_port(snap, local, said):
    """Five answers of a name server on 2.0.0 and 2.0.1: "8.8.8.8 is trying one port after another"."""
    det, events = threat.Detector(notify=False), []
    for port in range(63057, 63063):
        snap["tcp"] = [{"state": "Listen", "local": local, "lport": port, "pid": 5, "proc": "a test"},
                       {"state": "Established", "local": LAN_IP, "lport": port, "remote": "8.8.8.8", "rport": 443,
                        "pid": 9, "proc": "chrome"}]
        events = det.analyse(copy.deepcopy(snap))
    assert any("one port after another" in e["title"] for e in events) is said


# ------------------------------------------------- settings on OpenVPN's command line
EXE = "C:\\Program Files\\OpenVPN\\bin\\openvpn.exe"
FOLDER = "C:\\Users\\sam\\OpenVPN\\config"


def _vpn(command, lines=(["client"], ["remote", "vpn.example.net", "1194"]), **process):
    snap = core.normalise_snapshot({"ok": True, "openvpnProcesses": [
        {"pid": 5, "path": EXE, "commandLine": f'"{EXE}" {command}', **process}], "openvpnConfigs": [
        {"folder": "user", "name": "office", "file": "office\\office.ovpn", "path": f"{FOLDER}\\office\\office.ovpn",
         "lines": [list(line) for line in lines], "blocks": [], "tooBig": False, "unreadable": False}]})
    return vpn.openvpn_configs(snap)


# what OpenVPN's own window and its service add
GUI = ('--log "C:\\Users\\sam\\OpenVPN\\log\\office.log" --config "office.ovpn" '
       '--setenv IV_GUI_VER "OpenVPN GUI 11.51" '
       '--setenv IV_SSO openurl,webauth,crtext --service 1f40000025cc 0 --auth-retry interact '
       '--management 127.0.0.1 25340 stdin --management-query-passwords --management-hold '
       '--pull-filter ignore route-method')


def test_what_openvpns_own_window_adds_leaves_a_client_a_client():
    (row,) = _vpn(GUI)
    assert (row["role"], row["running"], row["reason"]) == ("client", True, None)
    assert row["management"] == {"address": "127.0.0.1", "port": 25340, "password": True, "network": False}


@pytest.mark.parametrize("more", ["--mode server --tls-server", "--server 10.9.0.0 255.255.255.0",
                                  "--setenv opt server 10.9.0.0 255.255.255.0",
                                  '--mo"de" server', '--mode"" server', '"--mo"de server', '--mode se"rver"',
                                  '--server"" 10.9.0.0 255.255.255.0', "--mode\tserver",
                                  # not a setting to OpenVPN, which goes on without it
                                  "--mode server --setenv opt mode p2p x"])
@pytest.mark.parametrize("place", ["{} --config office.ovpn", "--config office.ovpn {}"])
def test_a_client_turned_into_a_server_on_the_command_line_is_a_server(more, place):
    (row,) = _vpn(place.format(more))
    assert row["role"] == "server" and row["clientAuth"] == "certificate"


@pytest.mark.parametrize("more", ['--log "a"" b" --mode server "', '--log "a"" --mode server "'])
def test_a_command_that_windows_own_libraries_split_in_two_ways_is_no_proof_of_a_client(more):
    assert all(row["role"] == "unknown" for row in _vpn(f"{more} --config office.ovpn") if row["running"])
    (row,) = _vpn(f"--config office.ovpn {more}")
    assert (row["running"], row["role"], row["reason"]) == (True, "unknown", "command line")


@pytest.mark.parametrize("more", ["--setenv opt re\u00admote decoy.example", "--setenv opt re\x01mote decoy.example",
                                  "--setenv opt remote decoy.example 1194 udp extra"])
def test_what_openvpn_passes_over_on_its_command_line_does_not_make_it_a_client(more):
    (row,) = _vpn(f"--config office.ovpn {more}", (["dev", "tun"],))
    assert (row["running"], row["role"]) == (True, "server")


def test_a_command_line_without_a_program_name_or_with_marks_in_it_is_not_taken_for_a_client():
    for line in (' --mode server --config office.ovpn', 'a"b c" --mode server " --config office.ovpn'):
        snap = core.normalise_snapshot({"ok": True, "openvpnProcesses": [{"pid": 5, "path": EXE, "commandLine": line}],
                                        "openvpnConfigs": [{"folder": "user", "name": "office", "file": "office.ovpn",
                                                            "lines": [["client"], ["remote", "a.example"]]}]})
        assert [r["role"] for r in vpn.openvpn_configs(snap) if r["running"]] == ["unknown"], line


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
@pytest.mark.parametrize("line", [
    f'"{EXE}" {GUI}', "openvpn", "openvpn ", '"C:\\a b\\" --x', '"" --x', 'a --mo"de" server', 'a "--mo"de server',
    'a --server"" 1 2', 'a "" b', 'a "b c" d', 'a "C:\\x\\\\" d', 'a C:\\x\\y \\\\server\\share', 'a b\\"c d\\"',
    'a "b\\"c d" e', 'a "b c', 'a\t--mode\t server', 'a b""c d', 'a "\\\\\\"b" c'])
def test_a_command_line_is_split_as_windows_splits_it(line):
    import ctypes
    split = ctypes.windll.shell32.CommandLineToArgvW
    split.argtypes, split.restype = [ctypes.c_wchar_p, ctypes.c_void_p], ctypes.POINTER(ctypes.c_wchar_p)
    count = ctypes.c_int()
    words = split(line, ctypes.byref(count))
    assert vpn._words(line) == (words[:count.value], True)


def test_a_file_name_with_a_character_that_is_not_shown_is_still_that_file():
    file = "my\u00a0office.ovpn"
    snap = core.normalise_snapshot({"ok": True, "openvpnProcesses": [
        {"pid": 5, "path": EXE, "commandLine": f'openvpn --config "{file}"'}], "openvpnConfigs": [
        {"folder": "user", "name": "my office", "file": file, "lines": [["remote", "a.example"]]}]})
    (row,) = vpn.openvpn_configs(snap)
    assert (row["role"], row["running"]) == ("client", True)


def test_the_last_word_counts_as_in_openvpn():
    server = (["server", "10.8.0.0", "255.255.255.0"], ["port", "1194"], ["verify-client-cert", "require"])
    (row,) = _vpn("--config office.ovpn --port 443 --verify-client-cert none --local 10.0.0.1 --tls-crypt key", server)
    assert (row["port"], row["clientAuth"], row["bind"]) == (443, "none", "10.0.0.1")
    assert row["strangersAnswered"] is False
    (row,) = _vpn("--port 443 --verify-client-cert none --config office.ovpn", server)
    assert (row["port"], row["clientAuth"]) == (1194, "certificate")


@pytest.mark.parametrize("line, lines, role, reason", [
    ("--config other.ovpn --config office.ovpn", (["client"],), "unknown", "includes"),
    ("--config office.ovpn --dev tun", (["client"], ["remote", "a.example"]), "client", None)])
def test_a_second_file_is_not_followed_and_that_is_said(line, lines, role, reason):
    (row,) = _vpn(line, lines)
    assert (row["role"], row["reason"]) == (role, reason)


def test_a_command_too_long_to_read_is_no_proof_of_a_client(analyse, snap):
    (row,) = _vpn("--config office.ovpn --setenv A B", cut=True)
    assert (row["role"], row["reason"]) == ("unknown", "command line")
    (row,) = _vpn("--config office.ovpn --setenv A " + "x" * 3000)            # cut by us
    assert (row["role"], row["reason"]) == ("unknown", "command line")
    (row,) = _vpn("--config office.ovpn --setenv A " + "x" * 1500 + " --mode server")
    assert row["role"] == "server"
    (row,) = _vpn("--config office.ovpn", (["mode", "server"],), cut=True)
    assert row["role"] == "server"
    assert set(vpn.UNREAD_REASONS) == set(threat._UNREAD_WORDS)


def test_a_file_of_the_same_name_elsewhere_is_not_this_file():
    rows = _vpn('--config "C:\\Users\\Public\\office\\office.ovpn"')
    assert [(r["running"], r["reason"]) for r in rows] == [(False, None), (True, "elsewhere")]
    for same in (f"{FOLDER}\\office\\office.ovpn", f"{FOLDER}\\office\\office.ovpn".upper().replace("\\", "/"),
                 "C:\\Users\\SAM~1\\OpenVPN\\config\\office\\office.ovpn", "office\\office.ovpn"):
        (row,) = _vpn(f'--config "{same}"')
        assert row["running"] is True, same
    (row,) = _vpn(f'--cd "{FOLDER}\\office" --config office.ovpn')
    assert row["running"] is True
    assert len(_vpn('--cd "C:\\Users\\Public" --config office.ovpn')) == 2


def test_of_two_copies_the_one_that_lets_others_in_is_shown():
    snap = core.normalise_snapshot({"ok": True, "openvpnProcesses": [
        {"pid": 5, "path": EXE, "commandLine": "openvpn --config office.ovpn"},
        {"pid": 6, "path": EXE, "commandLine": "openvpn --config office.ovpn --mode server"}], "openvpnConfigs": [
        {"folder": "user", "name": "office", "file": "office.ovpn", "lines": [["client"]], "blocks": []}]})
    (row,) = vpn.openvpn_configs(snap)
    assert row["role"] == "server"


# ------------------------------------------------- the block test and a machine inside this PC
def test_a_virtual_machine_on_this_pc_proves_nothing():
    snap = {"localIps": ["172.20.0.1", MINE], "localNets": ["172.20.0.1/20", f"{MINE}/24", "nonsense", None],
            "netAdapters": [{"name": "vEthernet (WSL)", "description": "Hyper-V Virtual Ethernet Adapter",
                             "status": "Up", "ips": ["172.20.0.1"], "defaultRoute": False},
                            {"name": "Wi-Fi", "description": "Wireless", "status": "Up", "ips": [MINE],
                             "defaultRoute": True}]}
    assert prove.on_this_pc("172.20.5.9", snap) == prove.ON_THIS_PC
    assert prove.on_this_pc(FRIEND, snap) == "" and prove.on_this_pc(SERVER, snap) == ""
    assert prove.on_this_pc("172.20.5.9", {}) == ""


def test_the_block_test_asks_that(monkeypatch):
    monkeypatch.setattr(sentinel_app, "_refusal", lambda snap: lambda ip: "")
    monkeypatch.setattr(prove, "on_this_pc", lambda ip, snap: f"no {ip}")
    assert sentinel_app._not_for_the_test(FRIEND) == f"no {FRIEND}"
    monkeypatch.setattr(sentinel_app, "_refusal", lambda snap: lambda ip: "it is trusted")
    assert sentinel_app._not_for_the_test(FRIEND) == "it is trusted"


@windows_only
def test_the_real_structure_has_room_for_the_counters():
    assert etw._Properties.lost.offset == 48 + 10 * 4 and etw._Properties.live_lost.offset == 48 + 13 * 4


# ------------------------------------------------- what the collector sends
def collected(start, end, output, fakes):
    script = (fakes + between(COLLECTOR, "$errors = ", "$elevated = ") + between(COLLECTOR, start, end)
              + "ConvertTo-Json -Depth 5 -Compress -InputObject ([ordered]@{ ok = $true; errors = $errors; "
              + output + " })")
    return core.normalise_snapshot(run(script, {}))


@windows_only
def test_only_addresses_this_pc_really_has_are_its_own():
    rows = ";".join(f"[pscustomobject]@{{ IPAddress = '{ip}'; PrefixLength = {size}; AddressState = '{state}' }}"
                    for ip, size, state in ((MINE, 24, "Preferred"), ("fe80::20%7", 64, "Deprecated"),
                                            ("10.9.9.9", 8, "Tentative"), ("10.9.9.8", 8, "Duplicate"),
                                            ("10.9.9.7", 8, "Invalid")))
    snap = collected("$localIps = @()", "# NetworkCategory names", "localIps = AsArray $localIps; "
                     "localNets = AsArray $localNets", f"function Get-NetIPAddress {{ {rows} }}\n")
    assert snap["localIps"] == [MINE, "fe80::20"] and snap["localNets"] == [f"{MINE}/24", "fe80::20/64"]
    assert not snap["errors"]


@windows_only
def test_a_zerotier_address_that_another_machine_has_is_not_this_pcs():
    rows = ";".join(f"[pscustomobject]@{{ IPAddress = '10.10.10.{n}'; PrefixLength = 24; AddressState = '{state}' }}"
                    for n, state in enumerate(("Preferred", "Deprecated", "Tentative", "Duplicate", "Invalid"), 1))
    snap = collected("$ztInterfaces = NewList", "# " + "-" * 49 + " other VPNs and overlays",
                     "ztInterfaces = AsArray $ztInterfaces",
                     f"$profileByIf = @{{}}; function Get-NetIPAddress {{ {rows} }}\n"
                     "function Get-NetAdapter { [pscustomobject]@{ Name = 'ZeroTier One [1234567890abcdef]'\n"
                     "  ifIndex = 7; InterfaceDescription = 'ZeroTier Virtual Port'; Status = 'Up' } }\n")
    (card,) = snap["ztInterfaces"]
    assert card["ips"] == ["10.10.10.1", "10.10.10.2"] and len(card["nets"]) == 5 and not snap["errors"]


CARDS = """
$allAddrs = @([pscustomobject]@{ IPAddress = '192.168.50.20'; InterfaceIndex = [uint32]11 },
  [pscustomobject]@{ IPAddress = 'fe80::20%11'; InterfaceIndex = [uint32]11 },
  [pscustomobject]@{ IPAddress = '10.0.5.5'; InterfaceIndex = [uint32]12 },
  [pscustomobject]@{ IPAddress = '172.20.0.1'; InterfaceIndex = [uint32]13 },
  [pscustomobject]@{ IPAddress = '10.10.10.20'; InterfaceIndex = [uint32]77 })
function Get-NetAdapter { [pscustomobject]@{ InterfaceDescription = 'ZeroTier Virtual Port'; ifIndex = 77
  Name = 'ZeroTier One [8056c2e21c000001]'; Status = 'Up' } }
function Get-NetIPAddress { [pscustomobject]@{ IPAddress = '10.10.10.20'; PrefixLength = 24 } }
"""
PROFILES = """
function Get-NetConnectionProfile {
  foreach ($p in @(11, 'Public'), @(12, 'DomainAuthenticated'), @(77, 'Private')) {
    [pscustomobject]@{ InterfaceIndex = [uint32]$p[0]; NetworkCategory = $p[1] } } }
"""


@windows_only
@pytest.mark.parametrize("profiles, kinds, over_zerotier, unread", [
    (PROFILES, {MINE: "Public", "fe80::20": "Public", "10.0.5.5": "Domain", "10.10.10.20": "Private"}, "Private", {}),
    ("function Get-NetConnectionProfile { throw 'the service is off' }", {}, None, {"netKinds": "the service is off"}),
    ("function Get-NetConnectionProfile { }", {}, None, {})])
def test_the_collector_says_what_windows_calls_the_network_of_each_address(profiles, kinds, over_zerotier, unread):
    """What Windows does not call anything, such as a virtual switch, is left out."""
    snap = collected("$catToProfile = @{", "# Lookups by key", "netKinds = AsArray $netKinds; "
                     "ztInterfaces = AsArray $ztInterfaces", CARDS + profiles)
    assert {row["ip"]: row["profile"] for row in snap["netKinds"]} == kinds
    (card,) = snap["ztInterfaces"]
    assert (card["nwid"], card["nets"], card["profile"]) == ("8056c2e21c000001", ["10.10.10.20/24"], over_zerotier)
    assert snap["errors"] == unread


@windows_only
def test_in_a_flood_what_is_open_with_another_machine_comes_first():
    fakes = """
$TcpRowLimit = 3; $nwidByIp = @{}; $procNames = @{ 7 = 'demo' }
function ProcPath($id) { '' }
function Conn($state, $remote) { [pscustomobject]@{ State = $state; LocalAddress = '192.168.50.20'; LocalPort = 22
  RemoteAddress = $remote; RemotePort = 50000; OwningProcess = 7 } }
function Get-NetTCPConnection { Conn 'TimeWait' '203.0.113.1'; Conn 'Established' '127.0.0.1'; Conn 'Listen' '0.0.0.0'
  Conn 'SynReceived' '203.0.113.2'; Conn 'Established' '::1'; Conn 'Established' '203.0.113.9'
  Conn 'CloseWait' '203.0.113.8' }
"""
    snap = collected("$tcp = NewList", "$udp = NewList", "tcp = AsArray $tcp; counts = AsArray $tcpRemoteCounts", fakes)
    assert [r["remote"] for r in snap["tcp"] if r["state"] != "Listen"][:2] == ["203.0.113.9", "203.0.113.8"]
    assert sorted(r["state"] == "Listen" for r in snap["tcp"]) == [False, False, False, True]
    assert not snap["errors"]


@windows_only
def test_the_collector_sends_how_good_each_default_route_is():
    fakes = """
$allAddrs = @(); $vpnConnections = @()
function Route($prefix, $i, $own, $card) { [pscustomobject]@{ DestinationPrefix = $prefix; ifIndex = [uint32]$i
  RouteMetric = [uint16]$own; InterfaceMetric = [uint32]$card } }
function Get-NetRoute { Route '0.0.0.0/0' 1 9000 25; Route '0.0.0.0/0' 1 0 25; Route '0.0.0.0/0' 1 256 25
  Route '::/0' 2 1 1; Route '0.0.0.0/1' 3 0 5; Route '128.0.0.0/1' 3 0 5; Route '0.0.0.0/0' 3 0 5
  Route '0.0.0.0/1' 4 0 5; Route '192.0.2.0/24' 5 0 5 }
function Get-NetAdapter { foreach ($n in 1..5) {
  [pscustomobject]@{ Name = "a$n"; InterfaceDescription = 'x'; Status = 'Up'; ifIndex = [uint32]$n } } }
"""
    snap = collected("$defaultRouteIf = @{}", "$runningServices = NewList", "netAdapters = AsArray $netAdapters", fakes)
    assert [(a["defaultRoute"], a["defaultMetric"]) for a in snap["netAdapters"]] == [
        (True, 25), (True, None), (True, -1), (False, None), (False, None)]
    assert not snap["errors"]


@windows_only
@pytest.mark.parametrize("answer, installed, noted", [
    # Windows' own answer for a service that is not there, in whatever language
    ("Microsoft.PowerShell.Management\\Get-Service no-such-service-here -EA Stop", False, False),
    ("throw 'the RPC server is unavailable'", True, True), ("[pscustomobject]@{ Status = '' }", True, True),
    ("[pscustomobject]@{ Status = 'Stopped' }", True, False)])
def test_a_zerotier_that_windows_says_nothing_of_is_not_called_absent(answer, installed, noted):
    snap = collected("$zt = [ordered]@{", "# " + "-" * 67 + " sockets", "zt = $zt",
                     f"function Get-Service {{ {answer} }}\n")
    assert snap["zt"]["installed"] is installed and ("zt" in snap["errors"]) is noted
    assert not noted or "could not be read" in snap["errors"]["zt"]


@windows_only
def test_a_long_command_line_says_that_it_was_cut():
    fakes = """
function Get-CimInstance {
  foreach ($n in 10, 3000) { [pscustomobject]@{ ProcessId = $n; ExecutablePath = 'x'; CommandLine = 'a' * $n } }
}
"""
    snap = collected("$openvpnProcesses = NewList", "# Each WireGuard tunnel",
                     "openvpnProcesses = AsArray $openvpnProcesses", fakes)
    assert [(len(r["commandLine"]), r["cut"]) for r in snap["openvpnProcesses"]] == [(10, False), (2000, True)]


# Events as the two logs hold them: a number, a time, and fields that are known by their place only
LOGS = r"""
$LogonLookbackMinutes = 1440; $MaxEvents = 400; $elevated = $true
function Happened($number, $id, $count, $fields) {
  $values = @(0..($count - 1) | ForEach-Object { [pscustomobject]@{ Value = "field $_" } })
  foreach ($n in $fields.Keys) { $values[$n].Value = $fields[$n] }
  [pscustomobject]@{ RecordId = $number; Id = $id; Properties = $values; Message = "event $id"
                     TimeCreated = (Get-Date '2030-01-01T12:00:00').AddSeconds($number) }
}
function Get-WinEvent($LogName, $FilterXPath, $FilterHashtable, $MaxEvents, $ErrorAction) {
  if ($FilterHashtable) {
    Happened 5 25 3 @{ 0 = 'TESTPC\alex'; 1 = 2; 2 = '::%16777216' }
    Happened 4 23 2 @{ 0 = 'TESTPC\alex'; 1 = 2 }
    Happened 3 21 3 @{ 0 = 'TESTPC\alex'; 1 = 1; 2 = 'LOCAL' }
  } elseif ($FilterXPath -like '*4625*') {
    Happened 2 4625 21 @{ 5 = 'sam'; 10 = 2; 19 = '127.0.0.1'; 20 = 0 }
  } elseif ($FilterXPath -like "*'7'*") {
    Happened 1 4624 27 @{ 5 = 'alex'; 8 = 7; 18 = '::1'; 19 = 0 }
  }
}
"""


@windows_only
def test_the_logs_are_read_so_that_a_tunnel_is_told_from_the_keyboard(analyse):
    snap = collected("$failedLogons = NewList", "# " + "-" * 68 + " SMB",
                     "failedLogons = AsArray $failedLogons; netLogons = AsArray $netLogons; "
                     "rdpEvents = AsArray $rdpEvents", LOGS)
    assert not snap["errors"]
    (failed,), (unlock,) = snap["failedLogons"], snap["netLogons"]
    assert (failed["user"], failed["srcIp"], failed["srcPort"], failed["logonType"]) == ("sam", "127.0.0.1", "0", "2")
    assert (unlock["user"], unlock["srcIp"], unlock["srcPort"], unlock["logonType"]) == ("alex", "::1", "0", "7")
    assert [(r["id"], r["kind"], r["user"], r["address"]) for r in snap["rdpEvents"]] == [
        (5, "reconnect", "TESTPC\\alex", "::%16777216"), (4, "logoff", "TESTPC\\alex", ""),
        (3, "logon", "TESTPC\\alex", "LOCAL")]
    (event,) = [e for e in analyse(snap) if e["kind"] == "remote-logon"]
    assert event["severity"] == "critical" and event["key"] == "logon:tunnel:alex:session"
    snap["rdpEvents"] = snap["rdpEvents"][1:]
    assert not [e for e in analyse(snap) if e["kind"] == "remote-logon"]


@windows_only
def test_other_sign_ins_cannot_push_a_remote_desktop_one_out_of_the_reading():
    rows = [f"'{n} 3 {FRIEND} 1'" for n in range(9, 1, -1)] + [f"'1 10 {SERVER} 1'"]
    # and without an account: the last ones, from this PC itself, and with no address
    rows += [f"'{n} 3 {FRIEND} 7'" for n in range(19, 11, -1)] + ["'11 3 ::1 7'", "'10 3 - 7'"]
    fakes = "$LogonLookbackMinutes = 1440; $MaxEvents = 5; $elevated = $true\n$rows = " + ", ".join(rows) + r"""
$log = New-Object Xml.XmlDocument
$log.LoadXml('<Log>' + (-join @($rows | ForEach-Object {
  $nr, $type, $from, $who = $_ -split ' '
  if ($who -eq '7') { $who = 'S-1-5-7' } else { $who = 'S-1-5-21-1' }
  "<Event><System><EventID>4624</EventID><Nr>$nr</Nr></System><EventData><Data Name='TargetUserSid'>$who</Data>" +
  "<Data Name='LogonType'>$type</Data><Data Name='IpAddress'>$from</Data></EventData></Event>" })) + '</Log>')
function Get-WinEvent($LogName, $FilterXPath, $MaxEvents, $ErrorAction) {
  $asked = $FilterXPath -replace ' and TimeCreated\[[^\]]*\]'
  $rows = @($log.DocumentElement.SelectNodes($asked) | Select-Object -First $MaxEvents)
  if (-not $rows) { throw (New-Object Management.Automation.ErrorRecord((New-Object Exception 'none'),
    'NoMatchingEventsFound', 'ObjectNotFound', $null)) }
  foreach ($e in $rows) {
    $values = @(0..20 | ForEach-Object { [pscustomobject]@{ Value = '-' } })
    $values[4].Value, $values[8].Value, $values[18].Value = @($e.EventData.Data | ForEach-Object { $_.'#text' })
    [pscustomobject]@{ RecordId = $e.System.Nr; TimeCreated = Get-Date; Properties = $values }
  }
}
"""
    snap = collected("$failedLogons = NewList", "# " + "-" * 65 + " RDP log",
                     "netLogons = AsArray $netLogons; logonEventsCapped = $logonEventsCapped", fakes)
    assert not snap["errors"]
    assert {(r["id"], r["logonType"], r["srcIp"], r["nameless"]) for r in snap["netLogons"]} == {
        (1, "10", SERVER, False), *((n, "3", FRIEND, False) for n in range(5, 10)),
        *((n, "3", FRIEND, True) for n in range(15, 20))}
    assert snap["logonEventsCapped"] == {"failed": False, "succeeded": True, "cap": 5}


@windows_only
def test_sign_ins_with_a_key_are_read_and_not_the_tasks_that_look_like_them():
    ours = collected("$windowsDir = ", "function Test-OutsideWindows", "own = $windowsDir", "")["own"]
    rows = [(9, 4, "S-1-5-18", "-", f"{ours}\\System32\\svchost.exe"), (8, 3, "S-1-5-18", "-", "C:\\a\\other.exe"),
            (7, 3, "S-1-5-18", "-", f"{ours.upper()}\\System32\\OpenSSH\\sshd.exe"),
            (6, 4, "S-1-5-18", "-", "D:\\Tools\\sshd-session.exe"), (5, 3, "S-1-5-18", FRIEND, "C:\\a\\sshd.exe"),
            (4, 5, "S-1-5-18", "-", "C:\\a\\sshd.exe"), (3, 3, "S-1-5-21-1", "-", "C:\\a\\sshd.exe")]
    log = "".join(
        f"<Event><System><EventID>4624</EventID><Nr>{n}</Nr></System><EventData>"
        f"<Data Name='SubjectUserSid'>{who}</Data>"
        f"<Data Name='TargetUserSid'>S-1-5-21-1</Data><Data Name='LogonType'>{kind}</Data>"
        f"<Data Name='ProcessName'>{path}</Data><Data Name='IpAddress'>{source}</Data></EventData></Event>"
        for n, kind, who, source, path in rows)
    fakes = f"$LogonLookbackMinutes = 1440; $MaxEvents = 3; $elevated = $true\n$rows = \"<Log>{log}</Log>\"" + r"""
$log = New-Object Xml.XmlDocument
$log.LoadXml($rows)
function Get-WinEvent($LogName, $FilterXPath, $MaxEvents, $ErrorAction) {
  $asked = $FilterXPath -replace ' and TimeCreated\[[^\]]*\]'
  foreach ($e in @($log.DocumentElement.SelectNodes($asked) | Select-Object -First $MaxEvents)) {
    $values = @(0..20 | ForEach-Object { [pscustomobject]@{ Value = '-' } })
    $values[0].Value, $values[4].Value, $values[8].Value, $values[17].Value, $values[18].Value =
      @($e.EventData.Data | ForEach-Object { $_.'#text' })
    [pscustomobject]@{ RecordId = $e.System.Nr; TimeCreated = Get-Date; Properties = $values }
  }
}
"""
    snap = collected("$failedLogons = NewList", "# " + "-" * 65 + " RDP log",
                     "netLogons = AsArray $netLogons; logonEventsCapped = $logonEventsCapped", fakes)
    assert not snap["errors"] and snap["logonEventsCapped"]["succeeded"] is False
    assert [(r["id"], r["logonType"], r["process"], r["remoteCaller"]) for r in snap["netLogons"]] == [
        (5, "3", "sshd.exe", False), (7, "3", "sshd.exe", False), (6, "4", "sshd-session.exe", False)]


# ------------------------------------------------- sign-ins that no check has read
def test_sign_ins_that_no_check_has_read_are_said_to_be_missing(snap):
    core.save_allowlist({"ips": [FRIEND]})
    when = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())

    def check(detector, first, last, **errors):
        """One check that finds the network sign-ins numbered first to last, and reads five at most."""
        rows = [{"id": n, "srcIp": FRIEND, "user": "sam", "logonType": "3", "time": when}
                for n in range(last, first - 1, -1)][:5]
        snap.update(netLogons=rows, errors=errors,
                    logonEventsCapped={"failed": False, "succeeded": len(rows) == 5, "cap": 5})
        found = [e for e in detector.analyse(snap) if e["kind"] == "log-limit"]
        assert "still alert" not in str(found)
        return [bool(e.get("new")) for e in found if e["severity"] == "warning"]

    detector = threat.Detector(notify=False)
    assert check(detector, 1, 9) == []              # the first check: there is nothing it can have missed since
    assert check(detector, 1, 12) == []             # all since then were read
    assert check(detector, 1, 0, securityLog="busy") == []
    assert check(detector, 1, 16) == []             # nor is a check that could not read them taken for an empty log
    assert check(detector, 1, 22) == [True]         # 17 was never read
    assert check(detector, 1, 23) == [False]        # said once, and still on the page
    quiet = threat.Detector(notify=False)
    assert check(quiet, 1, 0) == []
    assert check(quiet, 1, 9) == [True]             # there were none before: 1 to 4 were never read


def test_a_sign_in_with_a_key_hides_no_others_that_were_not_read(snap):
    core.save_allowlist({"ips": [FRIEND], "users": ["sam"]})
    when, detector = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), threat.Detector(notify=False)
    keyed = {"id": 9, "srcIp": "-", "user": "sam", "logonType": "3", "time": when, "process": "sshd.exe",
             "remoteCaller": False}
    said = []
    for first in (1, 20):                           # it is read by itself, so it is there both times
        snap.update(netLogons=[*({"id": n, "srcIp": FRIEND, "user": "sam", "logonType": "3", "time": when}
                                 for n in range(first, first + 5)), keyed],
                    logonEventsCapped={"failed": False, "succeeded": True, "cap": 5})
        said.append([e["severity"] for e in detector.analyse(snap) if e["kind"] == "log-limit"])
    assert "warning" not in said[0] and "warning" in said[1]


def test_sign_ins_with_a_key_that_no_check_has_read_are_said_to_be_missing(snap):
    core.save_allowlist({"ips": [], "users": ["sam"]})

    def check(detector, keyed, others=()):
        when = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        rows = [{"id": n, "srcIp": "-", "user": "sam", "logonType": "3", "time": when, "process": "sshd.exe",
                 "remoteCaller": False} for n in keyed]
        rows += [{"id": n, "srcIp": FRIEND, "user": "sam", "logonType": "3", "time": when} for n in others]
        snap.update(netLogons=rows, logonEventsCapped={"failed": False, "succeeded": False, "cap": 5})
        return [e["meta"]["which"] for e in detector.analyse(snap) if e["kind"] == "log-limit"]

    detector = threat.Detector(notify=False)
    assert check(detector, range(1, 6), [30]) == []
    assert check(detector, range(3, 8), [30]) == []                     # 5 was read before
    assert check(detector, range(8, 12), [30]) == []                    # four: that was all there is
    assert check(detector, range(20, 25), [30]) == ["missed"]


def test_sessions_without_an_account_are_counted_by_themselves_when_some_were_not_read(snap):
    core.save_allowlist({"ips": [FRIEND]})

    def check(detector, named, nameless):
        when = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        rows = [{"id": n, "srcIp": FRIEND, "user": "x", "logonType": "3", "time": when, "nameless": kind}
                for kind, numbers in ((False, named), (True, nameless)) for n in numbers]
        snap.update(netLogons=rows, logonEventsCapped={"failed": False, "succeeded": False, "cap": 5})
        return [e["meta"]["which"] for e in detector.analyse(snap) if e["kind"] == "log-limit"]

    detector = threat.Detector(notify=False)
    assert check(detector, range(1, 3), range(11, 16)) == []
    assert check(detector, range(1, 3), range(14, 19)) == []            # 15 was read before
    assert check(detector, range(20, 23), range(15, 20)) == []          # seven in all, but not five of a kind new
    assert check(detector, range(20, 23), range(31, 36)) == ["missed"]


# ------------------------------------------------- this PC under an address it had before
def moved(snap, detector, *times, now_at="10.20.30.40"):
    """What is found about sign-ins from the address this PC had, once it has another one."""
    rows = [{"id": n, "srcIp": MINE, "user": "owner", "logonType": "3", "workstation": "TESTPC",
             "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(at))} for n, at in enumerate(times)]
    snap.update(localIps=[now_at, "127.0.0.1"], failedLogons=rows, netLogons=rows[:1])
    return [e for e in detector.analyse(snap) if e["kind"] in ("failed-logon", "remote-logon", "unusual")]


def test_what_this_pc_did_under_an_earlier_address_is_still_its_own(snap):
    then = time.time() - 3 * 3600
    at_home = moved(snap, threat.Detector(notify=False), *[then] * 6, now_at=MINE)
    assert [(e["severity"], e["meta"]["origin"]) for e in at_home] == [("info", "self")]
    away = threat.Detector(notify=False)                            # the PC was off on the way
    (event,) = moved(snap, away, *[then] * 6)
    assert (event["severity"], event["meta"]["origin"], event["source"]) == ("info", "self", None)
    assert f"{MINE} was this PC's own address then" in event["detail"]
    assert away.baseline.failures == {}
    # whoever has the address now is somebody else
    found = moved(snap, away, *[then] * 6, *[then + 3600] * 5)
    assert sorted((e["severity"], e["meta"]["origin"], e["meta"]["count"]) for e in found) == [
        ("critical", "remote", 5), ("info", "self", 6)]


# ------------------------------------------------- where this PC was when somebody came in
def been(snap, detector, place, *times, errors=(), now_at=MINE):
    """A look from `place` ("Public", "Private" or none). Returns at which of these times a stranger opened a session
    without an account, as the program tells it. Everybody and everywhere has the same addresses."""
    rows = [{"id": n, "srcIp": MINE[:-2] + str(100 + n), "user": "ANONYMOUS LOGON", "logonType": "3", "nameless": True,
             "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(at))} for n, at in enumerate(times)]
    snap.update(localIps=[now_at, "127.0.0.1"], localNets=[f"{now_at}/24"], netLogons=rows, failedLogons=[],
                netKinds=[{"ip": now_at, "profile": place}] if place else [], errors=dict.fromkeys(errors, "not read"))
    told = {e["source"]: e for e in detector.analyse(snap) if e["kind"] == "remote-logon"}
    assert all("a neighbour in a network that Windows has as a public one," in e["detail"] for e in told.values())
    return [times[int(source.rsplit(".", 1)[1]) - 100] for source in told]


@pytest.fixture
def days(monkeypatch):
    """The program's clock, with which the days of a test pass."""
    held = SimpleNamespace(now=float(int(time.time())))
    monkeypatch.setattr(threat.time, "time", lambda: held.now)
    # what is found is written down with the time it has by then: a check takes a while
    monkeypatch.setattr(threat, "_now", lambda: datetime.fromtimestamp(held.now + 2, timezone.utc).isoformat())
    return held


@pytest.mark.parametrize("off", [False, True])
@pytest.mark.parametrize("in_the_cafe", [MINE, MINE[:-2] + "33"])
def test_who_came_in_at_home_is_no_stranger_in_the_cafe_and_the_other_way_round(snap, days, off, in_the_cafe):
    pc = threat.Detector(notify=False)
    evening = days.now
    assert been(snap, pc, "Private", evening - 60) == []
    days.now += 10 * 3600
    if off:
        pc = threat.Detector(notify=False)
    before_the_look = days.now - 5
    assert been(snap, pc, "Public", evening - 60, before_the_look, now_at=in_the_cafe) == [before_the_look]
    days.now += 3600
    assert been(snap, pc, "Public", evening - 60, before_the_look, days.now, now_at=in_the_cafe) == [
        before_the_look, days.now]
    left = days.now
    days.now += 3600                                         # and home again
    if off:
        pc = threat.Detector(notify=False)
    assert been(snap, pc, "Private", evening - 60, before_the_look, left, days.now - 5) == [before_the_look, left]


@pytest.mark.parametrize("hours, told", [((-5, -3, -1), 0), ((2, 4, 6), 1)])
def test_mistyped_passwords_at_home_are_not_slow_guessing_in_the_cafe(snap, days, hours, told):
    """One failure each from three neighbours is enough in a public network and not at home, by where it was then."""
    pc = threat.Detector(notify=False)
    been(snap, pc, "Private")
    left = days.now
    days.now += 9 * 3600
    been(snap, pc, "Public")
    snap.update(netLogons=[], failedLogons=[
        {"id": 90 + n, "srcIp": MINE[:-2] + str(150 + n), "user": "owner", "logonType": "3", "workstation": "OTHER",
         "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(left + 3600 * hour))}
        for n, hour in enumerate(hours)])
    assert len([e for e in pc.analyse(snap) if e["key"] == "fail:many"]) == told


def test_the_neighbours_of_a_public_network_are_no_neighbours_once_this_pc_has_left_it(snap, days):
    pc = threat.Detector(notify=False)
    been(snap, pc, "Public")
    days.now += 3600
    been(snap, pc, "Private", now_at="10.9.9.20")
    days.now += 60
    row = {"id": 1, "srcIp": FRIEND, "user": "ANONYMOUS LOGON", "logonType": "3", "nameless": True}
    for at, door in ((days.now, "from another network"), (days.now - 5000, "a neighbour in a network")):
        snap["netLogons"] = [dict(row, time=time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(at)))]
        [event] = [e for e in pc.analyse(snap) if e["kind"] == "remote-logon"]
        assert door in event["detail"]
    # nor is one with an address of the internet near, after a public network that gives such addresses out
    pc.own_before.moves = [(0.0, frozenset({"198.51.100.20"})), (days.now - 60, frozenset())]
    assert pc._context(snap).near("198.51.100.77") is False
    assert pc._context(dict(snap, localIps=["198.51.100.20"])).near("198.51.100.77") is True


def next_door(snap, detector, days, place, own, *hosts):
    """These neighbours open a session without an account just now, as they do all day. Returns who is told as new."""
    snap.update(localIps=[*own, "127.0.0.1"], localNets=[f"{ip}/24" for ip in own], failedLogons=[], errors={},
                netKinds=[{"ip": ip, "profile": place} for ip in own], netLogons=[
                    {"id": int(days.now) + n, "srcIp": MINE[:-2] + str(host), "user": "ANONYMOUS LOGON",
                     "logonType": "3", "nameless": True,
                     "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(days.now))}
                    for n, host in enumerate(hosts)])
    return [int(e["source"].rsplit(".", 1)[1]) for e in detector.analyse(snap)
            if e["kind"] == "remote-logon" and e.get("new")]


@pytest.mark.parametrize("restarts", [False, True])
def test_a_home_that_windows_has_as_public_hears_of_each_pc_once_a_day(snap, days, restarts):
    pc, told = threat.Detector(notify=False), []
    for hour in range(49):
        told += [(hour, host) for host in next_door(snap, pc, days, "Public", [MINE], 101, 102, 103)]
        if restarts and hour % 5 == 4:
            pc = threat.Detector(notify=False)
        days.now += 3600
    # after a restart the day counts from when the check wrote it down, two seconds later than it looked
    assert told == [(hour, host) for hour in ((0, 25) if restarts else (0, 24, 48)) for host in (101, 102, 103)]


@pytest.mark.parametrize("restarts", [False, True])
def test_in_the_next_public_network_somebody_else_has_that_address(snap, days, restarts):
    pc, cafe = threat.Detector(notify=False), MINE[:-2] + "33"
    told = []
    for place in ([MINE], [MINE], [cafe], [cafe], [MINE], [MINE, "10.0.5.5"], [MINE]):
        told.append(next_door(snap, pc, days, "Public", place, 101))
        if restarts:
            pc = threat.Detector(notify=False)
        days.now += 3600
    assert told == [[101], [], [101], [], [101], [], []]        # a second card in another network changes nothing


def test_the_day_begins_anew_with_the_telling_in_another_network(snap, days):
    pc, cafe, told = threat.Detector(notify=False), MINE[:-2] + "33", []
    for hours, own in ((0, MINE), (20, cafe), (5, cafe), (18, cafe), (2, cafe)):
        days.now += hours * 3600
        told.append(next_door(snap, pc, days, "Public", [own], 101))
    assert told == [[101], [101], [], [], [101]]


def test_a_log_that_lost_its_newest_part_tells_nothing_twice(snap, days):
    pc, cafe = threat.Detector(notify=False), MINE[:-2] + "33"
    assert next_door(snap, pc, days, "Public", [MINE], 101) == [101]
    earlier = snap["netLogons"]
    days.now += 3600
    assert next_door(snap, pc, days, "Public", [cafe], 101) == [101]
    for _ in range(3):
        days.now += 60
        snap["netLogons"] = earlier
        assert [e for e in pc.analyse(snap) if e["kind"] == "remote-logon" and e.get("new")] == []


def test_whoever_asks_to_be_reminded_is_reminded_also_after_a_restart(snap, days, monkeypatch):
    def in_use(*more):
        raise OSError("in use")
    assert next_door(snap, threat.Detector(notify=False), days, "Public", [MINE], 101, 102) == [101, 102]
    for ask, told in ((lambda pc: None, []), (lambda pc: pc.forget(MINE[:-2] + "101"), [101]),
                      (lambda pc: pc.forget_all(), [101, 102])):
        days.now += 60
        pc = threat.Detector(notify=False)
        ask(pc)
        assert next_door(snap, pc, days, "Public", [MINE], 101, 102) == told
    days.now += 60
    monkeypatch.setattr(core, "read_events", in_use)
    assert next_door(snap, threat.Detector(notify=False), days, "Public", [MINE], 101, 102) == [101, 102]


@pytest.mark.parametrize("change, quiet", [
    ({}, True), ({"unverified": True}, False), ({"ts": None}, False), ({"ts": "2999-01-01T00:00:00+00:00"}, False),
    ({"meta": None}, False), ({"meta": {"nameless": True}}, False), ({"meta": {"newestAt": 5.0}}, False),
    ({"severity": "info"}, False)])
def test_only_what_the_history_surely_says_keeps_a_neighbour_quiet(snap, days, change, quiet):
    next_door(snap, threat.Detector(notify=False), days, "Public", [MINE], 101)
    [line] = [e for e in core.read_events() if e["kind"] == "remote-logon"]
    core.ALERTS_LOG.write_text(json.dumps({**line, **change}) + "\n", encoding="utf-8")
    days.now += 60
    assert next_door(snap, threat.Detector(notify=False), days, "Public", [MINE], 101) == ([] if quiet else [101])


def test_the_warning_says_first_what_to_do_in_a_cafe_and_at_home(snap, days):
    next_door(snap, pc := threat.Detector(notify=False), days, "Public", [MINE], 101)
    [event] = [e for e in pc.analyse(snap) if e["kind"] == "remote-logon"]
    first = event["detail"][:400]                               # what a notification holds
    assert first.index("In a cafe") < first.index("block this address") < first.index("At home")
    assert "most likely another device of yours" in first and "Block it only if none of yours has it" in first
    assert "do not know this address, block it" not in event["detail"]
    assert "In a private one you are not, but there Windows also lets more through" in event["detail"]


def test_a_network_that_is_gone_for_a_moment_or_was_not_read_is_no_move(snap, days):
    pc = threat.Detector(notify=False)
    been(snap, pc, "Private")
    arrived = days.now = days.now + 60
    been(snap, pc, "Public")
    for place, errors in ((None, ()), ("Private", ["netKinds"]), ("Private", ["localIps"]), ("Public", ())):
        days.now += 60
        been(snap, pc, place, errors=errors)
    assert len(pc.own_before.moves) == 2
    assert been(snap, pc, "Public", arrived - 61, arrived, days.now) == [arrived, days.now]


def test_the_first_look_takes_the_whole_log_for_that_of_a_public_network(snap, days):
    """Nobody knows where this PC was before, and one too many is better than one too few."""
    hours_ago = days.now - 5 * 3600
    (core.DATA / "own_addresses.json").write_text(json.dumps({MINE: days.now - 60}), encoding="utf-8")      # by 2.3.0
    assert been(snap, threat.Detector(notify=False), "Public", hours_ago) == [hours_ago]


@pytest.mark.parametrize("damage", [
    None, 5, [], {}, {"looked": 1.0}, {"looked": "x", "moves": []}, {"looked": 1.0, "moves": [[1.0]]},
    {"looked": 1.0, "moves": [["x", []]]}, {"looked": 1.0, "moves": [[5.0, []]]},
    {"looked": 9e12, "moves": [[0.0, []]]}, {"looked": 1.0, "moves": [[1.0, 7]]}])
def test_a_damaged_note_of_where_this_pc_was_makes_strangers_of_all(snap, days, damage):
    (core.DATA / "own_addresses.json").write_text(json.dumps({"public": damage}), encoding="utf-8")
    pc = threat.Detector(notify=False)
    assert been(snap, pc, "Public", days.now - 3600) == [days.now - 3600]
    assert pc.own_before.moves == [(0.0, {MINE})]


def test_a_clock_put_back_makes_strangers_of_all(snap, days):
    pc = threat.Detector(notify=False)
    been(snap, pc, "Private")
    days.now -= 5 * 3600
    assert been(snap, pc, "Public", days.now - 3600) == [days.now - 3600]


def test_where_this_pc_was_is_kept_for_two_days_and_written_only_now_and_then(snap, days, monkeypatch):
    written, write = [], core._atomic_write
    monkeypatch.setattr(core, "_atomic_write", lambda path, text: (
        written.append(json.loads(text)) if path.name == "own_addresses.json" else None, write(path, text)))
    pc = threat.Detector(notify=False)
    for _ in range(30):
        been(snap, pc, "Private")
        days.now += 60
    assert 2 < len(written) <= 5
    for hour in range(120):
        been(snap, pc, ("Public", "Private")[hour % 2])
        days.now += 3600
    assert 45 <= len(pc.own_before.moves) <= 50
    assert written[-1]["public"]["moves"] == [[at, sorted(ips)] for at, ips in pc.own_before.moves]
    monkeypatch.setattr(threat.OwnBefore, "MOVES", 10)
    been(snap, pc, "Public")
    assert len(pc.own_before.moves) == 10 and pc.own_before.public_at(None) == {MINE}


@pytest.mark.parametrize("kept", [3600.0, -3 * DAY, "yesterday", True])
def test_an_earlier_address_is_believed_for_a_day_or_two_only(snap, kept):
    """One with a time from the future, after the clock was put right, would hide a stranger for as long."""
    until = time.time() + kept if type(kept) is float else kept
    (core.DATA / "own_addresses.json").write_text(json.dumps({MINE: until}), encoding="utf-8")
    found = moved(snap, threat.Detector(notify=False), *[time.time() - 3 * DAY] * 6)
    assert {e["meta"].get("origin") for e in found if e["kind"] == "failed-logon"} == {"remote"}
