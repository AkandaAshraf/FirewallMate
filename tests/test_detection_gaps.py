"""Ways past the watch that a review of 2.0.0 found: what is taken for this PC
itself, who chooses the direction, floods, busy files, settings on a command line."""
import json
import os
import time
from types import SimpleNamespace

import pytest
from test_fwcheck_windows import COLLECTOR, between, run

import sentinel_app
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
    assert event["severity"] == "info" and "no remote party is involved" in event["detail"]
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
                                  "--setenv opt server 10.9.0.0 255.255.255.0"])
@pytest.mark.parametrize("place", ["{} --config office.ovpn", "--config office.ovpn {}"])
def test_a_client_turned_into_a_server_on_the_command_line_is_a_server(more, place):
    (row,) = _vpn(place.format(more))
    assert row["role"] == "server" and row["clientAuth"] == "certificate"


def test_the_last_word_counts_as_in_openvpn():
    server = (["server", "10.8.0.0", "255.255.255.0"], ["port", "1194"], ["verify-client-cert", "require"])
    (row,) = _vpn("--config office.ovpn --port 443 --verify-client-cert none --local 10.0.0.1 --tls-crypt key", server)
    assert (row["port"], row["clientAuth"], row["bind"]) == (443, "none", "10.0.0.1")
    assert row["strangersAnswered"] is False
    (row,) = _vpn("--port 443 --verify-client-cert none --config office.ovpn", server)
    assert (row["port"], row["clientAuth"]) == (1194, "certificate")


@pytest.mark.parametrize("line, lines, role, reason", [
    ("--config other.ovpn --config office.ovpn", (["client"],), "unknown", "includes"),
    ("--config office.ovpn --dev tun", (["client"],), "client", None)])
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
    script = (fakes + between(COLLECTOR, "function Note(", "$elevated = ") + between(COLLECTOR, start, end)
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
def test_a_long_command_line_says_that_it_was_cut():
    fakes = """
function Get-CimInstance {
  foreach ($n in 10, 3000) { [pscustomobject]@{ ProcessId = $n; ExecutablePath = 'x'; CommandLine = 'a' * $n } }
}
"""
    snap = collected("$openvpnProcesses = NewList", "# Each WireGuard tunnel",
                     "openvpnProcesses = AsArray $openvpnProcesses", fakes)
    assert [(len(r["commandLine"]), r["cut"]) for r in snap["openvpnProcesses"]] == [(10, False), (2000, True)]
