"""Damaged and invented input: events of any length with anything in them, rows of the wrong type, and floods.

Nothing here comes from a real PC. The events are made up byte by byte, in the structures Windows hands over.
"""
import copy
import ctypes
import random

import demo
import pytest
from test_etw import FRIEND, MINE, event

import sentinel_app as app
from ztmon import arrivals, core, etw, flows, lists, makers, remote, threat

NOBODY = 2**32 - 4                  # no program has this number


@pytest.fixture
def listening(sentinel, monkeypatch):
    """The dashboard's own way of an event, from Windows' record to the three places that keep it."""
    monkeypatch.setattr(etw, "MAX_PER_SECOND", 10**9)       # what is left out in a flood has a test of its own
    programs = etw.Programs()
    monkeypatch.setattr(app, "visitors", arrivals.Arrivals(programs))
    monkeypatch.setattr(app, "connections", flows.Flows(programs))
    monkeypatch.setattr(app, "hits", lists.Hits(lambda ip: ("drop4", f"{ip}/32") if ip == FRIEND else None, programs))
    return etw.Listener(app._heard, lambda: {MINE})


def windows_says(listener, ident, raw, rest=()):
    """One event, in the record that Windows hands to the callback."""
    held = ctypes.create_string_buffer(raw, max(1, len(raw)))
    record = etw._Record(length=len(raw), data=ctypes.addressof(held) if raw else None)
    record.header.ident = ident
    record.header.rest[:len(rest)] = rest               # the version comes first, then the channel, the level and so on
    listener._event(ctypes.pointer(record))


# ------------------------------------------------------------- events
def test_events_of_any_length_with_anything_in_them_stop_nothing(listening):
    dice = random.Random(20261225)  # noqa: S311    (the same events every time)
    ours = list(etw.EVENTS)
    for n in range(6000):
        ident = dice.choice(ours) if n % 8 else dice.randrange(65536)
        raw = dice.randbytes(dice.randrange(81))
        windows_says(listening, ident, raw, dice.randbytes(14))
    for ident in ours:
        for size in range(81):
            windows_says(listening, ident, bytes(size))                         # address 0.0.0.0, port 0, program 0
            windows_says(listening, ident, b"\xff" * size)                      # port 65535 at the last address
    assert listening.skipped == 0                                               # not one ended in an error
    windows_says(listening, 15, event(FRIEND, 50100, MINE, 3389, pid=NOBODY))
    assert (FRIEND, 3389, "?") in {(r["remote"], r["lport"], r["proc"]) for r in app.visitors.recent()[0]}
    assert any(r["remote"] == FRIEND for r in app.hits.recent())
    assert any(FRIEND in g["remotes"] for g in app.connections._groups.values())        # perhaps under "many ports"


def test_what_garbage_leaves_behind_can_be_shown_and_judged(listening, snap, sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app.listener, "count_lost", lambda: None)
    monkeypatch.setattr(app, "_listen_again", lambda: None)
    dice = random.Random(7)  # noqa: S311
    for _ in range(2000):
        windows_says(listening, dice.choice(list(etw.EVENTS)), dice.randbytes(dice.randrange(20, 60)))
    windows_says(listening, 15, event(FRIEND, 50100, MINE, 3389, pid=NOBODY))
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    app._look(snap)
    assert not [e for e in app._latest_events if e["kind"] == "part-blind"]
    assert FRIEND in {e["source"] for e in app._latest_events}
    assert client.get("/api/state", headers=headers).status_code == 200
    assert client.get("/api/connections", headers=headers).status_code == 200


# --------------------------------------------------------------- rows
FROM_OTHERS = ("tcp", "udp", "failedLogons", "netLogons", "rdpEvents", "smbSessions", "smbOpenFiles", "userSessions",
               "logonSessions", "ztNeighbors", "tcpRemoteCounts", "portProxies", "runningServices", "openvpnProcesses")
WRONG = (None, "", "x", -1, 2**70, float("nan"), True, "\u0660", "::ffff:1.2.3.4%9", "0.0.0.0")


@pytest.mark.parametrize("name", FROM_OTHERS)
def test_a_spoiled_row_does_not_hide_the_good_ones(sentinel, monkeypatch, name):
    """What others can write into: connections, sign-ins, shares, names. One value of a row is of the wrong kind."""
    monkeypatch.setattr(app.listener, "count_lost", lambda: None)
    monkeypatch.setattr(app, "_listen_again", lambda: None)

    def found(snap):
        app._look(core.normalise_snapshot(snap))
        return {e["key"] for e in app._latest_events}
    good = demo.build_snapshot()
    expected = found(copy.deepcopy(good))
    assert len(expected) > 10
    rows = good.get(name) or [{"local": "0.0.0.0", "lport": 1, "ip": "192.168.77.9", "mac": "00-00-5E-00-53-01"}]
    for field in dict.fromkeys(f for row in rows for f in row):
        snap = copy.deepcopy(good)
        spoiled = [{**rows[0], field: value} for value in WRONG]
        snap[name] = [*spoiled, *copy.deepcopy(rows), None, "text", 7, []]
        now = found(snap)
        assert expected <= now, f"{field} hid {expected - now}"
        assert not [key for key in now if key.startswith("rule:")], field


@pytest.mark.parametrize("name, field", [("tcp", "lport"), ("firewall", "profile"), ("openvpnConfigs", "folder")])
def test_a_check_that_cannot_go_on_says_so_and_the_others_do(sentinel, monkeypatch, name, field):
    """The collector never writes a list there. If it did, nothing would be quiet about it."""
    monkeypatch.setattr(app.listener, "count_lost", lambda: None)
    monkeypatch.setattr(app, "_listen_again", lambda: None)
    app._look(core.normalise_snapshot(demo.build_snapshot()))
    before = {e["key"] for e in app._latest_events}
    snap = demo.build_snapshot()
    snap[name].append({**snap[name][0], field: ["a", "list"]})
    app._look(core.normalise_snapshot(snap))
    now = {e["key"]: e for e in app._latest_events}
    stopped = [e for key, e in now.items() if key.startswith("rule:")]
    assert stopped and all(e["severity"] != "info" and "cannot check" in e["title"] for e in stopped)
    assert before <= set(now)                               # what the check had found before is still there as well


# ------------------------------------------------------------- floods
def test_programs_come_and_go_by_the_thousand(monkeypatch):
    monkeypatch.setattr(etw, "_image", lambda pid: f"C:\\Program Files\\Example\\p{pid}.exe")
    programs = etw.Programs()
    for pid in range(5, 9000):
        assert programs(pid) == (f"p{pid}", "program files")
        assert len(programs._known) <= 2001


class ManyFiles:
    """Windows, for any number of program files. Each is one that says something of itself."""

    def facts(self, path):
        return remote.Facts(product="Example")

    def signature(self, path):
        return makers.VALID

    def services(self):
        return {}

    def changeable(self, path, swap_only=False):
        return False


def test_the_facts_of_files_are_not_held_without_end(tmp_path, monkeypatch):
    monkeypatch.setattr(makers, "KEPT", 40)
    look, tools = makers.Makers(ManyFiles), remote.RemoteTools(ManyFiles())
    connections = flows.Flows(lambda pid: (f"p{pid}", "program files"), look=look)
    connections._programs = type("P", (), {"__call__": lambda self, pid: (f"p{pid}", "program files"),
                                           "path": lambda self, pid: str(tmp_path / f"p{pid}.exe")})()
    for n in range(150):
        (tmp_path / f"p{n}.exe").write_bytes(b"MZ")
        connections.add("tcp", "out", n, MINE, 50000, "203.0.113.9", 443)
        look(str(tmp_path / f"p{n}.exe"), n)
        assert len(look._held) <= 40 and len(connections._unread) <= 40
    for _ in range(10):
        connections.snapshot({"ok": True})
        connections.look_at_files()
        assert len(connections._made) <= 40
    for n in range(4100):
        tools._about(str(tmp_path / f"p{n}.exe"))
    assert len(tools._facts) <= 4000


def test_a_flood_of_datagrams_and_answers_is_held_in_a_fixed_space(monkeypatch):
    monkeypatch.setattr(arrivals, "MAX_ASKED", 50)
    monkeypatch.setattr(arrivals, "MAX_ROWS", 20)
    monkeypatch.setattr(arrivals, "MAX_COUNTED", 100)
    heard = arrivals.Arrivals(lambda pid: ("x", "windows"))
    for n in range(500):
        heard.add("udp", "out", 7, MINE, 3389, f"198.51.100.{n % 250}", 1000 + n)
        heard.add("udp", "in", 7, MINE, 3389, f"2001:db8::{n:x}", 1000 + n)
        heard.add("tcp", "in", 7, MINE, 3389, f"2001:db8::{n:x}", 1000 + n)
    assert len(heard._asked) == 50 and [len(rows) for rows in heard._rows.values()] == [20, 20]
    rows, left_out = heard.recent()
    assert len(rows) == 40 and left_out == 100              # more than that is not counted, but it is never "none"


def test_what_a_flood_was_told_for_is_forgotten_when_it_is_over(snap, monkeypatch):
    """Connections, wrong passwords, listeners and shares: new ones in every check, for hours."""
    now = [1_800_000_000.0]
    monkeypatch.setattr(threat.time, "time", lambda: now[0])
    monkeypatch.setattr(threat.time, "monotonic", lambda: now[0])
    detector = threat.Detector(notify=False)
    held = ("seen", "_worst", "_marks", "_listened", "_untold", "_toasted")
    most = []
    for look in range(60):
        busy = copy.deepcopy(snap)
        for n in range(look * 20, look * 20 + 20):
            who = f"2001:db8::{n:x}"
            busy["tcp"] = [*busy["tcp"],
                           {"local": "0.0.0.0", "lport": 2000 + n, "remote": "0.0.0.0", "rport": 0, "state": "Listen",
                            "pid": n, "proc": f"p{n}"},
                           {"local": "192.168.50.20", "lport": 3389, "remote": who, "rport": 50000,
                            "state": "Established", "pid": 9, "proc": "svchost"}]
            busy["failedLogons"] = [*busy["failedLogons"],
                                    {"id": n, "time": now[0] - 5, "user": f"u{n}", "srcIp": who, "logonType": "3"}]
            busy["smbSessions"] = [*busy["smbSessions"], {"clientIp": who, "clientUser": f"u{n}", "sessionId": str(n)}]
        detector.analyse(busy)
        most.append(sum(len(getattr(detector, name)) for name in held))
        now[0] += 60.0
    assert max(most[50:]) <= 1.1 * max(most[:30])           # it does not go on growing
    now[0] += detector.REARM_AFTER + detector.LISTEN_MEMORY_SECONDS
    detector.analyse(snap)
    assert sum(len(getattr(detector, name)) for name in held) < 100
