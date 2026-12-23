"""What is normal on this PC, and what is pointed out (ztmon/novelty.py)."""
import json
import time

import pytest

from ztmon import core, novelty
from ztmon.threat import Detector

PEER, OTHER, MINE = "192.168.50.77", "203.0.113.9", "192.168.50.20"
CONTROL = frozenset({22, 3389})
DAY = 86400.0


class Pc:
    """A baseline and a clock."""

    def __init__(self, monkeypatch):
        self.now = 1_800_000_000.0
        monkeypatch.setattr(novelty.time, "time", lambda: self.now)
        monkeypatch.setattr(novelty.time, "localtime", time.gmtime)
        self.base = novelty.Baseline()

    def look(self, *hits, listen=(), failed=(), skip=(MINE,)):
        return self.base.look([{"remote": ip, "port": port, "via": "lan", "proc": "demo.exe"} for ip, port in hits],
                              [{"proc": p, "port": n} for p, n in listen], set(failed), set(skip), CONTROL, 49152)

    def problems(self, *hits, **kw):
        return {e["meta"]["problem"] for e in self.look(*hits, **kw)}


@pytest.fixture
def pc(monkeypatch):
    return Pc(monkeypatch)


@pytest.fixture
def settled(pc):
    """After the learning days, with PEER known on port 8080."""
    pc.look((PEER, 8080), listen=[("demo.exe", 8080)])
    pc.now += novelty.LEARN_SECONDS + 1
    assert pc.look((PEER, 8080), listen=[("demo.exe", 8080)]) == []
    return pc


def test_while_learning_nothing_new_is_pointed_out(pc):
    assert pc.look((PEER, 22), (OTHER, 3389), listen=[("new.exe", 4444)]) == []
    assert pc.base.view()["learning"] is True


def test_a_first_connection(settled):
    (event,) = settled.look((OTHER, 8080))
    assert event["source"] == OTHER and event["severity"] == "info" and event["kind"] == "unusual"
    (event,) = [e for e in settled.look(("192.168.50.78", 22)) if e["source"] == "192.168.50.78"]
    assert event["severity"] == "warning"           # a remote-control port


def test_a_finding_stays_for_an_hour_and_is_not_repeated(settled):
    assert settled.problems((OTHER, 8080)) == {"new-peer"}
    settled.now += 60
    assert len(settled.look((OTHER, 8080))) == 1
    settled.now += novelty.SHOWN_SECONDS
    assert settled.look((OTHER, 8080)) == []        # known by now


def test_a_known_address_on_a_new_port(settled):
    assert settled.problems((PEER, 22)) == {"new-port"}


def test_an_unusual_hour_needs_enough_days(pc):
    for _ in range(novelty.HOURS_NEED_DAYS):
        assert pc.problems((PEER, 8080)) == set()
        pc.now += DAY
    pc.now += 3600                                  # one hour off is ordinary
    assert pc.problems((PEER, 8080)) == set()
    pc.now += 6 * 3600
    assert pc.problems((PEER, 8080)) == {"odd-hour"}


def test_a_slow_scan_counts_even_while_learning(pc):
    for n in range(novelty.SCAN_PORTS):
        found = pc.problems((OTHER, 1000 + n))
        pc.now += 3600
    assert found == {"slow-scan"}


def test_ports_far_apart_in_time_are_no_scan(pc):
    for n in range(novelty.SCAN_PORTS):
        assert pc.problems((OTHER, 1000 + n)) == set() or pc.base.learning is False
        pc.now += DAY + 1
    assert "slow-scan" not in pc.problems((OTHER, 1000))


def test_somebody_who_keeps_coming_back(pc):
    for _ in range(novelty.RETURN_DAYS - 1):
        assert pc.problems(failed=[OTHER]) == set()
        assert pc.problems(failed=[OTHER]) == set()     # the same day counts once
        pc.now += DAY
    assert pc.problems(failed=[OTHER]) == {"returns"}


def test_guessing_passwords_for_days_does_not_make_an_address_normal(pc):
    pc.look((OTHER, 22), failed=[OTHER])
    assert OTHER not in pc.base.peers
    pc.now += novelty.LEARN_SECONDS + 1
    assert "new-peer" in pc.problems((OTHER, 22), failed=[OTHER])


def test_a_program_that_starts_listening(settled):
    (event,) = settled.look(listen=[("odd.exe", 4444)])
    assert event["meta"]["problem"] == "new-listener" and event["source"] is None
    settled.now += novelty.SHOWN_SECONDS + 1
    assert settled.problems(listen=[("odd.exe", 50001)]) == {"new-listener"}
    settled.now += novelty.SHOWN_SECONDS + 1
    assert settled.problems(listen=[("odd.exe", 50002)]) == set()    # another temporary port, same program


def test_this_pc_and_trusted_addresses_are_never_judged(settled):
    assert settled.look((MINE, 22), (OTHER, 22), failed=[OTHER], skip=(MINE, OTHER)) == []
    assert settled.problems((OTHER, 22)) == {"new-peer"}
    assert settled.look((OTHER, 22), skip=(MINE, OTHER)) == []      # trusted since: gone at once


def test_what_was_learned_survives_a_restart(settled):
    again = novelty.Baseline()
    assert not again.learning and again.peers[PEER]["ports"] == [8080] and "demo.exe|8080" in again.listeners


@pytest.mark.parametrize("text", [
    "", "junk", "[]", '{"started": "x"}', '{"started": true}', '{"started": 9e99}', '{"started": -1}',
    '{"started": 1, "peers": [1], "listeners": 5, "failures": "x"}',
    '{"started": 1, "peers": {"a": 1, "b": {"days": "x", "ports": [0, true, 70000], "hours": [25]}}, '
    '"listeners": {"a": "b"}, "failures": {"c": {}}}'])
def test_a_damaged_file_is_not_a_crash_nor_a_lie(pc, text):
    (core.DATA / "baseline.json").write_text(text, encoding="utf-8")
    pc.base = novelty.Baseline()
    pc.look((PEER, 8080), listen=[("demo.exe", 8080)])
    assert all(set(row) == {"days", "ports", "hours", "programs"} for row in pc.base.peers.values())


def test_a_file_that_cannot_be_written_does_not_stop_the_watch(pc, monkeypatch):
    def full(path, text):
        raise OSError(28, "No space left")
    monkeypatch.setattr(core, "_atomic_write", full)
    assert pc.look((PEER, 8080)) == []
    assert "what is normal here" in core.storage_error()
    monkeypatch.undo()
    core._storage("cannot write what is normal here", None)


def test_a_flood_of_addresses_does_not_grow_the_file_without_end(settled, monkeypatch):
    monkeypatch.setattr(novelty, "MAX_PEERS", 50)
    monkeypatch.setattr(novelty, "MAX_LISTENERS", 20)
    events = settled.look(*[(f"198.51.100.{n}", 8080) for n in range(200)],
                          listen=[(f"p{n}.exe", 1000 + n) for n in range(60)])
    assert len(settled.base.peers) == 50 and len(settled.base.listeners) == 20
    assert len(events) <= 6 * novelty.MAX_SHOWN


def test_what_has_not_been_seen_for_months_is_forgotten(settled):
    settled.now += novelty.FORGET_SECONDS + 2 * DAY
    settled.look()
    assert PEER not in settled.base.peers


def test_the_detector_uses_it(snap, monkeypatch):
    now = {"t": 1_800_000_000.0}
    monkeypatch.setattr(novelty.time, "time", lambda: now["t"])
    snap["netAdapters"] = [{"name": "Ethernet", "description": "Ethernet", "status": "Up", "ips": [MINE]}]
    listen = {"state": "Listen", "local": "0.0.0.0", "lport": 8080, "proc": "demo.exe"}
    snap["tcp"] = [listen]
    detector = Detector(notify=False)
    detector.analyse(snap)
    now["t"] += novelty.LEARN_SECONDS + 1
    snap["tcp"] = [listen, {"state": "Established", "local": MINE, "lport": 8080, "remote": PEER, "rport": 50000,
                            "proc": "demo.exe"}]
    snap["failedLogons"] = [{"srcIp": "-"}, {"srcIp": None}, {"srcIp": "WORKSTATION"}]
    found = [e for e in detector.analyse(snap) if e["kind"] == "unusual"]
    assert [e["source"] for e in found] == [PEER]
    assert json.loads((core.DATA / "baseline.json").read_text(encoding="utf-8"))["failures"] == {}


def test_rows_with_nonsense_in_them_are_left_out():
    assert novelty.inbound_rows([{"lport": True, "remote": PEER}, {"lport": 0, "remote": PEER}, {"lport": 5}]) == []
    assert novelty.listener_rows({"tcp": [
        {"state": "Listen", "local": "127.0.0.1", "lport": 5, "proc": "a"},
        {"state": "Listen", "local": "::1", "lport": 5, "proc": "a"},
        {"state": "Listen", "local": "0.0.0.0", "lport": 5, "proc": ""},
        {"state": "Listen", "local": "0.0.0.0", "lport": "5", "proc": "a"},
        {"state": "Listen", "local": "0.0.0.0", "lport": 6, "proc": "b"}]}) == [{"proc": "b", "port": 6}]


def test_a_crowd_of_new_neighbours_hides_neither_a_scan_nor_a_new_listener():
    seen = novelty.Baseline()
    for n in range(novelty.MAX_SHOWN * 2):
        seen._show(0.0, "new-peer", f"198.51.100.{n}", "info", "t", "d")
    seen._show(0.0, "slow-scan", "203.0.113.45", "warning", "t", "d")
    seen._show(0.0, "new-listener", None, "info", "t", "d", key="x|1")
    seen._show(0.0, "new-peer", "203.0.113.46", "warning", "t", "d")
    assert {"unusual:slow-scan:203.0.113.45", "unusual:new-listener:x|1", "unusual:new-peer:203.0.113.46"} \
        <= set(seen._shown)
    assert len(seen._shown) == novelty.MAX_SHOWN + 2


# ------------------------------------------------------- the log reaches back a day
def test_two_wrong_passwords_are_two_days_not_three(snap, monkeypatch):
    now = [1_800_000_000.0 // DAY * DAY + 20 * 3600]
    monkeypatch.setattr("ztmon.threat.time.time", lambda: now[0])
    detector, failures = Detector(notify=False), []

    def returns(at, fails=False):
        now[0] = at
        if fails:
            failures.append((at, {"srcIp": PEER, "user": "a", "logonType": "3", "id": len(failures) + 1,
                                  "time": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(at))}))
        snap["failedLogons"] = [row for when, row in failures if at - when < DAY]
        return any(e["meta"].get("problem") == "returns" for e in detector.analyse(snap))
    start = now[0]
    returns(start, fails=True)
    returns(start + 20 * 3600)
    returns(start + 23 * 3600, fails=True)                  # the day after
    assert not returns(start + 44 * 3600)                   # the third day, and nothing new
    assert returns(start + 45 * 3600, fails=True)


def test_a_flood_of_addresses_does_not_fill_the_memory(settled):
    settled.look(*[(f"2001:db8::{n:x}", 22) for n in range(1, novelty.MAX_TOUCHED + 500)])
    assert len(settled.base._touched) <= novelty.MAX_TOUCHED


def test_a_crowd_of_addresses_does_not_hide_a_slow_scan(pc):
    found = set()
    for n in range(novelty.SCAN_PORTS):
        found |= pc.problems((OTHER, 1000 + n), *[(f"2001:db8::{n:x}:{k:x}", 445) for k in range(1000)])
        pc.now += 20
    assert "slow-scan" in found
