"""What is normal on this PC, and what is pointed out (ztmon/novelty.py)."""
import json
import time
from types import SimpleNamespace

import pytest

from ztmon import core, novelty, threat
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


def test_what_came_while_the_file_could_not_be_read_is_told_once_it_can(settled, monkeypatch):
    """Else whoever holds it over a restart has what begins meanwhile learned as normal."""
    real, held = core.read_kept, [True]
    monkeypatch.setattr(core, "read_kept", lambda *args: (None, False) if held[0] else real(*args))
    settled.now += 60
    settled.base = novelty.Baseline()                       # the next start
    seen = ((PEER, 8080), (OTHER, 8080)), {"listen": [("demo.exe", 8080), ("new.exe", 4444)]}
    for _ in range(3):
        assert settled.look(*seen[0], **seen[1]) == []      # what is known is not known now, so nothing is new
        settled.now += 60
    held[0] = False
    for _ in range(2):
        found = {(e["meta"]["problem"], e["source"] or e["meta"]["proc"]) for e in settled.look(*seen[0], **seen[1])}
        assert found == {("new-listener", "new.exe"), ("new-peer", OTHER)}
        settled.now += 60
    settled.now += DAY                                      # and from then on it is known
    assert settled.look(*seen[0], **seen[1]) == []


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


def came(ip, port, **more):
    return {"remote": ip, "port": port, "via": "zt", "proc": "demo.exe", **more}


def seen(pc, *rows, visits=()):
    """The findings of one pass: each kind, and whether it says that this PC may have opened the connection."""
    return {e["meta"]["problem"]: e["meta"].get("mayBeOurs", False)
            for e in pc.base.look(list(rows), [], set(), {MINE}, CONTROL, 49152, visits=list(visits))}


def started_again(pc):
    """The same clock, and a program that was just started."""
    pc.base = novelty.Baseline()
    return pc


@pytest.mark.parametrize("ours", [True, False])
def test_what_is_told_of_a_visitor_says_whether_this_pc_may_have_called_it(settled, ours):
    mark = {"mayBeOurs": True} if ours else {}
    assert seen(settled, came(OTHER, 4444, **mark)) == {"new-peer": ours}
    settled.now += novelty.SHOWN_SECONDS + 1
    assert seen(settled, came(PEER, 4444, **mark)) == {"new-port": ours}
    for _ in range(novelty.HOURS_NEED_DAYS):
        settled.now += DAY
        settled.look((PEER, 8080))
    settled.now += 7 * 3600
    assert seen(settled, came(PEER, 8080, **mark)) == {"odd-hour": ours}


@pytest.mark.parametrize("word", ["seen by the pass", "between two passes"])
def test_that_doubt_ends_when_somebody_surely_came_in_there(settled, word):
    before, = settled.base.look([came(OTHER, 4444, mayBeOurs=True)], [], set(), {MINE}, CONTROL, 49152)
    assert seen(settled) == {"new-peer": True}                          # the connection is gone, the doubt is not
    assert seen(settled, came(OTHER, 4445, mayBeOurs=True), came(PEER, 8080)) == {"new-peer": True, "new-port": True}
    sure = came(OTHER, 4444, at=settled.now)
    now = seen(settled, sure) if word == "seen by the pass" else seen(settled, visits=[sure])
    assert now == {"new-peer": False, "new-port": True}                 # of the other port nothing is known
    assert seen(settled, came(OTHER, 4444, mayBeOurs=True))["new-peer"] is False
    assert before["meta"]["mayBeOurs"] is True                          # what was told before is not changed afterwards


def test_a_scan_is_in_doubt_until_enough_ports_were_surely_reached(pc):
    ports = [1000 + n for n in range(novelty.SCAN_PORTS)]
    doubtful = [came(OTHER, port, mayBeOurs=True) for port in ports]
    assert seen(pc, *doubtful) == {"slow-scan": True}
    assert seen(pc, *(came(OTHER, port) for port in ports[1:])) == {"slow-scan": True}
    assert seen(pc, *doubtful) == {"slow-scan": True}                   # what is sure of four of them stays sure
    assert seen(pc, visits=[came(OTHER, ports[0], at=pc.now)]) == {"slow-scan": False}
    # and one more port in doubt changes nothing: whoever scans could always add one
    sure = [came("203.0.113.10", port) for port in ports]
    assert seen(started_again(pc), came("203.0.113.10", 2000, mayBeOurs=True), *sure) == {"slow-scan": False}


def test_a_sure_port_of_yesterday_does_not_count_for_a_scan_of_today(pc):
    ports = [1000 + n for n in range(novelty.SCAN_PORTS)]
    seen(pc, came(OTHER, 999))
    pc.now += DAY + 1
    assert seen(pc, *(came(OTHER, port, mayBeOurs=True) for port in ports)) == {"slow-scan": True}
    pc.now += DAY + 1                                                   # and a doubtful one of yesterday does no harm
    assert seen(pc, *(came(OTHER, 100 + port) for port in ports))["slow-scan"] is False


def test_only_a_plain_yes_marks_a_connection():
    rows = [{"lport": 4444, "remote": PEER, "mayBeOurs": said} for said in (True, False, "yes", None)]
    assert [row.get("mayBeOurs") for row in novelty.inbound_rows(rows)] == [True, None, None, None]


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


@pytest.mark.parametrize("behind", [3600.0, 4000 * DAY])
def test_a_wrong_clock_at_the_start_costs_nothing_that_was_learned(settled, behind):
    right, settled.now = settled.now, settled.base.started - behind     # an empty clock battery, say
    settled.base = novelty.Baseline()
    assert settled.look(listen=[("demo.exe", 8080)]) == []
    assert settled.base.view() == {"learning": True, "secondsLeft": int(novelty.LEARN_SECONDS), "peers": 1}
    settled.now = right + novelty.LEARN_SECONDS                         # and then the time was fetched
    assert settled.look() == []                                         # the program is not running yet
    assert settled.look((PEER, 8080), listen=[("demo.exe", 8080)]) == []
    assert settled.problems((OTHER, 8080)) == {"new-peer"}


def test_a_clock_that_was_ahead_when_it_began_does_not_make_it_learn_for_years(pc):
    pc.look((PEER, 8080))
    pc.now -= 4000 * DAY
    pc.look((PEER, 8080))
    pc.now += novelty.LEARN_SECONDS + 1
    assert pc.problems((OTHER, 8080)) == {"new-peer"}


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
    with monkeypatch.context() as today:
        today.setattr(core, "_atomic_write", full)
        assert pc.look((PEER, 8080)) == []
        assert "what is normal here" in core.storage_error()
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


@pytest.fixture
def program(snap, monkeypatch):
    """A PC after the learning days, on which a program begins to listen: `look(seconds)` returns the notifications
    of the next check, each with what became of it."""
    now = {"t": 1_800_000_000.0}
    monkeypatch.setattr(novelty.time, "time", lambda: now["t"])
    sent: list[tuple[str, threat.Sent]] = []

    def send(title, text):
        sent.append((title, threat.Sent()))
        return sent[-1][1]
    monkeypatch.setattr(threat, "_toast_async", send)
    snap["tcp"] = []
    Detector(notify=False).analyse(snap)
    now["t"] += novelty.LEARN_SECONDS + 1
    pc = SimpleNamespace(detector=Detector(notify=True))

    def look(seconds=20.0, *names):
        now["t"] += seconds
        snap["tcp"] = [*snap["tcp"], *({"state": "Listen", "local": "0.0.0.0", "lport": 4444, "proc": name, "pid": 9000,
                                        "path": f"C:\\Users\\sam\\Downloads\\{name}.exe"} for name in names)]
        del sent[:]
        pc.detector.analyse(snap)
        return [(title, one) for title, one in sent if any(name in title for name in ("update", "helper"))]
    pc.look = look
    return pc


@pytest.mark.parametrize("shown", [True, False])
def test_a_program_that_ends_the_watch_while_its_own_warning_is_on_its_way_is_told_by_the_next_start(program, shown):
    program.look(0)
    assert len(program.look(20, "update")) == 1 and program.look() == []
    program.detector = Detector(notify=True)
    ((_, sent),) = program.look()                       # told again: nobody had seen it
    sent.shown = shown                                  # and what Windows does not show, the page says
    assert program.look() == []
    program.detector = Detector(notify=True)
    assert program.look() == []


def test_new_notifications_do_not_keep_the_file_from_being_written_for_good(program):
    program.look(0)
    assert len(program.look(20, "update")) == 1
    assert len(program.look(Detector.SHOWN_WITHIN - 1, "helper")) == 1      # neither was shown so far
    kept = core.DATA / "baseline.json"
    assert "update" not in kept.read_text(encoding="utf-8")
    assert program.look(1) == [] and "update" in kept.read_text(encoding="utf-8")


@pytest.mark.parametrize("path, severity", [
    ("C:\\Users\\sam\\Downloads\\update.exe", "warning"),
    ("C:\\Users\\sam\\AppData\\Local\\Temp\\update.exe", "warning"), ("C:\\Windows\\Temp\\update.exe", "warning"),
    ("C:\\Program Files\\Demo\\update.exe", "info"), ("C:\\Windows\\System32\\update.exe", "info"), (None, "info")])
def test_a_new_listener_from_a_folder_open_to_all_is_a_warning(settled, path, severity):
    rows = novelty.listener_rows({"tcp": [{"state": "Listen", "local": "0.0.0.0", "lport": 4444, "proc": "update",
                                           "path": path}]})
    (event,) = settled.base.look([], rows, set(), set(), CONTROL, 49152)
    assert event["severity"] == severity and event["meta"]["problem"] == "new-listener"
    assert ("any program can put files" in event["detail"]) is (severity == "warning") is ("loose" in event["meta"])
    settled.now += novelty.SHOWN_SECONDS + 1
    assert settled.base.look([], rows, set(), set(), CONTROL, 49152) == []          # told once


def test_a_program_open_to_the_internet_is_not_told_afresh_after_a_restart(snap, monkeypatch):
    now = {"t": 1_800_000_000.0}
    monkeypatch.setattr(novelty.time, "time", lambda: now["t"])
    here = {"lport": 4444, "proc": "update", "path": "C:\\Program Files\\Demo\\update.exe"}
    snap["tcp"] = [{"state": "Listen", "local": "0.0.0.0", **here},
                   {"state": "Established", "local": "192.168.50.20", "remote": OTHER, "rport": 50001, **here}]

    def told():
        """By a dashboard that has just been started."""
        (event,) = [e for e in Detector(notify=False).analyse(snap) if e["kind"] == "inbound"]
        return event["severity"], bool(event["meta"].get("quiet"))

    assert told() == ("warning", False)
    now["t"] += 60
    assert told() == ("warning", True)
    now["t"] += DAY
    assert told() == ("info", True)
    now["t"] += novelty.FORGET_SECONDS
    assert told() == ("warning", False)


def test_a_remote_control_service_at_another_port_is_a_warning_when_it_starts(snap, monkeypatch):
    now = {"t": 1_800_000_000.0}
    monkeypatch.setattr(novelty.time, "time", lambda: now["t"])
    detector = Detector(notify=False)
    detector.analyse(snap)
    now["t"] += novelty.LEARN_SECONDS + 1
    snap["tcp"] = [{"state": "Listen", "local": "0.0.0.0", "lport": port, "proc": proc}
                   for port, proc in ((2222, "sshd"), (8080, "demo"))]
    found = {e["meta"]["port"]: e["severity"] for e in detector.analyse(snap) if e["kind"] == "unusual"}
    assert found == {2222: "warning", 8080: "info"}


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


def test_of_more_warnings_than_are_listed_the_number_is_told(pc):
    everybody = [f"203.0.113.{n}" for n in range(novelty.MAX_SHOWN + 3)]

    def look(skip=()):
        return [e for e in pc.look(*((ip, port) for ip in everybody for port in range(6000, 6005)), skip=skip)
                if e["meta"]["problem"] == "slow-scan"]
    pc.look()
    pc.now += novelty.LEARN_SECONDS + 1
    found = look()
    assert len(found) == novelty.MAX_SHOWN + 1 and all(e["severity"] == "warning" for e in found)
    [rest] = [e for e in found if e["source"] is None]
    assert rest["meta"]["more"] == 3 and rest["title"].endswith("addresses are trying one port after another")
    assert rest["detail"].startswith("3 more than the 20")
    [rest] = [e for e in look(skip=set(everybody[-2:])) if e["source"] is None]      # trusted by now
    assert rest["meta"]["more"] == 1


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


def test_a_crowd_that_fails_to_sign_in_does_not_hide_one_that_keeps_coming_back(settled):
    base, day = settled.base, int(settled.now // 86400)
    crowd = {f"2001:db8::{n:x}": [day] for n in range(1, novelty.MAX_PEERS + 100)}
    base.failures = {PEER: [day - 2, day - 1], **crowd}
    base._prune(settled.now, day)
    assert base.failures[PEER] == [day - 2, day - 1] and len(base.failures) == novelty.MAX_PEERS
    # but how often somebody came long ago keeps nobody's place from one who comes back now
    base.failures = {PEER: [day - 9, day - 8, day - 7], "192.0.2.9": [*range(day - 40, day - 10)],
                     **{ip: [day - 2, day - 1, day] for ip in list(crowd)[:novelty.MAX_PEERS - 1]}}
    base._prune(settled.now, day)
    assert PEER in base.failures and "192.0.2.9" not in base.failures


def test_a_flood_of_addresses_does_not_fill_the_memory(settled):
    settled.look(*[(f"2001:db8::{n:x}", 22) for n in range(1, novelty.MAX_TOUCHED + 500)])
    assert len(settled.base._touched) <= novelty.MAX_TOUCHED


def test_a_flood_of_scanners_does_not_grow_the_file_and_hides_none_that_returns(settled, monkeypatch):
    monkeypatch.setattr(novelty, "MAX_TOUCHED", 50)
    ports = range(5001, 5001 + novelty.SCAN_PORTS)
    for turn in range(1, 5):
        settled.now += 60
        settled.look(*[(f"2001:db8::{turn}:{n:x}", port) for n in range(1, 41) for port in ports])
    kept = json.loads(settled.base.path.read_text(encoding="utf-8"))["scanners"]
    assert kept == settled.base.scanners and len(kept) == 50
    assert {f"2001:db8::4:{n:x}" for n in range(1, 41)} <= set(kept)        # the newest stay
    first = "2001:db8::1:1"
    assert first not in kept
    settled.now += novelty.SHOWN_SECONDS + 1
    found = settled.look(*[(first, port) for port in ports])
    assert "slow-scan" in {e["meta"]["problem"] for e in found if e["source"] == first}
    assert first in settled.base.scanners and first not in settled.base.peers       # and it is not learned as normal


def test_a_crowd_of_addresses_does_not_hide_a_slow_scan(pc):
    found = set()
    for n in range(novelty.SCAN_PORTS):
        found |= pc.problems((OTHER, 1000 + n), *[(f"2001:db8::{n:x}:{k:x}", 445) for k in range(1000)])
        pc.now += 20
    assert "slow-scan" in found


def crowd(pc, turn, port=8080):
    """Between two checks, 5,200 addresses are at a web server for a moment, each once."""
    visits = [{"remote": f"2001:db8:{turn:x}::{k:x}", "port": port, "via": "lan", "proc": "demo.exe",
               "at": pc.now - 60 + k / 1000} for k in range(5200)]
    return pc.base.look([], [], set(), {MINE}, CONTROL, 49152, visits=visits)


def test_a_crowd_of_short_visits_between_the_checks_does_not_hide_a_slow_scan(pc):
    found = []
    for n in range(novelty.SCAN_PORTS):
        assert "slow-scan" not in {e["meta"]["problem"] for e in found}
        found = pc.look((OTHER, 1000 + n))
        pc.now += 3600                              # it is gone at the next check, and the crowd was there
        crowd(pc, n)
        assert len(pc.base._touched) == novelty.MAX_TOUCHED and OTHER in pc.base._touched
        pc.now += 3600
    assert {e["source"] for e in found if e["meta"]["problem"] == "slow-scan"} == {OTHER}


def test_a_crowd_that_is_connected_during_a_check_does_not_push_out_one_with_more_ports(pc):
    visits = [{"remote": OTHER, "port": 1000 + n, "via": "lan", "proc": "demo.exe", "at": pc.now - 5} for n in (0, 1)]
    pc.base.look([], [], set(), {MINE}, CONTROL, 49152, visits=visits)      # gone again before the check
    pc.now += 60
    pc.look(*[(f"2001:db8::{n:x}", 443) for n in range(novelty.MAX_TOUCHED + 1)])
    pc.now += 60
    assert "slow-scan" in pc.problems(*[(OTHER, 1002 + n) for n in range(novelty.SCAN_PORTS - 2)])


def test_an_address_that_loses_its_place_is_forgotten_altogether(pc):
    held = ("_touched", "_fresh", "_high", "_stayed")
    pc.look(*[(f"2001:db8::{n:x}", 50001) for n in range(novelty.MAX_TOUCHED // 2)])
    crowd(pc, 1, 50001)                             # and only half of these find a place
    assert all(getattr(pc.base, name) for name in held)
    assert all(set(getattr(pc.base, name)) <= set(pc.base._touched) for name in held)
    pc.now += DAY + 1
    pc.look()
    assert [getattr(pc.base, name) for name in held] == [{}] * 4
