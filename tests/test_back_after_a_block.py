"""Who comes back after a temporary block is judged again, and what is only still in the log is not.

The findings here are the detector's own, made from rows as the collector and the connection events give them.
No test here adds a filter: PretendBlocks (pretend_blocks.py) stands in for wfp.py.
"""
import copy
import time

import pytest
from test_respond import BAD, FRIEND, GOOD_LAYER, Rig, allowed, finding

from conftest import LAN_IP, PEER, ZT_IP
from ztmon import core, redact, respond
from ztmon.threat import Detector

START = 1_800_000_000.0
HOUR, DAY = 3600.0, 86400.0
NEIGHBOUR = "192.168.50.77"
LOG_ROWS = 400                  # what the collector reads of each kind, the newest


def stamp(at):
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(at))


class Pc(Rig):
    """The detector and what decides, on one clock. Each pass reads the last day of the log."""

    def __init__(self, snap, monkeypatch):
        super().__init__()
        self.now, self.snap, self.ids, self.port = START, snap, 0, 8000
        self.log = {"failedLogons": [], "netLogons": []}
        self.live = {}                          # what only one pass sees
        monkeypatch.setattr("ztmon.threat.time.time", lambda: self.now)
        self.detector = Detector(notify=False)

    def row(self, name, source=BAD, ltype="3", **more):
        self.ids += 1
        self.log[name].append((self.now, {"srcIp": source, "user": "alice", "logonType": ltype, "id": self.ids,
                                          "time": stamp(self.now), **more}))

    def look(self):
        """One pass. Returns the findings in the case that waits for the AI now."""
        rows = {name: [row for at, row in kept if self.now - at < DAY][-LOG_ROWS:] for name, kept in self.log.items()}
        events = self.detector.analyse({**copy.deepcopy(self.snap), **rows, **self.live})
        self.live = {}
        self.r.consider(events, allowed)
        case = self.r.next_case()
        return self.r._cases[case["id"]]["keys"] if case else set()

    def answer(self, choice, problem=""):
        case = self.r.next_case()
        self.r.taken(case["id"])
        return self.r.decide(case["id"], choice, "because", "claude", allowed, problem)

    def pass_time(self, seconds):
        self.now += seconds
        self.blocks.held = {ip: left - seconds for ip, left in self.blocks.held.items() if left > seconds}


@pytest.fixture
def pc(snap, monkeypatch):
    return Pc(snap, monkeypatch)


@pytest.fixture
def rig():
    return Rig()


# --------------------------------------------- what a visitor does, and the finding it leads to
def signs_in(pc):
    pc.row("netLogons")


def signs_in_over_remote_desktop(pc):
    pc.row("netLogons", ltype="10")


def opens_a_session_without_a_name(pc):
    pc.row("netLogons", user="ANONYMOUS LOGON", nameless=True)


def guesses(pc):
    for _ in range(5):
        pc.row("failedLogons")


def guesses_more_than_is_read(pc):
    for _ in range(LOG_ROWS + 5):
        pc.row("failedLogons")


def tries_once_more_after_other_days(pc):
    today = int(START // DAY)
    pc.detector.baseline.failures = {BAD: [today - 5, today - 3]}
    pc.row("failedLogons")


def tries_port_after_port(pc):
    pc.live = {"visits": [{"local": LAN_IP, "lport": pc.port + n, "remote": NEIGHBOUR, "rport": 51000 + n,
                           "proc": "demo.exe", "at": pc.now} for n in range(5)]}
    pc.port += 5


def connects(local, remote):
    def visit(pc):
        pc.live = {"tcp": [{"state": "Listen", "local": local, "lport": 3389, "proc": "svchost"},
                           {"state": "Established", "local": local, "lport": 3389, "remote": remote, "rport": 51000,
                            "proc": "svchost"}]}
    return visit


def opens_a_share(pc):
    pc.live = {"smbSessions": [{"clientIp": NEIGHBOUR, "clientUser": "PC\\alice", "numOpens": 1}]}


VISITS = [
    pytest.param(signs_in, f"logon:{BAD}:alice:3", id="remote-logon"),
    pytest.param(signs_in_over_remote_desktop, f"logon:{BAD}:alice:10", id="remote-desktop"),
    pytest.param(opens_a_session_without_a_name, f"logon:{BAD}:nameless:3", id="nameless"),
    pytest.param(guesses, f"fail:remote:{BAD}", id="failed-logon"),
    pytest.param(guesses_more_than_is_read, f"fail:remote:{BAD}", id="failed-logon-full-log"),
    pytest.param(tries_once_more_after_other_days, f"unusual:returns:{BAD}", id="unusual-returns"),
    pytest.param(tries_port_after_port, f"unusual:slow-scan:{NEIGHBOUR}", id="unusual-slow-scan"),
    pytest.param(connects(LAN_IP, NEIGHBOUR), f"conn:{NEIGHBOUR}:3389", id="inbound"),
    pytest.param(connects(ZT_IP, PEER), f"conn:{PEER}:3389", id="zt-inbound"),
    pytest.param(opens_a_share, f"smb:{NEIGHBOUR}:PC\\alice", id="smb-session")]


@pytest.mark.parametrize("seen_while_blocked", [True, False])
@pytest.mark.parametrize("visit,key", VISITS)
def test_who_comes_back_after_the_block_is_a_new_question(pc, visit, key, seen_while_blocked):
    visit(pc)
    assert key in pc.look()
    pc.now += 60
    assert pc.r.approve(pc.answer("block_hour")["id"], allowed)["state"] == "blocked"
    if seen_while_blocked:
        pc.pass_time(20)
        assert pc.look() == set()
    pc.pass_time(HOUR + 20)
    assert pc.blocks.held == {} and pc.look() == set()          # the block is over, and nothing new came
    pc.now += 600
    visit(pc)
    assert key in pc.look()
    assert pc.answer("block_hour")["state"] == "suggested" and pc.blocks.held == {}     # the owner still decides
    pc.now += 20
    assert pc.look() == set()


# not the visitor of other days: the second try makes a warning of a note nobody was asked about
@pytest.mark.parametrize("visit,key", [v for v in VISITS if v.id != "unusual-returns"])
def test_what_is_still_in_the_log_makes_no_block_the_day_after(pc, visit, key):
    pc.auto()
    visit(pc)
    assert key in pc.look()
    pc.now += 40
    visit(pc)                                   # goes on while the AI thinks
    assert pc.answer("block_hour")["state"] == "blocked"
    for _ in range(3):
        pc.pass_time(HOUR / 2)
        assert pc.look() == set()
    pc.now = START + DAY + 20                   # the answer is a day old, the last rows are not yet
    assert pc.look() == set() and pc.blocks.held == {}


def test_what_was_first_seen_under_the_block_is_asked_about_once(pc):
    pc.auto()
    guesses(pc)
    assert pc.look()
    signs_in(pc)                                # one of the guesses was right, just before the block
    pc.answer("block_hour")
    assert pc.look() == set()
    pc.pass_time(HOUR + 20)
    assert pc.look() == {f"logon:{BAD}:alice:3"}
    pc.answer("block_hour")
    pc.pass_time(HOUR + 20)
    assert pc.look() == set() and pc.blocks.held == {}


def test_who_keeps_coming_back_uses_no_more_questions_and_blocks_than_the_limits_allow(pc):
    pc.auto()
    asked = blocked = 0
    for _ in range(3 * respond.ASKS_PER_HOUR):
        signs_in_over_remote_desktop(pc)
        if pc.look():
            asked, blocked = asked + 1, blocked + (pc.answer("block_hour")["state"] == "blocked")
        pc.blocks.held.clear()
        pc.now += 60
    assert asked == respond.ASKS_PER_HOUR - respond.OTHERS_PER_HOUR and blocked == respond.AUTO_BLOCKS_PER_HOUR


def test_a_block_covers_what_the_same_address_was_asked_about_before(rig):
    door, guess = finding(key="door", severity="warning", kind="inbound"), finding(count=9)
    rig.decide("nothing", door)
    rig.auto()
    rig.decide("block_hour", guess)
    rig.blocks.held.clear()
    rig.r.consider([door], allowed)
    assert rig.r.next_case()["key"] == "door"


def test_what_got_worse_before_the_block_took_hold_is_covered_by_it(rig):
    rig.auto()
    rig.decide("block_hour", finding(severity="warning", count=2, newest=2))
    worse = finding(count=30, newest=30)
    rig.r.consider([worse], allowed)
    rig.blocks.held.clear()
    rig.r.consider([worse], allowed)
    assert rig.r.next_case() is None
    rig.r.consider([finding(count=30, newest=31)], allowed)
    assert rig.r.next_case()


def test_what_got_worse_is_asked_about_when_the_owner_lifted_the_block(rig):
    rig.auto()
    rig.decide("block_hour", finding(severity="warning", count=2, newest=2))
    worse = finding(count=30, newest=30)
    rig.r.consider([worse], allowed)
    rig.r.lift(BAD)
    rig.r.consider([worse], allowed)
    assert rig.r.next_case()


@pytest.mark.parametrize("why", ["the limit", "a failed check", "windows"])
def test_what_automatic_could_not_block_at_that_moment_is_a_new_question_if_it_goes_on(pc, why):
    pc.auto()
    signs_in(pc)
    pc.look()
    if why == "the limit":
        pc.r._auto = [pc.now] * respond.AUTO_BLOCKS_PER_HOUR
    pc.blocks.error = "Windows is busy" if why == "windows" else None
    problem = "the firewall could not be read" if why == "a failed check" else ""
    assert pc.answer("block_hour", problem)["state"] == "suggested" and pc.blocks.held == {} and len(pc.told) == 1
    pc.blocks.error = None
    pc.now += respond.SUGGESTION_LASTS + 20                 # nobody clicked
    assert pc.look() == set()
    signs_in(pc)
    assert pc.look() == {f"logon:{BAD}:alice:3"}
    assert pc.answer("block_hour")["state"] == "blocked"


@pytest.mark.parametrize("full", [True, False])
def test_a_suggestion_nobody_took_is_no_new_question_where_the_owner_decides(rig, full):
    door = finding(kind="zt-inbound")
    rig.decide("block_hour", door)                          # asks first
    rig.now += respond.SUGGESTION_LASTS + 1
    rig.r.consider([door], allowed)
    assert rig.r.next_case() is None
    rig.auto()
    other = finding(FRIEND, kind="zt-inbound")
    rig.decide("block_hour", other)
    rig.r.lift(FRIEND)
    rig.r._auto = [rig.now] * respond.AUTO_BLOCKS_PER_HOUR * full
    held = rig.decide("block_hour", finding(FRIEND, key="worse"))
    assert held["state"] == "suggested"                     # the owner lifted one, whatever else is in the way
    rig.now += respond.SUGGESTION_LASTS + 1
    rig.r.consider([other], allowed)
    assert rig.r.next_case() is None


def test_a_block_that_was_refused_is_told_and_looked_at_again_when_it_may_be_made(rig):
    rig.auto()
    door = finding(kind="zt-inbound")

    def not_now(ip):
        return "this PC has not been read lately"
    assert rig.decide("block_hour", door, refused=not_now)["state"] == "closed" and rig.blocks.held == {}
    assert len(rig.told) == 1 and "was not blocked" in rig.told[0]
    [line] = [e for e in core.read_events() if "was not blocked" in e["title"]]
    assert line["severity"] == "warning" and line["source"] == BAD and "has not been read" in line["detail"]
    rig.r.consider([door], not_now)
    assert rig.r.next_case() is None
    rig.r.consider([door], allowed)
    assert rig.r.next_case()


@pytest.mark.parametrize("newest", [None, "7", True, [7], float("nan"), 10**400])
def test_nonsense_as_the_newest_thing_is_nothing_new(rig, newest):
    rig.auto()
    rig.decide("block_hour", finding(kind="unusual", newest=newest))
    rig.blocks.held.clear()
    rig.r.consider([finding(kind="unusual", newest=newest)], allowed)
    assert rig.r.next_case() is None


def test_a_restart_goes_on_with_the_same_file(rig):
    rig.auto()
    rig.decide("block_hour", finding(kind="remote-logon", newest=7))
    after = rig.responder(type(rig.blocks)())
    assert after.mode == "auto" and len(after._asked) == len(after._auto) == 1
    after.consider([finding(kind="remote-logon", newest=7)], allowed)       # the block ended with the program
    assert after.next_case() and after.view(GOOD_LAYER)["asksLeft"] == respond.ASKS_PER_HOUR - 1


def test_the_number_in_the_log_is_not_told_to_the_ai(pc):
    signs_in(pc)
    guesses(pc)
    events = pc.detector.analyse({**copy.deepcopy(pc.snap), **{n: [r for _, r in k] for n, k in pc.log.items()}})
    assert all(e["meta"]["newest"] for e in events if e["kind"] in ("remote-logon", "failed-logon"))
    assert "newest" not in str([redact.finding(e, redact.Redactor()) for e in events])
