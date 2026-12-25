"""The questions the AI may get, and who can use them up.

All addresses share 6 an hour and 30 a day. Notes may not take the last of
them from the alerts, and warnings may not take the very last from what is
critical. Many addresses that are all critical can still use them up: then the
page says so, and nothing is blocked by a rule in the AI's place.
"""
import pytest
from test_respond import GOOD_LAYER, Rig, allowed, finding

from ztmon import respond


@pytest.fixture
def rig():
    rig = Rig()
    rig.now = 1_000_000.0
    return rig


def many(severity, first=1, count=8):
    kind = "unusual" if severity == "info" else "failed-logon"
    return [finding(f"198.51.100.{n}", key=f"{severity}:{n}", severity=severity, kind=kind)
            for n in range(first, first + count)]


def judged(rig, events):
    """How many of these the AI is asked about now. It sees no need to act on any."""
    rig.r.consider(events, allowed)
    asked = 0
    while case := rig.r.next_case():
        rig.r.taken(case["id"])
        rig.r.decide(case["id"], "nothing", "", "claude", allowed, "")
        asked += 1
    return asked


def waiting(rig):
    return [case for case in rig.r.view(GOOD_LAYER)["cases"] if case["state"] == "waiting"]


def test_warnings_from_many_addresses_leave_questions_for_what_is_critical(rig):
    assert judged(rig, many("warning")) == respond.ASKS_PER_HOUR - respond.CRITICAL_PER_HOUR
    view = rig.r.view(GOOD_LAYER)
    assert view["asksLeft"] == respond.CRITICAL_PER_HOUR and view["askLimit"] == ""
    held_back = waiting(rig)
    assert len(held_back) == 8 - (respond.ASKS_PER_HOUR - respond.CRITICAL_PER_HOUR)
    assert all("kept for critical alerts" in case["note"] for case in held_back)       # the page says why they wait
    assert judged(rig, many("critical", 101, 1)) == 1
    assert rig.blocks.held == {}                                    # nothing was blocked by a rule in the AI's place


def test_the_same_holds_for_the_questions_of_a_day(rig):
    used = respond.ASKS_PER_DAY - respond.CRITICAL_PER_DAY
    rig.r._asked = [rig.now - 80_000 + n * 1000 for n in range(used)]          # none of them in this hour
    assert judged(rig, many("warning")) == 0 and "kept for critical alerts" in waiting(rig)[0]["note"]
    assert judged(rig, many("critical", 101, 3)) == 3


def test_notes_leave_more_than_warnings_do(rig):
    assert judged(rig, many("info")) == respond.ASKS_PER_HOUR - respond.KEPT_PER_HOUR
    assert all("kept for alerts" in case["note"] for case in waiting(rig))
    assert judged(rig, many("warning")) == respond.KEPT_PER_HOUR - respond.CRITICAL_PER_HOUR
    assert judged(rig, many("critical", 101)) == respond.CRITICAL_PER_HOUR
    assert len(rig.r._asked) == respond.ASKS_PER_HOUR              # the total is what it was


def test_what_was_held_back_is_asked_when_there_are_questions_again(rig):
    judged(rig, many("warning"))
    rig.now += 3601
    assert judged(rig, []) == respond.ASKS_PER_HOUR - respond.CRITICAL_PER_HOUR
    assert not any("kept for" in case["note"] for case in rig.r.view(GOOD_LAYER)["cases"]
                   if case["state"] == "closed")


def test_many_addresses_that_are_all_critical_still_use_them_up_and_the_page_says_so(rig):
    assert judged(rig, many("critical")) == respond.ASKS_PER_HOUR
    view = rig.r.view(GOOD_LAYER)
    assert view["asksLeft"] == 0 and len(waiting(rig)) == 8 - respond.ASKS_PER_HOUR
    assert "all the questions it may get for now" in view["askLimit"]
    assert "again in about 60 minute(s)" in view["askLimit"]
    assert "no new one is blocked" in view["askLimit"] and rig.blocks.held == {}


def test_the_totals_and_what_is_kept_fit_together():
    assert (respond.ASKS_PER_HOUR, respond.ASKS_PER_DAY, respond.AUTO_BLOCKS_PER_HOUR) == (6, 30, 5)
    assert 0 < respond.CRITICAL_PER_HOUR < respond.KEPT_PER_HOUR < respond.ASKS_PER_HOUR
    assert 0 < respond.CRITICAL_PER_DAY < respond.KEPT_PER_DAY < respond.ASKS_PER_DAY
