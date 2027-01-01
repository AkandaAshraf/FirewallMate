"""The questions the AI may get, and who can use them up.

All addresses share 6 an hour and 30 a day. Notes may not take the last of
them from the alerts, and warnings may not take the very last from what is
critical. Addresses close to each other have a share, because one neighbour can
take as many as they like. Many addresses from everywhere that are all critical
can still use them up: then the page says so, and nothing is blocked by a rule
in the AI's place.
"""
import pytest
from test_respond import GOOD_LAYER, Rig, allowed, finding

from ztmon import respond


@pytest.fixture
def rig():
    rig = Rig()
    rig.now = 1_000_000.0
    return rig


def many(severity, first=1, count=8, where="198.18.{}.9"):
    """Addresses that have nothing to do with each other, or, with another `where`, neighbours."""
    kind = "unusual" if severity == "info" else "failed-logon"
    return [finding(where.format(n), key=f"{severity}:{where.format(n)}", severity=severity, kind=kind)
            for n in range(first, first + count)]


NEIGHBOURS = ["198.51.100.{}", "2001:db8:1:{}::9"]          # with IPv6 one connection has thousands of networks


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


@pytest.mark.parametrize("where", NEIGHBOURS)
def test_one_neighbour_with_many_addresses_leaves_questions_for_the_others(rig, where):
    assert judged(rig, many("critical", where=where)) == respond.ASKS_PER_HOUR - respond.OTHERS_PER_HOUR
    held_back = waiting(rig)
    assert len(held_back) == 8 - respond.ASKS_PER_HOUR + respond.OTHERS_PER_HOUR
    assert all("addresses close to this one" in case["note"] for case in held_back)     # the page says why they wait
    assert rig.r.view(GOOD_LAYER)["askLimit"] == ""
    assert judged(rig, many("critical", 101)) == respond.OTHERS_PER_HOUR
    rig.now += 3601
    assert rig.r.next_case() and not any("close to this one" in case["note"] for case in waiting(rig))  # free again
    assert judged(rig, []) == respond.ASKS_PER_HOUR
    assert not any("close to this one" in case["note"] for case in rig.r.view(GOOD_LAYER)["cases"]
                   if case["state"] == "closed")


def in_a_day(rig, severity, first, hours=9):
    asked = 0
    for hour in range(hours):
        asked += judged(rig, many(severity, first + 8 * hour, where=NEIGHBOURS[0]))
        rig.now += 3601
    return asked


def test_the_share_of_a_day_is_kept_too(rig):
    """At home all devices are neighbours: notes about them must not cost the alerts about them their questions."""
    began = rig.now
    assert in_a_day(rig, "info", 1) == 15 == respond.ASKS_PER_DAY - respond.KEPT_PER_DAY - respond.OTHERS_PER_DAY
    assert in_a_day(rig, "warning", 81, 3) == 5 == respond.KEPT_PER_DAY - respond.CRITICAL_PER_DAY
    assert in_a_day(rig, "critical", 161, 3) == 5 == respond.CRITICAL_PER_DAY
    assert judged(rig, many("critical", 101)) == 5 == respond.OTHERS_PER_DAY
    rig.now = began + 2 * 86400
    assert judged(rig, many("critical", 200, where=NEIGHBOURS[0])) == respond.ASKS_PER_HOUR
    # nothing counts any more, and the three from elsewhere that had waited are among them
    assert sorted(near for _, near in rig.r._askers) == [*(f"198.18.{n}.0/24" for n in (106, 107, 108)),
                                                         *["198.51.100.0/24"] * 3]


def test_three_notes_and_a_warning_at_home_leave_a_question_for_what_is_critical_there(rig):
    assert judged(rig, many("info", where=NEIGHBOURS[0])) == 3
    assert judged(rig, many("warning", 101, where=NEIGHBOURS[0])) == 1
    assert judged(rig, many("critical", 201, where=NEIGHBOURS[0])) == 1
    assert judged(rig, many("critical", 101)) == 1                  # and one for somebody else


def test_whoever_was_asked_about_least_comes_first(rig):
    crowd = many("critical", where=NEIGHBOURS[0])
    assert judged(rig, crowd[:2]) == 2
    rig.now += 60
    rig.r.consider(crowd[2:4], allowed)
    rig.now += 60
    rig.r.consider(many("critical", 101, 1), allowed)               # the last to come
    assert rig.r.next_case()["key"] == "critical:198.18.101.9"
    rig.r.consider(many("warning", 102, 1), allowed)
    rig.r.taken(rig.r.next_case()["id"])
    rig.r.decide(rig.r._cases[next(i for i, c in rig.r._cases.items() if c["state"] == "asking")]["id"], "nothing", "",
                 "claude", allowed, "")
    assert rig.r.next_case()["key"] == "critical:198.51.100.3"      # and what is critical before any warning


def test_a_crowd_does_not_push_the_finding_about_somebody_else_off_the_list(rig):
    crowd = many("critical", 1, 200, where=NEIGHBOURS[0])
    rig.r.consider([*crowd, *many("critical", 101, 1)], allowed)
    rig.r.consider(crowd, allowed)
    keys = [case["key"] for case in rig.r.view(GOOD_LAYER)["cases"]]
    assert len(keys) == respond.CASES_KEPT and "critical:198.18.101.9" in keys
    assert "critical:198.51.100.1" in keys                          # and of the crowd the oldest stay


@pytest.mark.parametrize("ip, near", [("198.51.100.7", "198.51.100.0/24"), ("2001:db8:1:2::7", "2001:db8:1::/48"),
                                      ("fe80::1", "fe80::/48"), ("nonsense", "nonsense")])
def test_what_counts_as_close(ip, near):
    assert respond._near(ip) == near


def test_the_totals_and_what_is_kept_fit_together():
    assert 0 < respond.OTHERS_PER_HOUR < respond.CRITICAL_PER_HOUR and respond.OTHERS_PER_DAY > 0
    assert (respond.ASKS_PER_HOUR, respond.ASKS_PER_DAY, respond.AUTO_BLOCKS_PER_HOUR) == (6, 30, 5)
    assert 0 < respond.CRITICAL_PER_HOUR < respond.KEPT_PER_HOUR < respond.ASKS_PER_HOUR
    assert 0 < respond.CRITICAL_PER_DAY < respond.KEPT_PER_DAY < respond.ASKS_PER_DAY
