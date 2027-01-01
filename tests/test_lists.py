"""The threat lists (ztmon/lists.py): reading and checking them, when they are due, what a download may
do, and what met a list. Nothing here goes online, and every list is made up.

The addresses of the made-up lists are real ones, because the program refuses a list with addresses that
are reserved for documents. They were taken at random and stand for nobody.
"""
import itertools
import json
import threading
import time

import pytest
from test_limits_kept import held_by_another, windows

from ztmon import core, lists
from ztmon.lists import BETWEEN, DAY, HOUR, SOURCES, ListError, checked

DROP4, DROP6, HOSTS = (SOURCES[i] for i in ("drop4", "drop6", "hosts"))
NOON = time.mktime((2026, 6, 15, 12, 0, 0, 0, 0, -1))


def nets4(count=300, first=20):
    return [f"{first + n // 256}.{n % 256}.8.0/24" for n in range(count)]


def nets6(count=40):
    return [f"2a0f:{n + 1:x}::/32" for n in range(count)]


def hosts(count=300):
    return [f"30.{n // 250}.7.{n % 250 + 1}/32" for n in range(count)]


GOOD = {"drop4": nets4(), "drop6": nets6(), "hosts": hosts()}


class Clock:
    def __init__(self, now=NOON):
        self.now = now

    def __call__(self):
        return self.now


class Owner:
    """What the owner chose."""

    def __init__(self, on=True, at="12:00"):
        self.on, self.at = on, at

    def __call__(self):
        return self.on, self.at


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def owner():
    return Owner()


@pytest.fixture
def held(clock, owner):
    return fresh(owner, clock)


def fresh(owner, clock, **more):
    made = lists.Lists(owner, "2.0.1", clock, **more)
    made._spread = 0
    return made


def fetch(held, ident, entries=None, made=None, note="2026-06-15 (c) 2026 The Spamhaus Project SLU"):
    """Hand over one list, as fetch_lists.py does."""
    run = held._run["id"]
    entries = GOOD[ident] if entries is None else entries
    for n in range(0, len(entries), 100):
        held.part(run, ident, entries[n:n + 100])
    held.done(run, ident, len(entries), int(held._clock()) - 3600 if made is None else made, note)


def whole(held, by_hand=False):
    """A download in which all goes well."""
    assert held.begin(by_hand)
    job = held.job()
    for ident in job["fetch"]:
        if ident == "release":
            held.release(job["run"], "2.0.1")
        else:
            fetch(held, ident)
    assert held.view()["running"] is False
    return job["fetch"]


# ------------------------------------------------------------------- reading
def drop(entries, **last):
    rows = [{"cidr": e, "sblid": "SBL1", "rir": "ripencc"} for e in entries]
    rows.append({"type": "metadata", "timestamp": 1_781_000_000, "records": len(entries),
                 "copyright": "(c) 2026 The Spamhaus Project SLU", "terms": "https://example.org", **last})
    return "\n".join(json.dumps(r) for r in rows) + "\n"


def rules(addresses, day="2026_06_12"):
    return ("# Copyright (c) 2026, Proofpoint, Inc.\n\n"
            f'alert ip [{",".join(addresses)}] any -> $HOME_NET any (msg:"ET COMPROMISED Known Compromised or Hostile '
            'Host Traffic group 1"; reference:url,doc.example.org/bin; threshold: type limit, track by_src, seconds '
            f"60, count 1; classtype:misc-attack; sid:2500000; rev:7000; metadata:updated_at {day};)\n")


def test_both_forms_are_read_with_their_date_and_who_made_them():
    entries, note, made = lists.read_drop(drop(GOOD["drop4"]))
    assert entries == GOOD["drop4"] and made == 1_781_000_000
    assert note == "2026-06-09 (c) 2026 The Spamhaus Project SLU"
    entries, note, made = lists.read_rules(rules(["30.1.2.3", "30.1.2.4"]) + rules(["30.1.2.5"], "2026_06_14"))
    assert entries == ["30.1.2.3/32", "30.1.2.4/32", "30.1.2.5/32"]
    assert note == "2026-06-14 (c) Emerging Threats" and time.gmtime(made)[:3] == (2026, 6, 14)


@pytest.mark.parametrize("text", [
    "", "<html>try again later</html>", drop(GOOD["drop4"]).rsplit("\n", 2)[0],          # the last line is missing
    drop(GOOD["drop4"], records=299), drop(GOOD["drop4"], records="300"), drop(GOOD["drop4"], timestamp=None),
    drop(GOOD["drop4"], timestamp=True), drop(GOOD["drop4"], timestamp=2**40), "[1, 2]\n" + drop(GOOD["drop4"]),
    '{"cidr": 7}\n' + drop(GOOD["drop4"]), "[" * 100_000])
def test_a_drop_file_that_is_not_whole_is_not_read(text):
    with pytest.raises(ListError):
        lists.read_drop(text)


@pytest.mark.parametrize("text", [
    "", "# only words\n", rules(["30.1.2.3"]).replace("alert ip", "pass ip"),
    rules(["30.1.2.3"]).replace("ET COMPROMISED", "ET POLICY"), rules(["30.1.2.3"], "2026_13_99"),
    rules(["30.1.2.3"]).replace("updated_at", "created_at"), rules(["30.1.2.3"]) + "drop everything\n",
    rules(["!30.1.2.3"]), rules(["30.1.2.3"])[:120],
    rules(["30.1.2.3"], "9999_01_01"), rules(["30.1.2.3"], "1969_01_01"), rules(["30.1.2.3"], "1600_01_01")])
def test_rules_of_another_form_are_not_read(text):
    with pytest.raises(ListError):
        lists.read_rules(text)


def test_a_note_holds_words_and_nothing_a_page_could_run():
    assert lists._plain("(c) 2026 The Spamhaus Project SLU") == "(c) 2026 The Spamhaus Project SLU"
    for bad in ("<b>x</b>", "a\x1b[2J", "x" * 300 + "<", 7, None, "javascript:alert`1`"):
        assert not set(lists._plain(bad)) & set("<>`\x1b\"'")
        assert len(lists._plain(bad)) <= 120


# ------------------------------------------------------------------ checking
@pytest.mark.parametrize("source, good", [(DROP4, nets4()), (DROP6, nets6()), (HOSTS, hosts())])
def test_a_good_list_is_taken_once_each_and_in_order(source, good):
    nets = checked(source, [*reversed(good), good[0]])
    assert [str(n) for n in nets] == sorted(good, key=lambda t: nets.index(lists.ipaddress.ip_network(t)))
    assert len(nets) == len(good)


@pytest.mark.parametrize("source, bad, why", [
    (DROP4, "10.1.0.0/16", "not on the internet"), (DROP4, "192.168.1.0/24", "not on the internet"),
    (DROP4, "100.64.0.0/12", "not on the internet"), (DROP4, "127.0.0.1/32", "not on the internet"),
    (DROP4, "224.0.0.0/24", "not on the internet"), (DROP4, "0.0.0.0/12", "not on the internet"),
    (DROP4, "0.0.0.0/0", "too large"), (DROP4, "20.0.0.0/8", "too large"),
    (DROP4, "8.8.8.0/24", "public DNS"), (DROP4, "1.1.1.1/32", "public DNS"), (DROP4, "9.0.0.0/12", "public DNS"),
    (DROP4, "20.1.2.3/16", "not an address"), (DROP4, "20.1.2.0/33", "not an address"),
    (DROP4, "20.1.2.0", "not an address"), (DROP4, "example.org/24", "not an address"),
    (DROP4, " 20.1.2.0/24", "not an address"), (DROP4, "20.1.2.0/24\n", "not an address"),
    (DROP4, "٢٠.1.2.0/24", "not an address"), (DROP4, 7, "not an address"), (DROP4, None, "not an address"),
    (DROP4, "2a0f:1::/32", "wrong kind"), (DROP6, "20.1.2.0/24", "wrong kind"),
    (DROP6, "fe80::/64", "not on the internet"), (DROP6, "fd00::/48", "not on the internet"),
    (DROP6, "2001:db8::/32", "not on the internet"), (DROP6, "::ffff:0:0/96", "not on the internet"),
    (DROP6, "64:ff9b::/96", "not on the internet"), (DROP6, "2606:4700:4700::/48", "public DNS"),
    (DROP6, "2a00::/12", "too large"), (HOSTS, "30.1.2.0/24", "too large"), (HOSTS, "9.9.9.9/32", "public DNS"),
])
def test_one_entry_that_cannot_be_right_spoils_the_whole_list(source, bad, why):
    good = GOOD[source.ident]
    assert checked(source, good)
    with pytest.raises(ListError, match=why):
        checked(source, [*good, bad])


def test_a_list_that_is_too_short_too_long_or_covers_too_much_is_refused():
    with pytest.raises(ListError, match="too short"):
        checked(DROP4, nets4(199))
    with pytest.raises(ListError, match="too short"):
        checked(DROP4, nets4(1) * 500)                                 # the same one again and again
    with pytest.raises(ListError, match="too long"):
        checked(HOSTS, (f"30.{n >> 16 & 63}.{n >> 8 & 255}.{n & 255}/32" for n in range(20_001)))
    with pytest.raises(ListError, match="covers too much"):
        checked(DROP4, [*nets4(), *(f"{n}.0.0.0/12" for n in range(40, 104))])
    with pytest.raises(ListError, match="covers too much"):
        checked(DROP6, [f"2a{n:02x}::/24" for n in range(9)])


@pytest.mark.parametrize("before, now, taken", [
    (0, 300, True), (300, 300, True), (900, 300, True), (901, 300, False), (100, 300, True), (99, 300, False),
    (29, 300, True)])
def test_a_list_that_changes_too_much_at_once_is_not_believed(before, now, taken):
    assert lists.alike(now, before) is taken


def test_a_list_that_is_still_so_much_longer_two_days_later_is_taken(held, owner, clock):
    """A wrong one that once got in must not keep the right ones out until it is too old."""
    def offer(many, keeper=held):
        clock.now += DAY + 1
        keeper.begin()
        run = keeper.job()["run"]
        keeper.part(run, "drop4", nets4(many))
        keeper.done(run, "drop4", many, int(clock.now))
    whole(held)                                             # 300
    with pytest.raises(ListError, match="from 300 to 1000"):
        offer(1000)
    offer(250)                                              # as ever, so the odd one is forgotten
    with pytest.raises(ListError, match="from 250 to 1000"):
        offer(1000)
    with pytest.raises(ListError, match="from 250 to 1100"):
        offer(1100)                                         # one day after the last 1000
    again = lists.Lists(owner, "2.0.0", clock=clock)        # a restart forgets nothing of it
    assert again.view()["groups"][0]["entries"] == 250 + len(GOOD["drop6"])
    offer(1200, again)
    assert again.view()["groups"][0]["entries"] == 1200 + len(GOOD["drop6"]) and again._jumped == {}


# ----------------------------------------------------------------- comparing
def test_an_address_is_found_in_however_it_is_written(held):
    whole(held)
    for address in ("20.5.8.77", "::ffff:20.5.8.77", "::FFFF:1405:84d", "64:ff9b::1405:84d", "20.5.8.77"):
        assert held.find(address) == ("drop4", "20.5.8.0/24"), address
    assert held.find("2a0f:1:2::9") == held.find("2A0F:1:2::9%7") == ("drop6", "2a0f:1::/32")
    assert held.find("30.0.7.3") == ("hosts", "30.0.7.3/32")
    for address in ("20.5.9.77", "30.0.7.0", "2a10::1", "", "?", "*", "example.org", "20.5.8", "::1", "0.0.0.0"):
        assert held.find(address) is None, address


def test_the_network_list_counts_before_the_other(held):
    held.begin()
    held.job()
    fetch(held, "drop4", [*nets4(), "30.0.7.0/24"])
    fetch(held, "hosts")
    assert held.find("30.0.7.3") == ("drop4", "30.0.7.0/24") and held.find("30.1.7.3")[0] == "hosts"


def test_nothing_is_compared_while_it_is_switched_off(held, owner):
    whole(held)
    assert held.find("20.5.8.77")
    owner.on = False
    assert held.find("20.5.8.77") is None and held.due() is False and held.begin() is False
    owner.on = True
    assert held.find("20.5.8.77")


def test_the_cache_does_not_grow_for_ever(held, monkeypatch):
    whole(held)
    monkeypatch.setattr(lists, "CACHED", 50)
    for n in range(1000):
        assert held.find(f"20.5.8.{n % 250}") and held.find(f"40.{n % 250}.1.{n % 200}") is None
        assert len(held._table._known) <= 50


# ---------------------------------------------------------------------- time
def test_it_is_due_at_the_chosen_time_and_then_not_until_the_next_day(held, clock):
    clock.now = NOON - 60
    assert held.due() is True                       # there was no list at all for yesterday
    whole(held)
    clock.now = NOON + 60                           # a list as fresh as that is fresh enough
    assert held.due() is False
    clock.now = NOON + DAY - 60
    assert held.due() is False
    clock.now = NOON + DAY + 1
    assert held.due() is True
    whole(held)
    assert held.due() is False


def test_a_time_at_which_the_pc_was_off_is_made_up_for(held, clock):
    whole(held)
    clock.now = NOON + 5 * DAY + 7 * HOUR
    assert held.due() is True


@pytest.mark.parametrize("now, at, minutes, back", [
    ((2026, 6, 15, 12, 0), "12:00", 0, 0), ((2026, 6, 15, 11, 59), "12:00", 0, 24 * 60 - 1),
    ((2026, 6, 15, 0, 5), "23:55", 0, 10), ((2026, 6, 15, 0, 5), "23:55", 11, 24 * 60 - 1),
    ((2026, 1, 1, 0, 0), "00:00", 0, 0), ((2026, 3, 1, 1, 0), "02:00", 0, 23 * 60)])
def test_the_last_moment_that_was_due(now, at, minutes, back):
    moment = time.mktime((*now, 0, 0, 0, -1))
    assert moment - lists.last_moment(moment, at, minutes) == back * 60


def test_not_every_pc_asks_in_the_same_minute():
    assert {lists.Lists(Owner(), "2.0.1", Clock())._spread for _ in range(400)} == set(range(lists.SPREAD_MINUTES))


def test_after_a_failure_it_waits_longer_each_time_and_then_until_the_next_day(held, clock):
    tried = []
    while clock.now < NOON + DAY:
        if held.due():
            assert held.begin()
            tried.append(clock.now - NOON)
            job = held.job()
            for ident in job["fetch"]:
                held.failed(job["run"], ident, "refused")
        clock.now += 60
    assert [round(t / BETWEEN) for t in tried] == [0, 1, 3, 7]
    assert held.due() is True                               # a new day, a new try
    assert all(b - a >= BETWEEN for a, b in itertools.pairwise(tried))


def test_only_what_failed_is_asked_for_again(held, clock):
    held.begin()
    job = held.job()
    fetch(held, "drop4")
    fetch(held, "drop6")
    held.release(job["run"], "2.0.1")
    held.failed(job["run"], "hosts", "slow")
    clock.now += BETWEEN
    assert held.due() and held.begin() and held.job()["fetch"] == ["hosts"]


def test_without_a_network_nobody_was_bothered_and_it_tries_again_soon(held, clock):
    waits = []
    for _ in range(8):
        since = clock.now
        while not held.due():
            clock.now += 30
        waits.append(round((clock.now - since) / 60))
        held.begin()
        job = held.job()
        for ident in job["fetch"]:
            held.failed(job["run"], ident, "offline")
        assert held.wait() == 0                             # and the owner may try at once
    assert waits == [0, 5, 10, 20, 40, 65, 65, 65]
    clock.now += BETWEEN
    whole(held)
    assert held.due() is False and held._offline == 0


def test_a_list_that_came_and_was_refused_is_not_asked_for_again_within_the_hour(held, clock):
    held.begin()
    job = held.job()
    for ident in job["fetch"]:
        if ident == "release":
            held.failed(job["run"], ident, "offline")
        else:
            with pytest.raises(ListError):
                fetch(held, ident, ["20.0.0.0/8"])
    clock.now += BETWEEN - 1
    assert held.due() is False and held.wait() == 1
    clock.now += 1
    assert held.due() is True


def test_a_download_that_could_not_start_is_no_try(held, clock):
    assert held.begin() and held.begin() is False and held.due() is False
    held.give_up("the task is missing")
    assert "the task is missing" in held.view()["groups"][0]["problem"] and held.wait() == 0
    clock.now += lists.NO_START - 1
    assert held.due() is False
    clock.now += 1
    assert held.due() is True


@pytest.mark.parametrize("asked", [False, True])
def test_a_download_that_never_ends_is_given_up(held, clock, asked):
    held.begin()
    if asked:
        held.job()
    clock.now += lists.RUN_SECONDS
    assert held.due() is False and held.view()["running"] is False
    assert ("in time" if asked else "did not start") in held.view()["groups"][0]["problem"]
    clock.now += BETWEEN
    assert held.due() is True


def test_by_hand_not_more_than_once_an_hour(held, clock):
    whole(held)
    assert 0 < held.wait() <= BETWEEN and held.begin(by_hand=True) is False
    clock.now += BETWEEN
    assert held.wait() == 0 and held.due() is False
    assert whole(held, by_hand=True) == ["drop4", "drop6", "hosts", "release"]


def test_a_clock_that_was_wrong_does_not_stop_the_lists_for_years(held, clock, owner):
    clock.now = NOON + 3000 * DAY
    whole(held)
    clock.now = NOON                            # put right again
    held.due()                                  # looks every half minute
    clock.now += DAY + 1
    assert held.due() is True
    again = fresh(owner, clock)                 # also when it was off in between
    assert again.due() is True


# ------------------------------------------------------------------ a download
def test_a_job_is_told_once_and_only_while_there_is_one(held, owner):
    assert held.job() is None
    held.begin()
    assert held.job()["fetch"] == ["drop4", "drop6", "hosts", "release"] and held.job() is None
    held.give_up("x")
    assert held.job() is None


@pytest.mark.parametrize("run", ["", "0" * 32, None, 7, ["x"], "é" * 32])
def test_nothing_is_taken_that_nobody_asked_for(held, run):
    for call in (lambda r: held.part(r, "drop4", []), lambda r: held.done(r, "drop4", 0, 1),
                 lambda r: held.failed(r, "drop4", "slow"), lambda r: held.release(r, "9.0.0")):
        with pytest.raises(ListError, match="nobody asked"):
            call(run)                                       # nothing is going on
    held.begin()
    with pytest.raises(ListError, match="nobody asked"):
        held.part(held._run["id"], "drop4", [])             # nobody fetched the job yet
    job = held.job()
    with pytest.raises(ListError, match="nobody asked"):
        held.part(run, "drop4", GOOD["drop4"])
    with pytest.raises(ListError, match="nobody asked"):
        held.part(job["run"], "unknown", GOOD["drop4"])
    fetch(held, "drop4")
    with pytest.raises(ListError, match="nobody asked"):    # and each only once
        held.part(job["run"], "drop4", GOOD["drop4"])


def test_switched_off_while_it_downloads(held, owner):
    held.begin()
    job = held.job()
    owner.on = False
    with pytest.raises(ListError, match="nobody asked"):
        held.part(job["run"], "drop4", GOOD["drop4"])
    assert not (core.DATA / "lists.json").exists() or "20.5.8.0" not in (core.DATA / "lists.json").read_text("utf-8")


@pytest.mark.parametrize("entries, count, why", [
    (GOOD["drop4"], 299, "did not arrive whole"), (GOOD["drop4"], None, "did not arrive whole"),
    (GOOD["drop4"], True, "did not arrive whole"), ([], 0, "too short"),
    ([*GOOD["drop4"], "10.0.0.0/16"], 301, "not on the internet")])
def test_the_old_list_stays_when_the_new_one_is_wrong(held, clock, entries, count, why):
    whole(held)
    clock.now += DAY + 1
    held.begin()
    job = held.job()
    if entries:
        held.part(job["run"], "drop4", entries)
    with pytest.raises(ListError, match=why):
        held.done(job["run"], "drop4", count, int(clock.now))
    assert held.find("20.5.8.77") == ("drop4", "20.5.8.0/24")
    row = held.view()["groups"][0]
    assert why in row["problem"] and row["inUse"] and row["age"] == int(DAY) + 1


def test_a_part_that_is_too_much_ends_that_list_at_once(held):
    held.begin()
    job = held.job()
    with pytest.raises(ListError, match="too long"):
        held.part(job["run"], "drop4", ["20.1.2.0/24"] * 20_001)
    with pytest.raises(ListError, match="nobody asked"):
        held.part(job["run"], "drop4", ["20.1.2.0/24"])
    with pytest.raises(ListError, match="not an address"):
        held.part(job["run"], "drop6", ["x" * 49])
    with pytest.raises(ListError, match="not a part"):
        held.part(job["run"], "hosts", "30.1.2.3/32")


@pytest.mark.parametrize("made, why", [
    (None, "how old"), (0, "how old"), (-5, "how old"), ("today", "how old"), (True, "how old"),
    (int(NOON - 31 * DAY), "old copy"), (int(NOON - 2 * DAY), "old copy")])
def test_an_old_copy_is_not_taken_for_a_new_list(held, clock, made, why):
    whole(held)                                                     # made an hour before noon
    clock.now += BETWEEN
    held.begin(by_hand=True)
    job = held.job()
    held.part(job["run"], "drop4", GOOD["drop4"])
    with pytest.raises(ListError, match=why):
        held.done(job["run"], "drop4", 300, made)
    assert held.find("20.5.8.77")


def test_the_very_first_list_may_not_be_an_old_copy_either(held):
    held.begin()
    held.job()
    with pytest.raises(ListError, match="old copy"):
        fetch(held, "drop4", made=int(NOON - 31 * DAY))
    assert held.find("20.5.8.77") is None
    fetch(held, "drop6", made=int(NOON - 29 * DAY))
    assert held.find("2a0f:5::1") == ("drop6", "2a0f:5::/32")


@pytest.mark.parametrize("named, others, believed", [(21, 62, False), (21, 63, True), (20, 0, True), (21, 0, False)])
def test_a_list_that_accuses_what_everybody_uses_is_not_believed(owner, clock, named, others, believed):
    lately = [f"20.{n}.8.1" for n in range(named)] + [f"50.1.{n}.1" for n in range(others)]
    held = fresh(owner, clock, talked_to=lambda: lately)
    held.begin()
    held.job()
    if believed:
        fetch(held, "drop4")
    else:
        with pytest.raises(ListError, match=f"names {named} of the {named + others} addresses"):
            fetch(held, "drop4")
    assert (held.find("20.5.8.77") is not None) is believed


def test_a_pc_that_meets_many_listed_addresses_keeps_its_lists(owner, clock):
    """They are on the list in use, so they say nothing against the next copy of it, also when that is late."""
    lately: list[str] = []
    held = fresh(owner, clock, talked_to=lambda: lately)
    whole(held)
    lately += [f"20.{n}.8.1" for n in range(60)] + ["50.1.1.1"]
    for days in (1, 13, 20):                                # the last one comes after the copy in use has expired
        clock.now += days * DAY
        held.begin()
        assert "drop4" in held.job()["fetch"]
        fetch(held, "drop4")
        assert held.find("20.5.8.77") == ("drop4", "20.5.8.0/24")
        held.give_up("the rest is not needed here")


def test_what_another_list_names_already_says_nothing_against_a_list(owner, clock):
    lately = [f"20.{n}.8.1" for n in range(60)]
    held = fresh(owner, clock, talked_to=list)
    whole(held)
    held._talked_to = lambda: lately
    clock.now += DAY
    held.begin()
    held.job()
    fetch(held, "hosts", [f"{a}/32" for a in lately] + GOOD["hosts"][60:])
    assert "hosts" not in held._refused and "20.5.8.1/32" in map(str, held._parts["hosts"]["nets"])


@pytest.mark.parametrize("others, believed", [(62, False), (63, True)])
def test_a_new_copy_may_not_accuse_what_everybody_uses_either(owner, clock, others, believed):
    """The addresses named before count on neither side: many of them do not make room for a wrong copy."""
    before = [f"20.{n}.8.1" for n in range(60)]
    accused = [f"70.1.{n}.1" for n in range(21)]
    held = fresh(owner, clock, talked_to=list)
    whole(held)
    held._talked_to = lambda: before + accused + [f"50.1.{n}.1" for n in range(others)]
    clock.now += DAY
    held.begin()
    held.job()
    worse = [*GOOD["drop4"], "70.1.0.0/16"]
    if believed:
        fetch(held, "drop4", worse)
    else:
        with pytest.raises(ListError, match=r"names 21 of the 83 addresses .* that no list named before"):
            fetch(held, "drop4", worse)
    assert (held.find("70.1.5.1") is not None) is believed
    assert held.find("20.5.8.77")                           # either way there is a list in use


# --------------------------------------------------------------- on the disk
def test_the_lists_are_there_after_a_restart_and_checked_again(held, owner, clock):
    whole(held)
    clock.now += 60
    again = fresh(owner, clock)
    assert again.find("20.5.8.77") and again.due() is False and again.wait() > 0
    assert again.view()["groups"][0]["note"] == "2026-06-15 (c) 2026 The Spamhaus Project SLU"
    data = json.loads((core.DATA / "lists.json").read_text(encoding="utf-8"))
    data["parts"]["drop4"]["nets"].append("10.0.0.0/16")
    data["parts"]["hosts"]["nets"] = "all"
    data["parts"]["else"] = data["parts"]["drop6"]
    (core.DATA / "lists.json").write_text(json.dumps(data), encoding="utf-8")
    other = fresh(owner, clock)
    assert other.find("20.5.8.77") is None and other.find("2a0f:1::1") and set(other._parts) == {"drop6"}
    assert "not on the internet" in other.view()["groups"][0]["problem"]


def test_why_the_last_download_failed_is_known_after_a_restart(held, owner, clock):
    whole(held)
    clock.now += DAY
    held.begin()
    job = held.job()
    held.failed(job["run"], "drop4", "proof")
    fetch(held, "drop6")
    held.failed(job["run"], "release", "refused")
    clock.now += lists.RUN_SECONDS                                  # and the last one never ends
    held.due()
    before = held.view()
    assert [g["problem"] for g in before["groups"]] == [lists.REASONS["proof"], "the download did not finish in time"]
    after = fresh(owner, clock).view()
    assert after["groups"] == before["groups"] and after["release"] == before["release"]
    assert after["release"]["problem"] == lists.REASONS["refused"]
    clock.now += BETWEEN
    whole(fresh(owner, clock), by_hand=True)                        # a good one takes it away for good
    assert [g["problem"] for g in fresh(owner, clock).view()["groups"]] == ["", ""]


def test_a_reason_that_is_none_is_not_shown(owner, clock):
    kept = {"refused": {"drop4": "a\u202eb\n" + "c" * 400, "drop6": 7, "hosts": " \n", "else": "x", "release": ["x"]}}
    (core.DATA / "lists.json").write_text(json.dumps(kept), encoding="utf-8")
    held = fresh(owner, clock)
    assert set(held._refused) == {"drop4"} and len(held._refused["drop4"]) == 300
    assert held._refused["drop4"].startswith("abc") and held.view()["release"]["problem"] == ""


@pytest.mark.parametrize("data", [
    [], {}, {"parts": []}, {"refused": "x", "without": ["drop4"]},
    {"without": {"drop4": "x", "else": 5}}, {"parts": {"drop4": []}, "tries": "x", "release": 7},
    {"tries": [True, "x", -1, 1e300]},
    {"parts": {"drop4": {"at": NOON * 9, "nets": GOOD["drop4"]}}},
    {"parts": {"drop4": {"at": "now", "nets": GOOD["drop4"]}}},
    {"release": {"version": "9.9.9<b>", "at": 5}}])
def test_a_file_with_nonsense_in_it_is_no_list(owner, clock, data):
    (core.DATA / "lists.json").write_text(json.dumps(data), encoding="utf-8")
    held = fresh(owner, clock)
    assert held.find("20.5.8.77") is None and held.due() is True and held.view()["release"]["latest"] is None
    whole(held)
    assert held.find("20.5.8.77")


def test_a_file_that_cannot_be_read_is_not_written_over(owner, clock, monkeypatch):
    whole(fresh(owner, clock))
    before = (core.DATA / "lists.json").read_bytes()
    with monkeypatch.context() as today:
        today.setattr(core, "read_kept", lambda path, what: (None, False))
        held = fresh(owner, clock)
        clock.now += 2 * DAY
        assert held.due() is False and held.readable is False
        held._save()
        assert (core.DATA / "lists.json").read_bytes() == before
    assert held.due() is True and held.find("20.5.8.77")            # as soon as it can be read


@windows
def test_a_download_by_hand_stays_although_the_lists_could_not_be_read_at_the_start(owner, clock):
    whole(fresh(owner, clock))
    path = core.DATA / "lists.json"
    before = path.read_bytes()
    clock.now += DAY
    with held_by_another(path):
        new = fresh(owner, clock)
        assert new.readable is False and new.find("20.5.8.77") is None
        for _ in range(3):
            assert new.begin(by_hand=True) is False and new.due() is False
        assert new.view()["running"] is False
    assert path.read_bytes() == before
    assert new.begin(by_hand=True) and new.find("20.5.8.77")        # what was there is known again before the download
    new.job()
    fetch(new, "drop4", [*GOOD["drop4"], "20.77.0.0/16"])
    for _ in range(3):
        new.due()                                                   # every half minute
    assert new.find("20.77.1.1") and fresh(owner, clock).find("20.77.1.1")


def test_a_list_that_is_two_weeks_old_accuses_nobody(held, clock):
    whole(held)
    clock.now += lists.MAX_AGE - 1
    held.due()
    assert held.find("20.5.8.77")
    clock.now += 1
    held.due()                                                      # looks every half minute
    row = held.view()["groups"][0]
    assert held.find("20.5.8.77") is None and row["inUse"] is False and row["entries"] == 0 and row["age"]


def test_that_no_new_copy_came_is_not_said_before_one_was_asked_for(held, owner, clock):
    whole(held)
    names = [g.name for g in lists.GROUPS.values()]
    clock.now += lists.MAX_AGE + DAY                                # a holiday
    after = fresh(owner, clock)
    assert after.find("20.5.8.77") is None and after.too_old() == []
    assert after.begin() and after.too_old() == []
    job = after.job()
    for ident in job["fetch"]:
        assert after.too_old() == []
        after.failed(job["run"], ident, "refused")
    assert after.too_old() == names                                 # it was, and none came
    after.switched_on()                                             # it had been off, and now it is asked for again
    assert after.too_old() == [] and after.begin(by_hand=True) is False
    clock.now += BETWEEN
    assert after.begin(by_hand=True)
    after.give_up("it could not be started")
    assert after.too_old() == names


def test_a_download_that_never_ends_does_not_keep_that_back(held, owner, clock):
    whole(held)
    clock.now += lists.MAX_AGE + DAY
    after = fresh(owner, clock)
    clock.now += lists.NO_WORD - 1
    assert after.too_old() == []
    clock.now += 1
    assert len(after.too_old()) == 2
    after.switched_on()
    clock.now -= DAY                                                # nor does a clock that was set back
    after._parts["drop4"]["at"] = after._parts["hosts"]["at"] = clock.now - lists.MAX_AGE
    assert len(after.too_old()) == 2


def test_a_list_that_never_came_is_told_after_days_also_over_restarts(held, owner, clock):
    names = [g.name for g in lists.GROUPS.values()]
    for day in range(5):
        held = fresh(owner, clock)                                  # a home PC is switched off every night
        assert held.never_came() == []                              # and nothing was tried yet on this day
        assert held.begin()
        job = held.job()
        for ident in job["fetch"]:
            if ident == "release":
                held.release(job["run"], "2.0.1")
            elif ident == "drop6":
                held.failed(job["run"], ident, "refused")
            elif day < 4:
                with pytest.raises(ListError):
                    held.done(job["run"], ident, 1, int(clock.now))
            else:
                fetch(held, ident)
        assert held.never_came() == ([] if day < 3 else names if day == 3 else names[:1]), day
        assert held.too_old() == []
        clock.now += DAY
    owner.on = False
    assert held.never_came() == []                                  # the owner's choice, so nothing to say
    owner.on = True
    held.switched_on()
    clock.now += lists.NO_WORD
    assert held.never_came() == [] and fresh(owner, clock)._without == {}   # from here on it counts anew


def test_a_start_that_never_works_counts_as_a_list_that_never_came(held, owner, clock):
    for _ in range(2):
        assert held.begin(by_hand=True)
        held.give_up("it could not be started")
        clock.now += lists.NONE_FOR
    assert len(held.never_came()) == 2
    clock.now -= 9 * DAY                                            # the clock was wrong, and was put right
    held.due()
    assert held.never_came() == []
    clock.now += lists.NONE_FOR
    assert len(held.never_came()) == 2
    whole(held, by_hand=True)
    clock.now += lists.NONE_FOR
    assert held.never_came() == []


def test_file_work_of_the_lists_that_does_not_come_back_keeps_nobody_waiting(held, owner, clock, monkeypatch):
    whole(held)
    clock.now += lists.MAX_AGE + DAY
    new, inside, go_on, answers = fresh(owner, clock), threading.Event(), threading.Event(), []

    def never_comes_back():
        inside.set()
        assert go_on.wait(120)
    monkeypatch.setattr(new, "_save", never_comes_back)
    assert new.begin()
    keeper = threading.Thread(target=new.job, daemon=True)
    looks = threading.Thread(target=lambda: answers.extend((new.too_old(), new.never_came(), new.view())), daemon=True)
    keeper.start()
    try:
        assert inside.wait(60)
        clock.now += lists.NO_WORD                                  # to end the download would be file work too
        looks.start()
        looks.join(60)
        assert not looks.is_alive() and len(answers) == 3 and keeper.is_alive()
        too_old, never_came, view = answers
        assert too_old == [g.name for g in lists.GROUPS.values()] and never_came == []
        assert view["running"] is True and view["wait"] == BETWEEN - lists.NO_WORD
        assert [g["inUse"] for g in view["groups"]] == [False, False]
    finally:
        go_on.set()
        keeper.join(60)
    assert not keeper.is_alive() and new.view()["running"] is False


# ------------------------------------------------------------- a newer version
@pytest.mark.parametrize("version, mine, is_newer", [
    ("2.1.0", "2.0.1", True), ("2.0.10", "2.0.9", True), ("10.0.0", "9.9.9", True), ("2.0.1", "2.0.1", False),
    ("2.0.0", "2.0.1", False), ("2.1", "2.0.1", False), ("v2.1.0", "2.0.1", False), ("2.1.0-rc1", "2.0.1", False),
    (None, "2.0.1", False), (3, "2.0.1", False), ("99999.0.0", "2.0.1", False), ("2.1.0\n", "2.0.1", False)])
def test_what_counts_as_newer(version, mine, is_newer):
    assert lists.newer(version, mine) is is_newer


def test_the_owner_is_told_of_a_newer_version_once(held, clock, owner):
    def ask(held, version):
        clock.now += DAY
        held.begin()
        job = held.job()
        try:
            return held.release(job["run"], version)
        finally:
            held.give_up("x")
    assert ask(held, "2.0.1") is None and held.view()["release"]["newer"] is False
    assert ask(held, "2.1.0") == "2.1.0" and held.view()["release"] == {
        "latest": "2.1.0", "newer": True, "problem": ""}
    assert ask(held, "2.1.0") is None and ask(fresh(owner, clock), "2.1.0") is None
    assert ask(held, "2.2.0") == "2.2.0"
    with pytest.raises(ListError):
        ask(held, "<script>")
    assert held.view()["release"]["latest"] == "2.2.0"


# ------------------------------------------------------------- what met a list
PROGRAMS = {1: ("browser", "program folder"), 2: ("svchost", "windows")}


@pytest.fixture
def hits(held, clock):
    whole(held)
    return lists.Hits(held.find, lambda pid: PROGRAMS.get(pid, ("unknown", "unknown")), clock)


def test_only_connections_with_a_listed_address_are_kept(hits):
    hits.add("tcp", "out", 1, 50000, "40.1.1.1", 443)
    assert hits.recent() == [] and not hits.news.is_set()
    hits.add("tcp", "out", 1, 50000, "::ffff:20.5.8.77", 443)
    row, = hits.recent()
    assert hits.news.is_set() and row["remote"] == "20.5.8.77" and row["port"] == 443
    assert (row["direction"], row["proc"], row["list"], row["network"]) == ("out", "browser", "drop4", "20.5.8.0/24")
    hits.add("tcp", "in", 2, 8080, "30.0.7.3", 40000)
    assert {(r["direction"], r["port"], r["list"]) for r in hits.recent()} == {("out", 443, "drop4"),
                                                                            ("in", 8080, "hosts")}


def test_the_same_one_again_is_no_news(hits, clock):
    hits.add("tcp", "out", 1, 50000, "20.5.8.77", 443)
    hits.news.clear()
    clock.now += 60
    hits.add("tcp", "out", 1, 50001, "20.5.8.77", 80)
    row, = hits.recent()
    assert not hits.news.is_set() and row["last"] - row["first"] == 60 and row["port"] == 80
    clock.now += lists.KEEP_HITS
    assert hits.recent() == []


def test_a_harmless_port_later_does_not_cover_up_a_remote_control_port(hits):
    hits.add("tcp", "in", 2, 443, "30.0.7.3", 40000)
    hits.news.clear()
    hits.add("tcp", "in", 2, 80, "30.0.7.3", 40001)
    assert not hits.news.is_set() and hits.recent()[0]["port"] == 80
    hits.add("tcp", "in", 2, 3389, "30.0.7.3", 40002)
    assert hits.news.is_set() and hits.recent()[0]["port"] == 3389
    for port in (443, 80):
        hits.add("tcp", "in", 2, port, "30.0.7.3", 40003)
    row, = hits.recent()
    assert row["port"] == 3389 and row["others"] is True
    hits.add("tcp", "in", 2, 22, "30.0.7.3", 40004)
    assert hits.recent()[0]["port"] == 22


def test_a_forged_udp_packet_is_no_hit_and_neither_is_the_answer(hits, clock):
    hits.add("udp", "in", 2, 53, "20.5.8.77", 40000)
    hits.add("udp", "out", 2, 53, "20.5.8.77", 40000)               # the answer
    assert hits.recent() == [] and not hits.news.is_set()
    hits.add("udp", "out", 2, 53, "20.5.8.77", 40001)               # something else
    hits.add("udp", "out", 2, 50000, "20.5.9.1", 53)
    assert [r["remote"] for r in hits.recent()] == ["20.5.8.77"]
    clock.now += lists.ANSWER_SECONDS
    hits.add("udp", "out", 1, 53, "20.5.8.77", 40000)               # long after
    assert len(hits.recent()) == 2


def test_a_long_udp_exchange_that_this_pc_began_stays_one_of_now(hits, clock):
    for _ in range(26 * 60):                                        # a tunnel that never rests
        hits.add("udp", "out", 1, 50000, "20.5.8.77", 51820)
        hits.add("udp", "in", 1, 50000, "20.5.8.77", 51820)
        clock.now += 60
    row, = hits.recent()
    assert clock.now - row["last"] == 60 and clock.now - row["first"] == 26 * HOUR
    hits.add("udp", "in", 2, 53, "20.5.8.77", 40000)                # what another program answers is no hit yet
    hits.add("udp", "out", 2, 53, "20.5.8.77", 40000)
    assert [r["proc"] for r in hits.recent()] == ["browser"]


def test_who_knocks_a_lot_does_not_push_out_what_goes_out(hits, held, clock):
    for n in range(lists.MAX_HITS + 50):
        PROGRAMS[1000 + n] = (f"service-{n}", "windows")
        for m in range(lists.HITS_EACH + 5):
            hits.add("tcp", "in", 1000 + n, 80, f"20.{m}.8.{n % 250}", 40000)
    hits.add("tcp", "out", 1, 50000, "20.5.8.77", 443)
    rows = hits.recent()
    assert [r["proc"] for r in rows if r["direction"] == "out"] == ["browser"]
    assert len(rows) == lists.MAX_HITS * lists.HITS_EACH + 1
    assert hits.left_out == 50 * (lists.HITS_EACH + 5)
    assert {r["direction"]: r["more"] for r in rows} == {"in": 5, "out": 0}
    clock.now += lists.KEEP_HITS
    assert hits.recent() == [] and hits.left_out == 0
    for n in range(lists.MAX_HITS + 50):
        del PROGRAMS[1000 + n]


def test_a_warning_takes_the_place_of_a_note_when_there_is_no_room(hits, clock, monkeypatch):
    listed = {f"30.0.{n}.3": ("hosts", "a host") for n in range(lists.HITS_EACH + 5)}
    listed |= {"20.5.8.77": ("drop4", "a network"), "20.5.8.78": ("drop4", "a network")}
    monkeypatch.setattr(hits, "_find", listed.get)
    for n in range(lists.HITS_EACH + 1):
        clock.now += 1
        hits.add("tcp", "in", 1, 8080, f"30.0.{n}.3", 40000)
    hits.news.clear()
    hits.add("tcp", "in", 1, 8080, "20.5.8.77", 40000)
    rows = {r["remote"]: r for r in hits.recent()}
    assert hits.news.is_set() and "20.5.8.77" in rows and "30.0.0.3" not in rows and "30.0.1.3" in rows
    assert len(rows) == lists.HITS_EACH and rows["20.5.8.77"]["more"] == 2
    hits.add("tcp", "in", 1, 3389, "30.0.22.3", 40000)              # at a remote-control port it is a warning too
    assert "30.0.22.3" in {r["remote"] for r in hits.recent()}
    hits.add("tcp", "in", 1, 8080, "30.0.23.3", 40000)              # one more note takes nobody's place
    left = {r["remote"] for r in hits.recent()}
    assert "30.0.23.3" not in left and {"20.5.8.77", "30.0.22.3"} <= left
    for n in range(lists.HITS_EACH):                                # full of warnings: none of them goes
        listed[f"20.6.{n}.1"] = ("drop4", "a network")
        hits.add("tcp", "in", 1, 8080, f"20.6.{n}.1", 40000)
    left = {r["remote"] for r in hits.recent()}
    assert {"20.5.8.77", "30.0.22.3"} <= left and not any(a.startswith("30.0.") and a != "30.0.22.3" for a in left)


def test_what_another_list_names_by_now_goes_by_that_one(hits, clock, monkeypatch):
    listed = {"30.0.7.3": ("hosts", "a host"), "30.0.7.4": ("hosts", "a host")}
    monkeypatch.setattr(hits, "_find", listed.get)
    for address in listed:
        hits.add("tcp", "out", 1, 50000, address, 443)
    listed["30.0.7.3"] = ("drop4", "a network")                     # the next day's list calls it worse
    assert {r["remote"]: (r["list"], r["network"]) for r in hits.recent()} == {
        "30.0.7.3": ("drop4", "a network"), "30.0.7.4": ("hosts", "a host")}
    listed |= {f"30.0.8.{n}": ("hosts", "a host") for n in range(lists.HITS_EACH)}
    listed["30.0.7.4"] = ("drop4", "a network")
    clock.now += 1
    for address in listed:                                          # met again: so it is no note that makes room
        hits.add("tcp", "out", 1, 50000, address, 443)
        clock.now += 1
    listed["20.5.8.77"] = ("drop4", "a network")
    hits.add("tcp", "out", 1, 50000, "20.5.8.77", 443)
    assert {"30.0.7.3", "30.0.7.4", "20.5.8.77"} <= {r["remote"] for r in hits.recent()}


def test_a_name_that_no_list_has_takes_nobodys_place_and_breaks_nothing(clock):
    hits = lists.Hits(lambda address: ("something else", "a network"), lambda pid: ("browser", "program folder"), clock)
    for n in range(lists.HITS_EACH + 5):
        hits.add("tcp", "out", 1, 50000, f"20.9.9.{n}", 443)
    assert {r["remote"] for r in hits.recent()} == {f"20.9.9.{n}" for n in range(lists.HITS_EACH)}


@pytest.mark.parametrize("direction", ["in", "out"])
def test_whoever_names_the_addresses_says_what_is_only_a_note(clock, direction):
    named = {f"20.9.{n}.1": ("quiet" if n < lists.HITS_EACH else "loud", "a network") for n in range(60)}
    hits = lists.Hits(named.get, lambda pid: ("browser", "program folder"), clock, note=lambda name: name == "quiet")
    for address in named:                   # more than there is room for, and names no list has
        clock.now += 1
        hits.add("tcp", direction, 1, 3389, address, 3389)
    rows = hits.recent()
    assert len(rows) == lists.HITS_EACH and {r["list"] for r in rows} == {"loud"}
    assert rows[0]["more"] == 60 - lists.HITS_EACH


def test_the_memory_of_udp_does_not_grow_for_ever(hits):
    for n in range(lists.MAX_CAME + 10):
        hits.add("udp", "in", 2, n, "20.5.8.77", 53)
    assert len(hits._came) == lists.MAX_CAME
    hits.add("udp", "out", 2, lists.MAX_CAME + 9, "20.5.8.77", 53)
    assert hits.recent() == []
    hits.add("udp", "out", 2, 0, "20.5.8.77", 53)                   # forgotten, so it counts
    assert len(hits.recent()) == 1


def test_open_connections_count_too_but_not_those_that_only_knock(hits):
    def row(state, remote, lport, rport, pid=1, proc="browser"):
        return {"state": state, "remote": remote, "lport": lport, "rport": rport, "pid": pid, "proc": proc}
    hits.snapshot({"tcp": [
        row("Listen", "0.0.0.0", 8080, 0), row("Established", "20.1.8.1", 8080, 50000),
        row("SynSent", "20.2.8.1", 50001, 443), row("SynReceived", "20.3.8.1", 8080, 50000),
        row("TimeWait", "20.4.8.1", 50002, 443), row("Established", "20.5.8.1", 50003, 443, pid=0),
        row("Established", "20.6.8.1", 50004, 443, pid=77, proc="odd"), row("Bound", "20.7.8.1", 50005, 0)]},
        came_in=lambda row: row["lport"] == 8080)
    assert {(r["direction"], r["remote"], r["proc"]) for r in hits.recent()} == {
        ("in", "20.1.8.1", "browser"), ("out", "20.2.8.1", "browser"), ("out", "20.6.8.1", "odd")}


def test_what_a_new_list_no_longer_names_is_forgotten(hits, held, clock):
    hits.add("tcp", "out", 1, 50000, "20.5.8.77", 443)
    clock.now += BETWEEN
    held.begin(by_hand=True)
    held.job()
    fetch(held, "drop4", [n for n in GOOD["drop4"] if n != "20.5.8.0/24"])
    assert hits.recent() == []


# ---------------------------------------------------------------- the keeper
def test_the_keeper_goes_on_when_a_look_fails(monkeypatch, capsys):
    looked = []

    def keep():
        looked.append(1)
        if len(looked) == 3:
            keeper.stop()
        raise RuntimeError("a disk error")
    monkeypatch.setattr(lists.Keeper, "FIRST", 0.0)
    monkeypatch.setattr(lists.Keeper, "EVERY", 0.0)
    keeper = lists.Keeper(keep)
    keeper.start()
    keeper.join(30)
    assert not keeper.is_alive() and len(looked) == 3 and capsys.readouterr().out.count("a disk error") == 3
