"""Temporary blocks through the Windows Filtering Platform (ztmon/wfp.py).

A stand-in for fwpuclnt.dll records what it is asked for: no test here adds a
real filter. tests/live_block.py does that, by hand.
"""
import ctypes
import ipaddress
import time

import pytest

from ztmon import wfp


class FakeDll:
    def __init__(self):
        self.filters, self.opened, self.closed, self.next = {}, [], 0, 100
        self.fail = {}
        self.dead = False               # the service was restarted: this session and its filters are gone
        self.freed = 0

    def restart(self):
        self.filters.clear()
        self.dead = True

    def FwpmEngineOpen0(self, server, auth, identity, session, engine):
        if self.fail.get("open"):
            return self.fail["open"]
        self.dead = False
        self.opened.append(session._obj.flags)
        engine._obj.value = 7
        return 0

    def FwpmEngineClose0(self, engine):
        self.closed += 1
        self.filters.clear()            # what Windows does with a dynamic session
        return 1753 if self.dead else 0

    def FwpmSubLayerAdd0(self, engine, sublayer, sd):
        self.sublayer = bytes(sublayer._obj.key)
        return self.fail.get("sublayer", 0)

    def FwpmFilterAdd0(self, engine, row, sd, found):
        if self.dead or self.fail.get("add"):
            return 1753 if self.dead else self.fail["add"]
        row = row._obj
        conditions = []
        for c in row.conditions[:row.count]:
            v = c.value
            value = {2: v.value.uint16, 3: v.value.uint32}.get(v.type)
            if v.type == 11:
                value = ctypes.string_at(v.value.pointer, 16)
            conditions.append((bytes(c.field), c.match, value))
        self.next += 1
        self.filters[self.next] = {"layer": bytes(row.layer), "action": row.action.type, "conditions": conditions,
                                   "sublayer": bytes(row.sublayer), "flags": row.flags}
        found._obj.value = self.next
        return 0

    def FwpmFilterDeleteById0(self, engine, number):
        if self.dead or self.fail.get("delete"):
            return 1753 if self.dead else self.fail["delete"]
        return 0 if self.filters.pop(number, None) else wfp._NOT_FOUND

    def FwpmFilterGetById0(self, engine, number, found):
        if self.dead or self.fail.get("get"):
            return 1753 if self.dead else self.fail["get"]
        return 0 if number in self.filters else wfp._NOT_FOUND

    def FwpmFreeMemory0(self, row):
        self.freed += 1


@pytest.fixture
def dll(monkeypatch):
    fake = FakeDll()
    monkeypatch.setattr(wfp, "_library", lambda: fake)
    return fake


@pytest.fixture
def clock():
    class Clock:
        now = 1000.0

        def __call__(self):
            return self.now
    return Clock()


def guid(text):
    return bytes(wfp._Guid.of(text))


@pytest.mark.skipif(ctypes.sizeof(ctypes.c_void_p) != 8, reason="sizes are for 64-bit Windows")
def test_the_structures_have_the_size_windows_expects():
    sizes = {n: ctypes.sizeof(getattr(wfp, n)) for n in ("_Guid", "_Session", "_Sublayer", "_Condition", "_Filter")}
    assert sizes == {"_Guid": 16, "_Session": 72, "_Sublayer": 72, "_Condition": 40, "_Filter": 200}


def test_a_block_is_inbound_final_for_one_address_and_dies_with_the_process(dll):
    with wfp.Blocks() as blocks:
        blocks.add("192.0.2.7", 60)
        (row,) = dll.filters.values()
        assert row["layer"] == guid(wfp._RECV_ACCEPT_V4) and row["action"] == 0x1001 and row["flags"] == 8
        assert row["sublayer"] == dll.sublayer
        assert row["conditions"] == [(guid(wfp._REMOTE_ADDRESS), 0, int(ipaddress.ip_address("192.0.2.7")))]
        assert dll.opened == [1]                    # a dynamic session
    assert dll.closed == 1 and not dll.filters


def test_an_ipv6_address_and_a_mapped_one(dll):
    with wfp.Blocks() as blocks:
        blocks.add("2001:db8::7", 60)
        (row,) = dll.filters.values()
        assert row["layer"] == guid(wfp._RECV_ACCEPT_V6)
        assert row["conditions"][0][2] == ipaddress.ip_address("2001:db8::7").packed
        blocks.add("::ffff:192.0.2.7", 60)
        assert set(blocks.active()) == {"2001:db8::7", "192.0.2.7"}


def test_a_trial_block_covers_one_port_only(dll):
    with wfp.Blocks(port=5123) as blocks:
        blocks.add("192.0.2.7", 60)
        (row,) = dll.filters.values()
        assert row["conditions"][1] == (guid(wfp._LOCAL_PORT), 0, 5123)


@pytest.mark.parametrize("ip", ["", "nonsense", "192.0.2.0/24", "127.0.0.1", "::1", "0.0.0.0", "::", "224.0.0.251",
                                "ff02::1", "255.255.255.255", "::ffff:127.0.0.1"])
def test_what_is_not_one_remote_host_is_refused(dll, ip):
    with wfp.Blocks() as blocks, pytest.raises(wfp.WfpError):
        blocks.add(ip, 60)
    assert not dll.opened


@pytest.mark.parametrize("seconds", [0, -1, wfp.MAX_SECONDS + 1, float("inf"), float("nan")])
def test_a_block_without_a_sensible_end_is_refused(dll, seconds):
    with wfp.Blocks() as blocks, pytest.raises(wfp.WfpError):
        blocks.add("192.0.2.7", seconds)
    assert not dll.opened


def test_a_block_ends_on_time_and_again_means_a_new_deadline(dll, clock):
    with wfp.Blocks(clock) as blocks:
        blocks.add("192.0.2.7", 60)
        clock.now += 50
        blocks.add("192.0.2.7", 60)
        assert len(dll.filters) == 1
        clock.now += 50
        assert blocks.active() == {"192.0.2.7": 10}
        clock.now += 10
        assert blocks.active() == {} and not dll.filters


def test_a_block_ends_by_itself(dll):
    with wfp.Blocks() as blocks:
        blocks.add("192.0.2.7", 0.1)
        end = time.monotonic() + 60
        while dll.filters and time.monotonic() < end:    # nobody asks blocks for anything
            time.sleep(0.02)
        assert not dll.filters


def test_lifting_a_block(dll):
    with wfp.Blocks() as blocks:
        assert blocks.remove("192.0.2.7") is False
        blocks.add("192.0.2.7", 60)
        dll.filters.clear()                         # gone already: not an error
        assert blocks.remove("192.0.2.7") is True and blocks.active() == {}


def test_the_block_of_the_test_neither_replaces_nor_ends_a_real_one(dll, clock):
    """prove.py blocks a device for some seconds. If that is blocked for a finding too, the finding counts."""
    with wfp.Blocks(clock) as blocks:
        blocks.add("192.0.2.7", 3600)
        with pytest.raises(wfp.WfpError, match="blocked already"):
            blocks.add("192.0.2.7", 30, fresh=True)
        assert blocks.active() == {"192.0.2.7": 3600}
        blocks.add("192.0.2.8", 30, fresh=True)
        blocks.add("192.0.2.8", 3600)                       # found out about while the test runs
        clock.now += 11
        assert blocks.remove("192.0.2.8", unless_over=30) is False
        assert blocks.active() == {"192.0.2.7": 3589, "192.0.2.8": 3589} and len(dll.filters) == 2
        blocks.add("192.0.2.9", 30, fresh=True)
        assert blocks.remove("192.0.2.9", unless_over=30) is True and "192.0.2.9" not in blocks.active()
        assert blocks.remove("192.0.2.9", unless_over=30) is False
        dll.restart()                                       # a block that is to be made again is one too
        dll.fail["open"] = 1753
        blocks.check()
        with pytest.raises(wfp.WfpError, match="blocked already"):
            blocks.add("192.0.2.7", 30, fresh=True)
        assert blocks.remove("192.0.2.7", unless_over=30) is False
        assert blocks.waiting() == ["192.0.2.7", "192.0.2.8"]


def test_a_block_that_cannot_be_lifted_ends_the_whole_session(dll, clock):
    with wfp.Blocks(clock) as blocks:
        blocks.add("192.0.2.7", 60)
        dll.fail["delete"] = 0x80320009
        with pytest.raises(wfp.WfpError, match="80320009"):
            blocks.remove("192.0.2.7")
        assert "192.0.2.7" in blocks.active()       # not claimed to be lifted
        clock.now += 61
        assert blocks.active() == {} and dll.closed == 1 and not dll.filters
        del dll.fail["delete"]
        blocks.add("192.0.2.8", 60)                 # and it can start again
        assert set(blocks.active()) == {"192.0.2.8"}


def test_the_other_blocks_are_made_again_when_one_cannot_be_lifted(dll, clock):
    with wfp.Blocks(clock) as blocks:
        blocks.add("192.0.2.7", 60)
        blocks.add("192.0.2.8", 3600)
        blocks.add("192.0.2.9", 3600)
        dll.fail["delete"] = 0x80320009
        clock.now += 61
        assert blocks.active() == {"192.0.2.8": 3539, "192.0.2.9": 3539}
        assert addresses(dll) == ["192.0.2.8", "192.0.2.9"] and dll.closed == 1 and len(dll.opened) == 2
        assert blocks.restored() == ["192.0.2.8", "192.0.2.9"]              # which is what the history tells
        assert blocks.problem == "" and blocks.waiting() == []


def test_the_other_blocks_are_not_forgotten_while_they_cannot_be_made_again(dll, clock):
    with wfp.Blocks(clock) as blocks:
        blocks.add("192.0.2.7", 60)
        blocks.add("192.0.2.8", 3600)
        dll.fail.update(delete=0x80320009, open=1753)
        clock.now += 61
        blocks.check()
        assert blocks.active() == {} and blocks.waiting() == ["192.0.2.8"] and not dll.filters
        assert "192.0.2.8 is not blocked at the moment" in blocks.problem
        del dll.fail["open"]
        blocks._again()                             # what the timer does
        assert addresses(dll) == ["192.0.2.8"] and blocks.active() == {"192.0.2.8": 3539} and blocks.problem == ""


def test_when_the_session_cannot_be_ended_either_every_block_stays_listed(dll, clock, monkeypatch):
    with wfp.Blocks(clock) as blocks:
        blocks.add("192.0.2.7", 60)
        blocks.add("192.0.2.8", 3600)
        dll.fail["delete"] = 0x80320009
        with monkeypatch.context() as refused:
            refused.setattr(dll, "FwpmEngineClose0", lambda engine: 0x80320009)
            clock.now += 61
            assert set(blocks.active()) == {"192.0.2.7", "192.0.2.8"} and blocks.waiting() == []
            assert "still blocked" in blocks.problem and len(dll.opened) == 1
        assert blocks.active() == {"192.0.2.8": 3539} and blocks.problem == ""      # tried again


def test_there_is_a_limit(dll):
    with wfp.Blocks() as blocks:
        for n in range(wfp.MAX_BLOCKS):
            blocks.add(f"192.0.2.{n + 1}", 60)
        with pytest.raises(wfp.WfpError, match="too many"):
            blocks.add("198.51.100.1", 60)
        blocks.add("192.0.2.1", 60)                 # one already held is fine


@pytest.mark.parametrize("step", ["open", "sublayer", "add"])
def test_a_refusal_by_windows_is_said_and_nothing_is_claimed(dll, step):
    dll.fail[step] = 5
    with wfp.Blocks() as blocks:
        with pytest.raises(wfp.WfpError, match="administrator rights"):
            blocks.add("192.0.2.7", 60)
        assert blocks.active() == {}
        dll.fail[step] = 0x80320035
        with pytest.raises(wfp.WfpError, match="80320035"):
            blocks.add("192.0.2.7", 60)


def test_without_windows_it_says_so(monkeypatch):
    monkeypatch.setattr(wfp.os, "name", "posix")
    with wfp.Blocks() as blocks, pytest.raises(wfp.WfpError, match="need Windows"):
        blocks.add("192.0.2.7", 60)


# --------------------------------------------- the filtering service was restarted
@pytest.fixture
def held(dll, clock):
    """Two blocks, for a minute and for an hour."""
    with wfp.Blocks(clock) as blocks:
        blocks.add("192.0.2.7", 60)
        blocks.add("2001:db8::7", 3600)
        yield blocks


def addresses(dll):
    return sorted(str(ipaddress.ip_address(row["conditions"][0][2])) for row in dll.filters.values())


def test_blocks_lost_in_a_restart_are_made_again_with_their_old_deadlines(dll, clock, held):
    dll.restart()
    clock.now += 10
    held.check()
    assert addresses(dll) == ["192.0.2.7", "2001:db8::7"] and len(dll.opened) == 2
    assert held.active() == {"192.0.2.7": 50, "2001:db8::7": 3590}
    assert held.restored() == ["192.0.2.7", "2001:db8::7"] and held.restored() == []
    assert held.problem == "" and held.waiting() == []


def test_a_block_whose_time_was_up_is_not_made_again(dll, clock, held):
    dll.restart()
    clock.now += 61
    held.check()
    assert addresses(dll) == ["2001:db8::7"] == held.restored()


def test_while_the_service_is_away_no_block_is_claimed_and_it_is_tried_again(dll, clock, held):
    dll.restart()
    dll.fail["open"] = 1753
    held.check()
    assert held.active() == {} and sorted(held.waiting()) == ["192.0.2.7", "2001:db8::7"]
    assert "192.0.2.7, 2001:db8::7 are not blocked at the moment" in held.problem
    with pytest.raises(wfp.WfpError, match="opening the Windows filtering engine"):
        held.add("192.0.2.7", 600)                  # no longer deadline for what is not there
    assert held.active() == {} and "192.0.2.7" in held.waiting()
    held.check()
    assert not dll.filters
    dll.fail.clear()
    held._again()                                   # what the timer does
    assert addresses(dll) == ["192.0.2.7", "2001:db8::7"] and held.problem == ""
    assert held.active() == {"192.0.2.7": 60, "2001:db8::7": 3600}


def test_the_timer_goes_on_for_as_long_as_a_block_is_to_be_made_again(dll, held):
    dll.restart()
    dll.fail["open"] = 1753
    held._again()
    assert held.active() == {} and held._timer is not None and held._timer.is_alive()


def test_a_longer_block_after_a_restart_is_a_real_one(dll, held):
    dll.restart()
    held.add("192.0.2.7", 600)
    assert addresses(dll) == ["192.0.2.7", "2001:db8::7"]
    assert held.active()["192.0.2.7"] == 600


def test_the_first_block_after_a_restart_works(dll):
    with wfp.Blocks() as blocks:
        blocks.add("192.0.2.7", 60)
        blocks.remove("192.0.2.7")
        dll.restart()                               # nothing is held, so nothing noticed it
        blocks.add("192.0.2.8", 60)
        assert addresses(dll) == ["192.0.2.8"] and len(dll.opened) == 2


def test_lifting_one_after_a_restart_lifts_only_that_one(dll, held):
    dll.restart()
    assert held.remove("192.0.2.7") is True
    assert addresses(dll) == ["2001:db8::7"] and list(held.active()) == ["2001:db8::7"]


def test_a_lost_block_can_be_lifted_and_stays_lifted(dll, held):
    dll.restart()
    dll.fail["open"] = 1753
    held.check()
    assert held.remove("192.0.2.7") is True and held.remove("192.0.2.7") is False
    dll.fail.clear()
    held.check()
    assert addresses(dll) == ["2001:db8::7"]
    dll.restart()
    dll.fail["open"] = 1753
    held.check()
    held.close()                                    # "lift all": none comes back later
    dll.fail.clear()
    held.check()
    assert not dll.filters and held.waiting() == []


def test_one_filter_that_somebody_removed_is_made_again(dll, held):
    del dll.filters[min(dll.filters)]
    dll.freed = 0
    held.check()
    assert addresses(dll) == ["192.0.2.7", "2001:db8::7"] and held.restored() == ["192.0.2.7"]
    assert len(dll.opened) == 1 and dll.freed == 1


def test_an_answer_that_says_nothing_changes_nothing(dll, held):
    dll.fail["get"] = 5
    before = dict(dll.filters)
    held.check()
    assert dll.filters == before and held.restored() == [] and len(held.active()) == 2


def test_lost_blocks_count_towards_the_most_there_may_be(dll, clock):
    with wfp.Blocks(clock) as blocks:
        for n in range(wfp.MAX_BLOCKS):
            blocks.add(f"192.0.2.{n + 1}", 60)
        dll.restart()
        dll.fail["open"] = 1753
        blocks.check()
        assert " more are not blocked" in blocks.problem
        with pytest.raises(wfp.WfpError, match="too many"):
            blocks.add("198.51.100.1", 60)


def _admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


@pytest.mark.integration
@pytest.mark.skipif(not _admin(), reason="a real filter needs an elevated run (CI is)")
def test_windows_says_which_real_filters_are_there():
    # an address for documentation and one unused port, for as long as this test runs
    with wfp.Blocks(port=65122) as blocks:
        blocks.add("192.0.2.7", 60)
        number = blocks._held["192.0.2.7"][0]
        blocks.check()
        assert blocks._held["192.0.2.7"][0] == number and blocks.restored() == []       # it was found
        assert blocks._dll.FwpmFilterDeleteById0(blocks._engine, number) == 0           # as if somebody removed it
        blocks.check()
        assert blocks.restored() == ["192.0.2.7"] and blocks._held["192.0.2.7"][0] != number
        assert blocks.problem == "" and list(blocks.active()) == ["192.0.2.7"]
