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

    def FwpmEngineOpen0(self, server, auth, identity, session, engine):
        if self.fail.get("open"):
            return self.fail["open"]
        self.opened.append(session._obj.flags)
        engine._obj.value = 7
        return 0

    def FwpmEngineClose0(self, engine):
        self.closed += 1
        self.filters.clear()            # what Windows does with a dynamic session
        return 0

    def FwpmSubLayerAdd0(self, engine, sublayer, sd):
        self.sublayer = bytes(sublayer._obj.key)
        return self.fail.get("sublayer", 0)

    def FwpmFilterAdd0(self, engine, row, sd, found):
        if self.fail.get("add"):
            return self.fail["add"]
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
        if self.fail.get("delete"):
            return self.fail["delete"]
        return 0 if self.filters.pop(number, None) else wfp._NOT_FOUND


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
        end = time.time() + 5
        while dll.filters and time.time() < end:    # nobody asks blocks for anything
            time.sleep(0.02)
        assert not dll.filters


def test_lifting_a_block(dll):
    with wfp.Blocks() as blocks:
        assert blocks.remove("192.0.2.7") is False
        blocks.add("192.0.2.7", 60)
        dll.filters.clear()                         # gone already: not an error
        assert blocks.remove("192.0.2.7") is True and blocks.active() == {}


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
