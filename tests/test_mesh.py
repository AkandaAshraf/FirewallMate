"""Another device than before behind an address on ZeroTier: what is seen, what is said, and where trust stops.

There is no ZeroTier network here. The card addresses are made as ZeroTier's own source makes them (node/MAC.hpp,
fromAddress), written out below a second time and in another way than in ztmon/mesh.py.
"""
import json
import random
import sys
import time
from datetime import datetime, timedelta

import pytest
from test_evasion import conn, failure, kinds, listen, logon
from test_powershell import ROOT, powershell

import sentinel_app
from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import core, mesh, redact, threat
from ztmon.mesh import device_of
from ztmon.threat import Detector

LAPTOP, OTHER, THIRD = "89e92ceee5", "a1b2c3d4e5", "0000000001"
SECOND = "10.10.10.56"


def card(device: str, network: str = NWID) -> str:
    """fromAddress() in ZeroTier's node/MAC.hpp, step by step, and written as Windows does."""
    nwid = int(network, 16)
    first = (nwid & 0xfe) | 0x02
    m = (0x32 if first == 0x52 else first) << 40
    m |= int(device, 16)
    m ^= ((nwid >> 8) & 0xff) << 32
    m ^= ((nwid >> 16) & 0xff) << 24
    m ^= ((nwid >> 24) & 0xff) << 16
    m ^= ((nwid >> 32) & 0xff) << 8
    m ^= (nwid >> 40) & 0xff
    return "-".join(f"{m >> (40 - 8 * n) & 0xff:02X}" for n in range(6))


def there(*pairs, network=NWID):
    """What the collector says of the neighbours on ZeroTier."""
    return [{"ip": ip, "nwid": network, "mac": card(device, network) if len(device) == 10 else device}
            for ip, device in pairs]


def alarms(events):
    """Without the notes: that a program listens, and which devices were there at the beginning."""
    return [e for e in events if e["kind"] != "exposure" and (e["meta"] or {}).get("problem") != "first-look"]


def moved(events):
    return [e for e in kinds(events, "zerotier") if e["meta"]["problem"] == "other-device"]


@pytest.fixture
def clock(monkeypatch):
    """time.time() as the test wants it, from now on."""
    class Clock:
        now = time.time()

        def on(self, seconds):
            self.now += seconds
    clock = Clock()
    monkeypatch.setattr(time, "time", lambda: clock.now)
    return clock


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: out.append(title))
    return out


# ------------------------------------------------------------- the number of a device
def test_the_card_address_says_which_device_it_is():
    dice = random.Random(7)         # noqa: S311 - the same numbers at each run, nothing secret
    for _ in range(3000):
        device, network = f"{dice.getrandbits(40):010x}", f"{dice.getrandbits(64):016x}"
        assert device_of(card(device, network), network) == device
    assert device_of(card(LAPTOP).lower().replace("-", ":"), NWID.upper()) == LAPTOP       # however it is written


def test_networks_whose_cards_would_look_like_those_of_virtual_machines():
    network = "1234567890abcd50"            # its first byte would be 52, which ZeroTier leaves to others
    assert card(LAPTOP, network).startswith("32-") and device_of(card(LAPTOP, network), network) == LAPTOP


@pytest.mark.parametrize("nothing", ["", None, 7, "00-00-00-00-00-00", "FF-FF-FF-FF-FF-FF", "33-33-00-00-00-01",
                                     "01-00-5E-00-00-FB", "02-11-22-33-44", "02-11-22-33-44-55-66",
                                     "xx-11-22-33-44-55"])
def test_what_is_no_single_card_is_no_device(nothing):
    assert device_of(nothing, NWID) == ""


def test_a_card_that_is_not_of_this_network_is_named_as_that():
    assert device_of("00-15-5D-01-02-03", NWID) == "card 00-15-5d-01-02-03"
    assert device_of(card(LAPTOP), "") == "card " + card(LAPTOP).lower()          # the network's number is not known
    assert "not that of a ZeroTier device" in mesh.named("card 00-15-5d-01-02-03")


# ------------------------------------------------------------- a trusted address
def test_trust_stops_when_another_device_has_the_address(snap, sent):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector()
    snap["tcp"] = [listen(3389), conn(ZT_IP, 3389, PEER, onZt=True)]
    snap["ztCards"] = there((PEER, LAPTOP))
    assert alarms(detector.analyse(snap)) == [] and sent == []
    snap["ztCards"] = there((PEER, OTHER))
    events = detector.analyse(snap)
    told, = moved(events)
    assert told["severity"] == "warning" and told["source"] == PEER and told["meta"]["trusted"] is True
    assert LAPTOP in told["detail"] and OTHER in told["detail"] and NWID in told["detail"]
    assert "Trust was given to the device before" in told["detail"]
    assert [e["severity"] for e in kinds(events, "zt-inbound")] == ["critical"]         # as from anybody
    assert any("trusted address" in title for title in sent) and any("RDP" in title for title in sent)


def test_it_is_never_taken_for_the_right_one_by_itself(snap, clock):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    snap["ztCards"] = there((PEER, LAPTOP))
    detector.analyse(snap)
    snap["ztCards"] = there((PEER, OTHER))
    for _ in range(4):
        clock.on(40 * 86400)
        assert len(moved(detector.analyse(snap))) == 1
    snap["ztCards"] = []                                    # nobody is there now: that settles nothing
    clock.on(200 * 86400)
    assert len(moved(detector.analyse(snap))) == 1
    snap["ztCards"] = there((PEER, LAPTOP))                 # the known one is back
    assert not moved(detector.analyse(snap))


@pytest.mark.parametrize("unread", ["allowlist.json", "trusted_sources.json"])
def test_while_it_cannot_be_read_who_is_trusted_nothing_is_settled(snap, clock, monkeypatch, unread):
    core.save_allowlist({"ips": [PEER]} if unread == "allowlist.json" else {"users": ["dana"]})
    (core.DATA / "trusted_sources.json").write_text(json.dumps({"accounts": {"dana": [PEER]}}), encoding="utf-8")
    detector = Detector(notify=False)
    snap["ztCards"] = there((PEER, LAPTOP))
    detector.analyse(snap)
    snap["ztCards"] = there((PEER, OTHER))
    detector.analyse(snap)
    clock.on(2 * 86400)
    with monkeypatch.context() as held:
        if unread == "allowlist.json":
            held.setattr(threat, "read_allowlist", lambda: None)
        else:
            held.setattr(threat.KnownSources, "_read", lambda self: None)
        detector = Detector(notify=False)                   # a new start, so nothing is known from the look before
        assert len(moved(detector.analyse(snap))) == 1
    told, = moved(detector.analyse(snap))
    assert told["meta"]["trusted"] is True and told["meta"]["before"] == LAPTOP
    if unread == "allowlist.json":                          # and what was trusted at the last look is shown as that
        detector.forget(PEER)
        with monkeypatch.context() as held:
            held.setattr(threat, "read_allowlist", lambda: None)
            assert moved(detector.analyse(snap))[0]["meta"]["trusted"] is True
    snap["ztCards"] = there((PEER, LAPTOP))
    detector.analyse(snap)
    clock.on(100 * 86400)
    snap["ztCards"] = []
    with monkeypatch.context() as held:
        held.setattr(threat, "read_allowlist", lambda: None)
        Detector(notify=False).analyse(snap)
    snap["ztCards"] = there((PEER, OTHER))                  # who was there is still known, though long ago
    assert len(moved(Detector(notify=False).analyse(snap))) == 1


def test_the_owner_says_that_the_new_one_is_theirs(snap):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    snap["tcp"] = [listen(3389), conn(ZT_IP, 3389, PEER, onZt=True)]
    for device in (LAPTOP, OTHER):
        snap["ztCards"] = there((PEER, device))
        detector.analyse(snap)
    assert not detector.mesh.accept(PEER, NWID, THIRD)      # not the one they were shown
    assert not detector.mesh.accept(PEER, "0" * 16, OTHER) and not detector.mesh.accept(SECOND, NWID, OTHER)
    assert detector.mesh.accept(PEER, NWID, OTHER)
    assert alarms(detector.analyse(snap)) == []
    snap["ztCards"] = there((PEER, LAPTOP))                 # and from now on the old one is the stranger
    assert len(moved(detector.analyse(snap))) == 1


def test_a_card_behind_a_bridge_is_another_device_too(snap):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    for device in (LAPTOP, "00-15-5D-01-02-03"):
        snap["ztCards"] = there((PEER, device))
        events = moved(detector.analyse(snap))
    assert "00-15-5d-01-02-03, which is not that of a ZeroTier device" in events[0]["detail"]


def test_visitors_between_two_checks_are_told_from_the_change_on(snap, clock):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    snap["tcp"] = [listen(3389)]
    snap["ztCards"] = there((PEER, LAPTOP))
    detector.analyse(snap)
    before, clock.now = clock.now, clock.now + 60

    def heard(at):
        return {**conn(ZT_IP, 3389, PEER, proc="svchost", pid=900), "protocol": "tcp", "at": at, "heard": True,
                "folder": "windows", "control": True}
    snap["ztCards"], snap["heard"] = there((PEER, OTHER)), [heard(before - 5)]
    assert not kinds(detector.analyse(snap), "zt-inbound")          # that was still the trusted device
    snap["heard"] = [heard(before + 30)]
    assert [e["severity"] for e in kinds(detector.analyse(snap), "zt-inbound")] == ["critical"]
    assert [e["severity"] for e in kinds(detector.arrived(snap, []), "zt-inbound")] == ["critical"]


def stamp(clock, back):
    """A time in the form of the collector's, so many seconds ago."""
    return (datetime.fromtimestamp(clock.now) - timedelta(seconds=back)).isoformat(timespec="seconds")


def test_sign_ins_from_before_the_change_stay_covered_and_those_after_it_do_not(snap, clock):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    snap["netLogons"] = [logon(PEER, user="alex", time=stamp(clock, 7200), id=1)]
    snap["failedLogons"] = [failure(PEER, user="alex", time=stamp(clock, 7100), id=2)]
    snap["ztCards"] = there((PEER, LAPTOP))
    assert alarms(detector.analyse(snap)) == []
    clock.on(600)
    snap["ztCards"] = there((PEER, OTHER))
    events = alarms(detector.analyse(snap))
    assert moved(events) and len(events) == 1               # what the trusted device did is not told as if it were new
    snap["netLogons"].append(logon(PEER, user="alex", time=stamp(clock, 10), id=3))
    snap["failedLogons"].append(failure(PEER, user="alex", time=stamp(clock, 20), id=4))
    snap["netLogons"].append(logon(PEER, user="ANONYMOUS LOGON", time=stamp(clock, 5), id=5, nameless=True))
    events = detector.analyse(snap)
    signed_in, = kinds(events, "remote-logon")
    assert signed_in["severity"] == "critical" and signed_in["meta"]["count"] == 1
    failed, = kinds(events, "failed-logon")
    assert failed["severity"] == "critical" and failed["meta"]["count"] == 1 and "trusted" not in failed["title"]
    snap["netLogons"].pop(1)                                # and a session without an account alone
    assert ["without a name" in e["title"] for e in kinds(detector.analyse(snap), "remote-logon")] == [True]


def test_a_burst_from_a_trusted_address_is_still_told_as_that(snap, clock):
    core.save_allowlist({"ips": [PEER]})
    snap["ztCards"] = there((PEER, LAPTOP))
    snap["failedLogons"] = [failure(PEER, time=stamp(clock, 60 + n), id=n) for n in range(6)]
    told, = kinds(Detector(notify=False).analyse(snap), "failed-logon")
    assert "from trusted address" in told["title"] and told["severity"] == "warning"


def test_a_trusted_account_is_not_known_on_another_device(snap, clock):
    core.save_allowlist({"users": ["dana"]})
    (core.DATA / "trusted_sources.json").write_text(json.dumps({"accounts": {"dana": [PEER]}}), encoding="utf-8")
    detector = Detector(notify=False)
    snap["ztCards"] = there((PEER, LAPTOP))
    snap["netLogons"] = [logon(PEER, user="dana", time=stamp(clock, 100), id=1)]
    snap["smbSessions"] = [{"clientIp": PEER, "clientUser": "dana", "numOpens": 1}]
    assert alarms(detector.analyse(snap)) == []
    clock.on(60)
    snap["ztCards"] = there((PEER, OTHER))
    snap["netLogons"].append(logon(PEER, user="dana", time=stamp(clock, 5), id=2))
    events = detector.analyse(snap)
    signed_in, = kinds(events, "remote-logon")
    assert "from another ZeroTier device" in signed_in["title"] and signed_in["meta"]["count"] == 1
    share, = kinds(events, "smb-session")
    assert share["severity"] == "critical" and "new" not in share["detail"]
    clock.on(3 * 86400)
    snap["netLogons"] = [logon(PEER, user="dana", time=stamp(clock, 5), id=3)]
    events = detector.analyse(snap)
    assert moved(events) and kinds(events, "remote-logon")          # it does not become normal by waiting


# ------------------------------------------------------------- an address nobody trusts
def test_an_ordinary_address_is_told_for_a_day_and_then_known(snap, clock, sent):
    detector = Detector()
    snap["ztCards"] = there((PEER, LAPTOP))
    assert not moved(detector.analyse(snap))
    snap["ztCards"] = there((PEER, OTHER))
    told, = moved(detector.analyse(snap))
    assert told["severity"] == "warning" and "Trust" not in told["detail"] and len(sent) == 1
    clock.on(86000)
    assert moved(detector.analyse(snap))
    clock.on(500)
    assert not moved(detector.analyse(snap))
    snap["ztCards"] = there((PEER, LAPTOP))
    assert moved(detector.analyse(snap))                    # now this one is the other


def test_a_third_device_is_news_again(snap, sent):
    detector = Detector()
    for device in (LAPTOP, OTHER, OTHER, THIRD, OTHER):
        snap["ztCards"] = there((PEER, device))
        detector.analyse(snap)
    assert len(sent) == 2                                   # and one that comes and goes is not, each time


def test_many_at_once_are_one_finding_that_grows(snap, sent, clock):
    detector = Detector()
    addresses = [f"10.10.10.{n}" for n in range(60, 80)]
    snap["ztCards"] = there(*((ip, f"{n:010x}") for n, ip in enumerate(addresses, 1)))
    detector.analyse(snap)
    snap["ztCards"] = there(*((ip, OTHER) for ip in addresses[:3]))
    assert len(moved(detector.analyse(snap))) == 3 and len(sent) == 3
    snap["ztCards"] = there(*((ip, OTHER) for ip in addresses[:19]))
    told, = moved(detector.analyse(snap))
    assert told["title"].startswith("19 addresses") and "and 7 more" in told["detail"]
    assert "All of them are one device now" in told["detail"] and len(sent) == 4
    detector.analyse(snap)
    assert len(sent) == 4
    snap["ztCards"] = there(*((ip, OTHER) for ip in addresses))
    detector.analyse(snap)
    assert len(sent) == 4                                   # one more of them: told, but not at once each time
    clock.on(601)
    for _ in range(2):
        detector.analyse(snap)
        assert len(sent) == 5
    snap["ztCards"] = there(*((ip, f"{n:010x}" if n > 2 else OTHER) for n, ip in enumerate(addresses, 1)))
    assert len(moved(detector.analyse(snap))) == 2 and len(sent) == 5       # two are left, and both were told


def test_many_trusted_ones_are_not_lost_among_the_others(snap):
    ours = [f"10.10.10.{n}" for n in range(60, 65)]
    core.save_allowlist({"ips": ours})
    detector = Detector(notify=False)
    for device in (LAPTOP, OTHER):
        snap["ztCards"] = there((PEER, device), *((ip, device) for ip in ours))
        events = moved(detector.analyse(snap))
    assert sorted(e["title"] for e in events) == [f"{PEER} belongs to another ZeroTier device now",
                                                  "5 trusted addresses belong to other ZeroTier devices now"]


def test_what_is_no_neighbour_is_left_out(snap):
    detector = Detector(notify=False)
    for device in (LAPTOP, OTHER):
        snap["ztCards"] = [*there(*((ip, device) for ip in (ZT_IP, LAN_IP, "224.0.0.22", "junk", ""))),
                           {}, {"ip": PEER}, {"ip": PEER, "nwid": NWID, "mac": ["x"]}]
        assert alarms(detector.analyse(snap)) == []
    assert detector.mesh.addresses == {}


def test_two_networks_with_the_same_addresses_are_two(snap):
    detector = Detector(notify=False)
    other = "fedcba0987654321"
    snap["ztCards"] = there((PEER, LAPTOP)) + there((PEER, OTHER), network=other)
    detector.analyse(snap)
    snap["ztCards"].reverse()
    assert alarms(detector.analyse(snap)) == []


def test_a_trusted_address_on_another_network_is_trusted_only_for_the_same_device(snap):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    second, third = "fedcba0987654321", "0123456789abcdef"
    snap["tcp"] = [listen(3389), conn(ZT_IP, 3389, PEER, onZt=True)]
    snap["ztCards"] = home = there((PEER, LAPTOP))
    assert alarms(detector.analyse(snap)) == []
    snap["ztCards"] = home + there((PEER, LAPTOP), network=third)       # the same device there: nothing to say
    assert not moved(detector.analyse(snap))
    snap["ztCards"] = home + there((PEER, OTHER), network=second)
    for _ in range(2):
        events = detector.analyse(snap)
        told, = moved(events)
        assert told["meta"]["trusted"] is True and told["meta"]["nwid"] == second
        assert LAPTOP in told["detail"] and f"{second} it is device {OTHER} now" in told["detail"]
        assert kinds(events, "zt-inbound")                  # trust is on hold
    assert detector.mesh.accept(PEER, second, OTHER)
    assert not moved(detector.analyse(snap))


@pytest.mark.parametrize("restart", [False, True])
def test_trust_in_an_address_that_two_devices_have_waits_for_the_owner(snap, clock, restart):
    detector, second = Detector(notify=False), "fedcba0987654321"
    snap["tcp"] = [listen(3389), conn(ZT_IP, 3389, PEER, onZt=True)]
    snap["ztCards"] = there((PEER, LAPTOP)) + there((PEER, OTHER), network=second)
    clock.on(601)

    def look():
        nonlocal detector
        if restart:
            detector = Detector(notify=False)
        return detector.analyse(snap)
    assert not moved(look())
    core.save_allowlist({"ips": [PEER]})
    del snap["ztCards"][0]                                  # the one known longer is silent just now
    clock.on(300)
    for _ in range(2):
        events = look()
        told, = moved(events)
        assert (told["meta"]["nwid"], told["meta"]["before"], told["meta"]["trusted"]) == (second, LAPTOP, True)
        assert kinds(events, "zt-inbound")
    assert detector.mesh.accept(PEER, second, OTHER)
    detector.mesh.save()
    for _ in range(2):
        assert alarms(look()) == []                         # both are the owner's, and that is not asked again
        core.save_allowlist({"ips": [PEER, SECOND]})        # nor when another address is trusted
    core.save_allowlist({})
    look()
    core.save_allowlist({"ips": [PEER]})
    assert len(moved(look())) == 1                          # trusted anew, it is


def test_a_device_that_is_long_gone_does_not_put_trust_in_its_address_on_hold(snap, clock):
    detector, second = Detector(notify=False), "fedcba0987654321"
    home = there((PEER, LAPTOP))
    snap["ztCards"] = home
    detector.analyse(snap)
    clock.on(3 * 86400)
    snap["ztCards"] = there((PEER, OTHER), network=second)
    detector.analyse(snap)
    core.save_allowlist({"ips": [PEER]})
    assert not moved(detector.analyse(snap))                # the one that is there now is the one that is trusted
    snap["ztCards"] = snap["ztCards"] + home
    told, = moved(detector.analyse(snap))
    assert (told["meta"]["nwid"], told["meta"]["before"], told["meta"]["device"]) == (NWID, OTHER, LAPTOP)


def test_whom_the_owner_accepted_is_not_asked_about_again_after_a_look_without_the_trusted_list(snap, monkeypatch):
    core.save_allowlist({"ips": [PEER]})
    detector, second = Detector(notify=False), "fedcba0987654321"
    snap["ztCards"] = there((PEER, LAPTOP)) + there((PEER, OTHER), network=second)
    assert len(moved(detector.analyse(snap))) == 1 and detector.mesh.accept(PEER, second, OTHER)
    detector.analyse(snap)
    with monkeypatch.context() as held:
        held.setattr(threat, "read_allowlist", lambda: None)
        detector = Detector(notify=False)
        detector.analyse(snap)
    assert not moved(detector.analyse(snap)) and not moved(Detector(notify=False).analyse(snap))


@pytest.fixture
def two_networks(snap, clock):
    """The trusted device is on one network, and on a second one another device got its address."""
    core.save_allowlist({"ips": [PEER]})
    detector, second = Detector(notify=False), "fedcba0987654321"
    home, other = there((PEER, LAPTOP)), there((PEER, OTHER), network=second)

    def look(on_second, joined=True, seconds=0, detector=detector):
        clock.on(seconds)
        snap["zt"] = {"ok": True, "networks": [{"nwid": n} for n in (NWID, second)[:1 + joined]]}
        snap["ztCards"] = home + (other if on_second else [])
        return moved(detector.analyse(snap))
    assert look(False) == [] and len(look(True)) == 1
    return look


def test_trust_comes_back_when_the_other_device_was_taken_out_of_its_network(two_networks):
    look = two_networks
    assert len(look(True, seconds=3 * 86400)) == 1                      # it stays for as long as that one is there
    assert len(look(False, seconds=86000)) == 1
    assert look(False, seconds=500, detector=Detector(notify=False)) == []      # also after a restart
    told, = look(True)                                                  # and it waits again if that one comes back
    assert told["meta"]["before"] == LAPTOP and told["meta"]["trusted"] is True


def test_trust_comes_back_when_this_pc_left_the_other_network(two_networks):
    look = two_networks
    assert len(look(False, joined=False)) == len(look(False, joined=False, seconds=mesh.LEFT_AFTER - 1)) == 1
    assert look(False, joined=False, seconds=1) == [] and len(look(True)) == 1


def test_a_hold_that_an_older_version_wrote_down_ends_a_day_from_now_at_the_soonest(two_networks):
    look, path = two_networks, core.DATA / "zerotier.json"
    look(True, seconds=5 * 86400)
    kept = json.loads(path.read_text(encoding="utf-8"))
    held, = [row for row in kept["addresses"].values() if "now" in row]
    del held["last"]
    path.write_text(json.dumps(kept), encoding="utf-8")
    detector = Detector(notify=False)
    assert len(look(False, detector=detector)) == len(look(False, seconds=86000, detector=detector)) == 1
    assert look(False, seconds=500, detector=detector) == []


def test_a_new_network_waits_until_it_is_known_who_is_trusted(snap, monkeypatch):
    core.save_allowlist({"ips": [PEER]})
    snap["ztCards"] = there((PEER, LAPTOP))
    Detector(notify=False).analyse(snap)
    snap["ztCards"] += there((PEER, OTHER), network="fedcba0987654321")
    detector = Detector(notify=False)
    with monkeypatch.context() as held:
        held.setattr(threat, "read_allowlist", lambda: None)
        assert not moved(detector.analyse(snap))
    assert len(moved(detector.analyse(snap))) == 1


def test_a_new_network_is_looked_at_once_more_when_the_file_can_be_read(snap, monkeypatch):
    core.save_allowlist({"ips": [PEER]})
    snap["ztCards"] = there((PEER, LAPTOP))
    Detector(notify=False).analyse(snap)
    snap["ztCards"] = there((PEER, OTHER), network="fedcba0987654321")
    real, detector = core.read_kept, Detector(notify=False)
    with monkeypatch.context() as held:
        held.setattr(core, "read_kept", lambda path, what:
                     (None, False) if path.name == "zerotier.json" else real(path, what))
        assert not moved(detector.analyse(snap))
    assert len(moved(detector.analyse(snap))) == 1


# ------------------------------------------------------------- from one start to the next
def test_it_is_known_after_a_restart(snap):
    core.save_allowlist({"ips": [PEER]})
    snap["ztCards"] = there((PEER, LAPTOP))
    Detector(notify=False).analyse(snap)
    snap["ztCards"] = there((PEER, OTHER))
    for _ in range(2):
        assert len(moved(Detector(notify=False).analyse(snap))) == 1
    snap["ztCards"] = []
    assert len(moved(Detector(notify=False).analyse(snap))) == 1


@pytest.mark.parametrize("junk", [
    [], {"addresses": 7}, {"addresses": {"x": 1, "|": {}, f"{NWID}|{PEER}": {"device": 5}}},
    {"addresses": {f"{NWID}|{PEER}": {"device": OTHER, "seen": "soon"}}},
    {"addresses": {f"{NWID}|{PEER}": {"device": LAPTOP, "seen": 1e300, "now": 3, "since": True}}}])
def test_a_file_with_something_else_in_it_stops_nothing(snap, junk):
    (core.DATA / "zerotier.json").write_text(json.dumps(junk), encoding="utf-8")
    detector = Detector(notify=False)
    snap["ztCards"] = there((PEER, LAPTOP))
    assert alarms(detector.analyse(snap)) == []
    snap["ztCards"] = there((PEER, OTHER))
    assert len(moved(detector.analyse(snap))) == 1


def test_a_file_that_is_held_is_not_written_over(snap, monkeypatch):
    snap["ztCards"] = there((PEER, LAPTOP))
    Detector(notify=False).analyse(snap)
    kept = (core.DATA / "zerotier.json").read_text(encoding="utf-8")
    real = core.read_kept
    monkeypatch.setattr(core, "read_kept", lambda path, what:
                        (None, False) if path.name == "zerotier.json" else real(path, what))
    detector = Detector(notify=False)
    snap["ztCards"] = there((PEER, OTHER))
    detector.analyse(snap)
    assert (core.DATA / "zerotier.json").read_text(encoding="utf-8") == kept
    monkeypatch.setattr(core, "read_kept", real)
    assert len(moved(detector.analyse(snap))) == 1          # read by now, and it goes by what was known


def test_a_clock_that_was_ahead_does_not_hold_it_for_ever(snap, clock):
    detector = Detector(notify=False)
    clock.on(400 * 86400)
    for device in (LAPTOP, OTHER):
        snap["ztCards"] = there((PEER, device))
        detector.analyse(snap)
    clock.on(-400 * 86400)
    assert moved(detector.analyse(snap))
    clock.on(86401)
    assert not moved(detector.analyse(snap))


def test_a_device_with_thousands_of_addresses_pushes_out_no_other(snap, monkeypatch):
    monkeypatch.setattr(mesh, "MAX_ADDRESSES", 50)
    core.save_allowlist({"ips": [SECOND]})
    detector = Detector(notify=False)
    snap["ztCards"] = there((PEER, LAPTOP), (SECOND, OTHER))
    detector.analyse(snap)
    snap["ztCards"] = there(*((f"10.10.{n // 250}.{n % 250 + 1}", OTHER) for n in range(1000, 1300)))
    detector.analyse(snap)
    assert len(detector.mesh.addresses) == 50
    assert {f"{NWID}|{PEER}", f"{NWID}|{SECOND}"} <= set(detector.mesh.addresses)


def test_what_was_not_seen_for_long_is_forgotten_unless_it_is_trusted(snap, clock):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    snap["ztCards"] = there((PEER, LAPTOP), (SECOND, LAPTOP))
    detector.analyse(snap)
    clock.on(100 * 86400)
    snap["ztCards"] = []
    detector.analyse(snap)
    assert set(detector.mesh.addresses) == {f"{NWID}|{PEER}"}


def test_the_other_rules_go_on_when_this_one_fails(snap, monkeypatch):
    core.save_allowlist({"ips": [PEER]})
    detector = Detector(notify=False)
    for device in (LAPTOP, OTHER):
        snap["ztCards"] = there((PEER, device))
        detector.analyse(snap)
    monkeypatch.setattr(detector.mesh, "look", lambda *a: 1 / 0)
    snap["tcp"] = [listen(3389), conn(ZT_IP, 3389, PEER, onZt=True)]
    events = detector.analyse(snap)
    assert any("cannot check what changes on ZeroTier" in e["title"] for e in events)
    assert moved(events) and kinds(events, "zt-inbound")            # and trust stays on hold


# ------------------------------------------------------------- the page and the AI
@pytest.fixture
def page(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app, "detector", Detector(notify=False))
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)

    def ask(path, **body):
        return client.post(path, json=body, headers=headers)
    ask.state = lambda: client.get("/api/state", headers=headers).get_json()
    return ask


def swap(snap, *addresses):
    for device in (LAPTOP, OTHER):
        snap["ztCards"] = there(*((ip, device) for ip in addresses))
        sentinel_app.detector.analyse(snap)


def test_a_click_counts_for_the_device_that_was_shown(page, snap):
    core.save_allowlist({"ips": [PEER]})
    swap(snap, PEER)
    row, = page.state()["ztMoved"]
    assert (row["ip"], row["before"], row["device"], row["held"]) == (PEER, LAPTOP, OTHER, True)
    for wrong in ({"ip": PEER, "nwid": NWID, "device": THIRD}, {"ip": SECOND, "nwid": NWID, "device": OTHER}):
        assert page("/api/zerotier/mine", **wrong).status_code == 409
    for wrong in ({}, {"ip": "x", "nwid": NWID, "device": OTHER}, {"ip": PEER, "nwid": NWID},
                  {"ip": PEER, "nwid": NWID, "device": 5}):
        assert page("/api/zerotier/mine", **wrong).status_code == 400
    assert page.state()["ztMoved"]
    assert page("/api/zerotier/mine", ip=PEER, nwid=NWID, device=OTHER).status_code == 200
    kept = json.loads((core.DATA / "zerotier.json").read_text(encoding="utf-8"))["addresses"]
    assert kept[f"{NWID}|{PEER}"]["device"] == OTHER        # at once, not at the next check
    assert page.state()["ztMoved"] == [] and alarms(sentinel_app.detector.analyse(snap)) == []


def test_who_is_trusted_anew_is_trusted_as_they_are_now(page, snap):
    swap(snap, PEER)
    assert page("/api/allowlist", action="add", bucket="ips", value=PEER).status_code == 200
    assert alarms(sentinel_app.detector.analyse(snap)) == []


def test_trusting_once_more_what_is_trusted_already_says_nothing_about_the_device(page, snap):
    core.save_allowlist({"ips": [PEER]})
    swap(snap, PEER)
    assert page("/api/allowlist", action="add", bucket="ips", value=PEER).status_code == 200
    assert moved(sentinel_app.detector.analyse(snap))


def test_an_ai_does_not_get_the_numbers_of_the_devices(page, snap):
    core.save_allowlist({"ips": [PEER]})
    swap(snap, PEER)
    event, = moved(sentinel_app.detector.analyse(snap))
    red = redact.Redactor(snap)
    row = redact.finding(event, red)
    assert row == {"kind": "zerotier", "severity": "warning", "source": "zt-peer-1", "what": "other-device",
                   "how_many": 1, "address_was_trusted": True}
    state = page.state()
    text = json.dumps(redact.build_digest({**state, "events": [event]}, [event])[0])
    assert not [secret for secret in (PEER, NWID, LAPTOP, OTHER) if secret in text]


@pytest.mark.skipif(sys.platform != "win32", reason="runs PowerShell")
def test_what_the_collector_takes_from_windows_neighbour_table():
    said = json.loads(powershell("-File", str(ROOT / "tests" / "ps" / "zt_neighbours.ps1"), "-Repo", str(ROOT)))
    assert said["near"] == [{"ip": "fe80::55", "nwid": NWID}]
    assert [row["ip"] for row in said["cards"]] == ["10.10.10.55", "10.10.10.56", "fe80::55"]
    assert said["cards"][0] == {"ip": "10.10.10.55", "nwid": NWID, "mac": "02-11-22-33-44-55"}
    assert said["many"] == 5000 and "not all were looked at" in said["said"]
