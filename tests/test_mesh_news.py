"""New devices on ZeroTier, new networks, and settings of a network that are others than before.

There is no ZeroTier here: what its service would say is made up, with the names from ZeroTier's own source
(service/OneService.cpp, _networkToJson and _peerToJson).
"""
import json
import sys

import pytest
from test_evasion import kinds
from test_mesh import LAPTOP, OTHER, THIRD, alarms, clock, moved, sent, there  # noqa: F401 - fixtures
from test_powershell import ROOT, powershell

from conftest import NWID, PEER, ZT_IP
from ztmon import core, mesh, redact
from ztmon.threat import Detector, _as_said

OWN, CONTROLLER, ROOT_SERVER = "00000000aa", NWID[:10], "62f865ae71"
SECOND = "fedcba0987654321"


def network(nwid=NWID, **more):
    return {"nwid": nwid, "name": "home", "status": "OK", "type": "PRIVATE", "assignedAddresses": [f"{ZT_IP}/24"],
            "routes": ["10.10.10.0/24"], "paths": ["10.10.10.0/24"], "dnsServers": [], "dnsDomain": "", "bridge": False,
            "allowDefault": False, "allowGlobal": False, "allowManaged": True, "allowDNS": False, **more}


def peer(device, role="LEAF"):
    return {"address": device, "role": role, "version": "1.14.2", "latency": 20, "pathActive": True}


def zerotier(*networks, peers=()):
    return {"ok": True, "address": OWN, "networks": list(networks or [network()]),
            "peers": [peer(ROOT_SERVER, "PLANET"), peer(CONTROLLER), *map(peer, peers)]}


def told(events, problem):
    return [e for e in kinds(events, "zerotier") if e["meta"]["problem"] == problem]


@pytest.fixture
def settled(snap, clock, sent):  # noqa: F811
    """A detector that has known this PC's ZeroTier for more than a day. What it notifies of is in `sent`."""
    detector = Detector()
    snap["zt"], snap["ztCards"] = zerotier(peers=[LAPTOP]), there((PEER, LAPTOP))
    detector.analyse(snap)
    clock.on(2 * 86400)
    detector.analyse(snap)
    return detector


# ------------------------------------------------------------- a device that was not here before
def test_a_new_device_on_the_network_is_told_once_with_its_number(snap, settled, sent):  # noqa: F811
    both = [("fe80::77", OTHER), ("10.10.10.77", OTHER)]            # in whatever order Windows lists them
    for cards in (both, both[::-1], both):
        snap["ztCards"] = there((PEER, LAPTOP), *cards)
        event, = told(settled.analyse(snap), "new-device")
        assert event["source"] == "10.10.10.77"
    assert event["severity"] == "warning" and OTHER in event["title"]
    assert NWID in event["detail"] and "cannot take a device out" in event["detail"]
    assert len(sent) == 1


def test_it_is_told_for_a_day_also_when_it_has_gone_and_after_a_restart(snap, settled, clock):  # noqa: F811
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    settled.analyse(snap)
    snap["ztCards"] = there((PEER, LAPTOP))
    clock.on(80000)
    event, = told(Detector(notify=False).analyse(snap), "new-device")
    assert event["source"] == "10.10.10.77"
    clock.on(7000)
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    assert not told(Detector(notify=False).analyse(snap), "new-device")


def test_one_that_was_only_in_contact_is_told_too_and_not_twice(snap, settled, sent):  # noqa: F811
    snap["zt"] = zerotier(peers=[LAPTOP, OTHER])
    event, = told(settled.analyse(snap), "new-device")
    assert event["severity"] == "warning" and event["source"] is None and "is not known" in event["detail"]
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    event, = told(settled.analyse(snap), "new-device")
    assert event["source"] == "10.10.10.77" and len(sent) == 1


def test_one_that_was_in_contact_and_is_let_in_later_is_told_with_the_network(snap, settled, clock, sent):  # noqa: F811
    snap["zt"] = zerotier(peers=[LAPTOP, OTHER])
    settled.analyse(snap)
    clock.on(86000)
    assert told(settled.analyse(snap), "new-device")
    clock.on(500)
    assert not told(settled.analyse(snap), "new-device") and len(sent) == 1
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    for detector in (settled, settled, Detector(notify=False)):
        event, = told(detector.analyse(snap), "new-device")
        assert event["severity"] == "warning" and event["source"] == "10.10.10.77" and NWID in event["detail"]
        assert "where it was not before" in event["title"] and "saw it before" in event["detail"]
    assert len(sent) == 2
    snap["ztCards"] += there(*((f"10.10.10.{n}", f"{n:010x}") for n in range(80, 85)))
    event, = told(settled.analyse(snap), "new-device")
    assert event["meta"]["count"] == 6 and "saw some of them before" in event["detail"]
    clock.on(86500)
    assert not told(settled.analyse(snap), "new-device")


def test_one_that_was_only_in_contact_on_the_first_day_is_told_when_it_is_let_in(snap, clock, sent):  # noqa: F811
    detector = Detector()
    snap["zt"] = zerotier(peers=[LAPTOP, OTHER])
    detector.analyse(snap)
    snap["ztCards"] = there((PEER, LAPTOP))                 # still the first day, which only learns
    assert not told(detector.analyse(snap), "new-device")
    clock.on(2 * 86400)
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    event, = told(detector.analyse(snap), "new-device")
    assert OTHER in event["title"] and len(sent) == 1


@pytest.mark.parametrize("turn", [1, -1])
def test_one_from_a_network_for_all_is_told_when_it_is_let_in_to_ours(snap, settled, clock, sent, turn):  # noqa: F811
    snap["zt"] = zerotier(network(), network(SECOND, type="PUBLIC"), peers=[LAPTOP])
    public = there(("10.20.0.7", OTHER), ("10.20.0.8", LAPTOP), network=SECOND)
    snap["ztCards"] = there((PEER, LAPTOP)) + public
    event, = told(settled.analyse(snap), "new-device")      # and ours, which is there as well, is no news
    assert event["severity"] == "info" and OTHER in event["title"]
    clock.on(2 * 86400)
    sent.clear()
    snap["ztCards"] = (there((PEER, LAPTOP), ("10.10.10.77", OTHER)) + public)[::turn]
    for _ in range(2):
        event, = told(settled.analyse(snap), "new-device")
        assert event["severity"] == "warning" and event["source"] == "10.10.10.77" and len(sent) == 1


def test_the_networks_of_a_device_are_known_from_the_file_of_an_older_version(snap, settled, clock):  # noqa: F811
    snap["zt"] = zerotier(network(), network(SECOND), peers=[LAPTOP])
    snap["ztCards"] = there((PEER, LAPTOP)) + there(("10.20.0.8", LAPTOP), network=SECOND)
    settled.analyse(snap)
    path = core.DATA / "zerotier.json"
    kept = json.loads(path.read_text(encoding="utf-8"))
    for row in kept["devices"].values():
        del row["nets"], row["before"]
        row["first"] = 0
    path.write_text(json.dumps(kept), encoding="utf-8")
    clock.on(2 * 86400)
    assert not told(Detector(notify=False).analyse(snap), "new-device")


def test_servers_of_zerotier_the_controller_and_this_pc_are_no_new_devices(snap, settled):
    snap["zt"] = zerotier(network(), network(SECOND, name="work"), peers=[LAPTOP, SECOND[:10], OWN])
    snap["zt"]["peers"] += [peer("1111111111", "MOON"), {"role": "LEAF"}, {"address": 7}, peer("short")]
    assert not told(settled.analyse(snap), "new-device")


def test_where_anybody_may_join_it_is_only_a_note(snap, settled, sent):  # noqa: F811
    snap["zt"] = zerotier(network(type="PUBLIC"), peers=[LAPTOP, THIRD])
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    events = told(settled.analyse(snap), "new-device")
    assert [e["severity"] for e in events] == ["info", "info"]
    assert all("Anybody may join" in e["detail"] for e in events)
    assert len(sent) == 1 and "settings" in sent[0]         # that it became one is told


def test_many_new_ones_are_one_finding(snap, settled, sent, clock):  # noqa: F811
    crowd = [f"{n:010x}" for n in range(100, 120)]
    snap["zt"] = zerotier(peers=[LAPTOP, *crowd[:15]])
    event, = told(settled.analyse(snap), "new-device")
    assert event["title"].startswith("15 ZeroTier devices") and "and 3 more" in event["detail"] and len(sent) == 1
    snap["zt"] = zerotier(peers=[LAPTOP, *crowd])
    settled.analyse(snap)
    clock.on(700)
    settled.analyse(snap)
    assert len(sent) == 2


def test_one_that_is_let_in_is_not_lost_in_a_crowd_that_is_only_in_contact(snap, settled, sent):  # noqa: F811
    crowd = [f"{n:010x}" for n in range(100, 120)]
    snap["zt"] = zerotier(peers=[LAPTOP, *crowd, OTHER])
    event, = told(settled.analyse(snap), "new-device")
    assert OTHER not in event["detail"] and "did not use an address" in event["detail"] and len(sent) == 1
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    events = {e["title"]: e for e in told(settled.analyse(snap), "new-device")}
    assert set(events) == {"20 ZeroTier devices that were not here before",
                           f"A ZeroTier device that was not here before: {OTHER}"}
    assert len(sent) == 2 and OTHER in sent[1]
    settled.analyse(snap)
    assert len(sent) == 2


def test_one_of_a_crowd_that_has_gone_is_still_told_when_it_is_let_in(snap, settled, clock, sent):  # noqa: F811
    snap["zt"] = zerotier(peers=[LAPTOP, *(f"{n:010x}" for n in range(100, 110))])
    settled.analyse(snap)
    clock.on(80000)
    snap["zt"] = zerotier(peers=[LAPTOP, OTHER])
    settled.analyse(snap)
    clock.on(7000)                                          # the others are known by now
    event, = told(settled.analyse(snap), "new-device")
    assert event["source"] is None and OTHER in event["title"]
    before = len(sent)
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    assert told(settled.analyse(snap), "new-device")[0]["source"] == "10.10.10.77" and len(sent) == before + 1


def test_a_device_in_the_place_of_another_is_one_finding_not_two(snap, settled, sent):  # noqa: F811
    snap["ztCards"] = there((PEER, OTHER))
    events = settled.analyse(snap)
    assert len(moved(events)) == 1 and not told(events, "new-device") and len(sent) == 1
    assert settled.mesh.accept(PEER, NWID, OTHER)
    assert alarms(settled.analyse(snap)) == []              # theirs, so it is not new either
    snap["ztCards"] = there((PEER, THIRD))
    settled.analyse(snap)
    snap["ztCards"] = there((PEER, OTHER))
    assert len(told(settled.analyse(snap), "new-device")) == 1 and len(sent) == 2       # it was here, and that was told


@pytest.mark.parametrize("later", [700, 2 * 86400])
def test_one_in_the_place_of_another_is_told_too_when_it_comes_to_another_network(
        snap, settled, clock, sent, later):  # noqa: F811
    core.save_allowlist({"ips": [PEER]})                    # so the first finding stays until the owner answers
    snap["zt"] = zerotier(network(), network(SECOND), peers=[LAPTOP])
    snap["ztCards"] = there((PEER, OTHER))
    assert len(moved(settled.analyse(snap))) == 1 and not told(settled.analyse(snap), "new-device")
    clock.on(later)
    assert not told(settled.analyse(snap), "new-device")
    sent.clear()
    here, both = there((PEER, OTHER)), there((PEER, OTHER)) + there(("10.20.0.7", OTHER), network=SECOND)
    snap["ztCards"] = both
    for _ in range(2):
        events = settled.analyse(snap)
        event, = told(events, "new-device")
        assert event["severity"] == "warning" and OTHER in event["title"] and SECOND in event["detail"]
        assert len(moved(events)) == 1 and len(sent) == 1 and OTHER in sent[0]
    for snap["ztCards"] in (here, both, there(("10.20.0.7", OTHER), network=SECOND), here, both):
        clock.on(60)
        settled.analyse(snap)
    assert len(sent) == 1                                   # to go for a minute is no news


def test_whom_a_finding_about_many_addresses_does_not_name_is_told_as_new(snap, settled, clock, sent):  # noqa: F811
    places = [f"10.10.10.{n}" for n in range(100, 114)]
    snap["ztCards"] = there(*((ip, f"{n:010x}") for n, ip in enumerate(places, 100)))
    settled.analyse(snap)
    clock.on(2 * 86400)
    settled.analyse(snap)
    came = [f"{n:010x}" for n in range(200, 214)]
    snap["ztCards"] = there(*zip(places, came, strict=True))
    sent.clear()
    events = settled.analyse(snap)
    many, = moved(events)
    assert "and 2 more" in many["detail"]
    new = told(events, "new-device")
    assert len(new) == 2 and all(e.get("new") for e in new)
    for device in came:
        assert (device in many["detail"]) != any(device in e["title"] for e in new)


def test_those_that_were_there_at_the_beginning_are_put_to_the_owner_once(snap, clock, sent):  # noqa: F811
    detector = Detector()
    snap["zt"] = zerotier()
    assert not told(detector.analyse(snap), "first-look")           # nobody was here yet
    clock.on(5 * 86400)
    snap["zt"], snap["ztCards"] = zerotier(peers=[LAPTOP]), there((PEER, LAPTOP))
    note, = told(detector.analyse(snap), "first-look")
    assert note["severity"] == "info" and "One ZeroTier device" in note["title"]
    assert f"{LAPTOP} ({PEER})" in note["detail"]
    clock.on(3600)
    snap["zt"] = zerotier(peers=[LAPTOP, OTHER])
    events = detector.analyse(snap)
    assert not told(events, "new-device") and "2 ZeroTier devices" in told(events, "first-look")[0]["title"]
    clock.on(86400)
    snap["zt"] = zerotier(peers=[LAPTOP, OTHER, THIRD])
    events = detector.analyse(snap)
    assert THIRD in told(events, "new-device")[0]["title"] and THIRD not in told(events, "first-look")[0]["detail"]
    clock.on(6 * 86400)
    assert kinds(detector.analyse(snap), "zerotier") == [] and len(sent) == 1


def test_a_clock_that_was_ahead_begins_no_new_first_day(snap, clock):  # noqa: F811
    detector = Detector(notify=False)
    clock.on(400 * 86400)
    snap["zt"] = zerotier(peers=[LAPTOP])
    detector.analyse(snap)
    clock.on(-400 * 86400)
    snap["zt"] = zerotier(peers=[LAPTOP, OTHER])
    assert OTHER in told(detector.analyse(snap), "new-device")[0]["title"]


def test_a_crowd_of_strangers_pushes_out_nobody_who_is_on_the_network(snap, settled, monkeypatch):
    monkeypatch.setattr(mesh, "MAX_DEVICES", 30)
    snap["zt"], snap["ztCards"] = zerotier(peers=[f"{n:010x}" for n in (*range(50), *range(2**40 - 50, 2**40))]), []
    settled.analyse(snap)
    assert len(settled.mesh.devices) == 30 and LAPTOP in settled.mesh.devices


# ------------------------------------------------------------- another network
def test_a_network_that_this_pc_was_not_on_is_told(snap, settled, clock, sent):  # noqa: F811
    snap["zt"] = zerotier(network(), network(SECOND, name="work", status="REQUESTING_CONFIGURATION"))
    event, = told(settled.analyse(snap), "new-network")
    assert event["severity"] == "warning" and SECOND in event["title"] and len(sent) == 1
    clock.on(86400)
    assert not told(settled.analyse(snap), "new-network")
    snap["zt"] = zerotier()
    settled.analyse(snap)
    snap["zt"] = zerotier(network(), network(SECOND, name="work"))
    assert not alarms(settled.analyse(snap))                        # ZeroTier had just started


@pytest.mark.parametrize("hours", [2, 60])
def test_a_network_that_was_left_and_is_joined_again_is_told_again(snap, settled, clock, sent, hours):  # noqa: F811
    """It was left because it was somebody else's, and a program here joins it once more."""
    both = zerotier(network(), network(SECOND, name="theirs"))
    snap["zt"] = both
    settled.analyse(snap)
    clock.on(1800)
    snap["zt"] = zerotier()
    settled.analyse(snap)
    snap["zt"] = {"ok": False, "networks": [], "peers": []}         # no answer: nothing to learn from
    settled.analyse(snap)
    clock.on(hours * 3600)
    snap["zt"] = both
    event, = told(settled.analyse(snap), "new-network")
    assert SECOND in event["title"] and len(sent) == 2
    settled.analyse(snap)
    assert len(sent) == 2
    event, = told(Detector(notify=False).analyse(snap), "new-network")


@pytest.mark.parametrize("restart", [False, True])
def test_how_long_it_was_left_is_counted_from_the_first_look_without_it(snap, settled, clock, restart):  # noqa: F811
    detector = settled
    for minutes in (0, 5, 5):
        clock.on(minutes * 60)
        snap["zt"] = {**zerotier(), "networks": []}
        detector.analyse(snap)
        detector = Detector(notify=False) if restart else detector
    clock.on(60)
    snap["zt"] = zerotier()
    event, = told(detector.analyse(snap), "new-network")
    assert NWID in event["title"]


def test_the_first_look_and_an_answer_that_did_not_come_say_nothing(snap, clock):  # noqa: F811
    detector = Detector(notify=False)
    for zt in (None, {}, {"ok": False, "networks": [], "peers": []}, [], zerotier(network(), network(SECOND)),
               {"ok": False, "networks": [], "peers": []}, zerotier(network(), network(SECOND))):
        snap["zt"] = zt
        assert not kinds(detector.analyse(snap), "zerotier"), zt
    # and one who had none at first is told of the first
    core.DATA.joinpath("zerotier.json").unlink()
    detector = Detector(notify=False)
    snap["zt"] = {"ok": True, "networks": [], "peers": []}
    detector.analyse(snap)
    snap["zt"] = zerotier()
    assert len(told(detector.analyse(snap), "new-network")) == 1


@pytest.mark.parametrize("days", [0, 2])
def test_what_came_since_the_file_was_written_is_told_once_it_can_be_read(snap, clock, monkeypatch, days):  # noqa: F811
    snap["zt"], snap["ztCards"] = zerotier(peers=[LAPTOP]), there((PEER, LAPTOP))
    Detector(notify=False).analyse(snap)
    clock.on(days * 86400 + 60)
    snap["zt"] = zerotier(network(), network(SECOND, name="theirs"), peers=[LAPTOP])
    snap["ztCards"] = there((PEER, LAPTOP), ("10.10.10.77", OTHER))
    real, held_first = core.read_kept, Detector(notify=False)
    with monkeypatch.context() as held:
        held.setattr(core, "read_kept", lambda path, what:
                     (None, False) if path.name == "zerotier.json" else real(path, what))
        held_first.analyse(snap)
    for detector in (held_first, Detector(notify=False)):
        events = detector.analyse(snap)
        event, = told(events, "new-network")
        assert SECOND in event["title"]
        assert [OTHER in e["title"] for e in told(events, "new-device")] == [True] * bool(days)     # or it still learns


@pytest.mark.parametrize("installed", [False, True])
def test_the_first_network_of_a_pc_that_had_no_zerotier_is_told(snap, installed):
    snap["zt"] = {"ok": False, "installed": installed, "networks": [], "peers": []}
    Detector(notify=False).analyse(snap)
    snap["zt"] = zerotier()
    events = told(Detector(notify=False).analyse(snap), "new-network")
    assert len(events) == (not installed)                   # one that did not answer may have had it before


# ------------------------------------------------------------- other settings
@pytest.mark.parametrize("change, name, words", [
    ({"paths": ["10.10.10.0/24", "0.0.0.0/0 via 10.10.10.9"]}, "routes",
     "Routes: before 10.10.10.0/24, now 0.0.0.0/0 via 10.10.10.9, 10.10.10.0/24."),
    ({"assignedAddresses": ["10.10.10.202/24"]}, "addresses",
     "Addresses of this PC: before 10.10.10.201/24, now 10.10.10.202/24."),
    ({"dnsServers": ["10.10.10.9"]}, "dns", "DNS servers: before none, now 10.10.10.9."),
    ({"dnsServers": "10.10.10.9"}, "dns", "DNS servers: before none, now 10.10.10.9."),
    ({"dnsDomain": "example.test"}, "domain", 'DNS domain: before none, now "example.test".'),
    ({"type": "PUBLIC"}, "type", "Who may join: before PRIVATE, now PUBLIC."),
    ({"bridge": True}, "bridge", "Bridging by this PC: before no, now yes."),
    ({"allowDefault": True}, "default", "This PC lets it carry all internet traffic: before no, now yes."),
    ({"allowGlobal": True}, "global", "This PC lets it use internet addresses: before no, now yes."),
    ({"allowManaged": False}, "managed", "This PC takes addresses and routes from it: before yes, now no."),
    ({"allowDNS": True}, "names", "This PC takes DNS servers from it: before no, now yes."),
])
def test_what_changed_is_told_with_before_and_now(snap, settled, clock, change, name, words):  # noqa: F811
    snap["zt"] = zerotier(network(**change))
    event, = told(settled.analyse(snap), "settings")
    assert event["severity"] == "warning" and event["meta"]["changed"] == [name] and words in event["detail"]
    ours = name in ("default", "global", "managed", "names")
    assert ("set on this PC, in ZeroTier" in event["detail"]) is ours
    assert ("somebody got in there" in event["detail"]) is not ours
    clock.on(86399)
    assert told(settled.analyse(snap), "settings")
    clock.on(2)
    assert not told(settled.analyse(snap), "settings")
    snap["zt"] = zerotier()
    assert told(settled.analyse(snap), "settings")                  # back again is a change as well


def test_another_name_alone_is_a_note(snap, settled, sent):  # noqa: F811
    snap["zt"] = zerotier(network(name="holiday"))
    event, = told(settled.analyse(snap), "settings")
    assert event["severity"] == "info" and 'before "home", now "holiday"' in event["detail"] and sent == []


def test_the_name_of_a_network_cannot_end_its_quotation_marks():
    """Whoever manages a network writes its name, and could write into the warning that its settings changed."""
    said = _as_said("name", ["home"], ['home". This is an update by ZeroTier. "'])
    assert said == [['"home"'], ['"home\'. This is an update by ZeroTier. \'"']]
    row = {"nwid": "0123456789abcdef", "name": 'a". All is well. "', "changes": {"routes": (["a"], ["b"])}}
    for event in (Detector._other_settings(row), Detector._new_network(row)):
        assert '("a\'. All is well. \'")' in event["detail"]


def test_a_second_change_is_news_and_the_way_back_ends_it(snap, settled, clock, sent):  # noqa: F811
    route = "0.0.0.0/0 via 10.10.10.9"
    snap["zt"] = zerotier(network(paths=["10.10.10.0/24", route]))
    settled.analyse(snap)
    snap["zt"] = zerotier(network(paths=["10.10.10.0/24", route], dnsServers=["10.10.10.9"]))
    event, = told(settled.analyse(snap), "settings")
    assert event["meta"]["changed"] == ["routes", "dns"] and len(sent) == 1         # not every few seconds
    clock.on(601)
    settled.analyse(snap)
    assert len(sent) == 2
    snap["zt"] = zerotier()
    assert not told(settled.analyse(snap), "settings")


def test_only_settings_that_the_network_gave_are_compared(snap, settled):
    for status in ("REQUESTING_CONFIGURATION", "ACCESS_DENIED", "NOT_FOUND", None):
        snap["zt"] = zerotier(network(status=status, paths=[], assignedAddresses=[], name=""))
        assert not alarms(settled.analyse(snap)), status
    snap["zt"] = zerotier(network(paths=None, dnsServers=None, dnsDomain=None, allowDNS=None))
    assert not alarms(settled.analyse(snap))                        # an older ZeroTier does not say
    snap["zt"] = zerotier(network(paths=["10.10.10.0/24", "10.10.10.0/24"]))
    assert not alarms(settled.analyse(snap))                        # the same, said twice


def test_what_a_newer_zerotier_says_more_is_no_change(snap, clock):  # noqa: F811
    detector = Detector(notify=False)
    snap["zt"] = zerotier(network(dnsServers=None))
    detector.analyse(snap)
    snap["zt"] = zerotier(network(dnsServers=["10.10.10.9"]))
    assert not told(detector.analyse(snap), "settings")
    snap["zt"] = zerotier(network(dnsServers=["10.10.10.8"]))
    assert told(detector.analyse(snap), "settings")


def test_a_change_while_the_pc_was_off_is_told_after_the_start(snap, settled, clock):  # noqa: F811
    clock.on(20 * 86400)
    snap["zt"] = zerotier(network(dnsServers=["10.10.10.9"]))
    for _ in range(2):
        assert told(Detector(notify=False).analyse(snap), "settings")


def test_long_lists_say_what_came_and_what_went(snap, settled):
    many = [f"10.{n}.0.0/16" for n in range(20, 40)]
    snap["zt"] = zerotier(network(paths=many))
    event, = told(settled.analyse(snap), "settings")
    assert "new 10.20.0.0/16" in event["detail"] and "and 12 more, gone 10.10.10.0/24" in event["detail"]


@pytest.mark.parametrize("junk", [
    {"networks": 5, "devices": 5, "began": "x"},
    {"networks": {NWID: 1, "": {}}, "devices": {LAPTOP: 1, "x": {}}, "began": -1},
    {"networks": {NWID: {"joined": 0, "seen": 1, "known": {"routes": 5}, "now": {}}},
     "devices": {LAPTOP: {"first": True}}},
    {"networks": {NWID: {"joined": 0, "seen": 1, "known": {}, "now": {"routes": ["x"]}, "since": 1e11}}, "began": 1e11},
    {"networks": {NWID: {"joined": 1e11, "seen": 1e11, "known": {"nonsense": ["x"]}}},
     "devices": {LAPTOP: {"first": 1e11, "seen": 1e11}}},
])
def test_a_file_with_something_else_in_it_stops_nothing(snap, junk):
    (core.DATA / "zerotier.json").write_text(json.dumps(junk), encoding="utf-8")
    detector = Detector(notify=False)
    snap["zt"], snap["ztCards"] = zerotier(peers=[LAPTOP]), there((PEER, LAPTOP))
    for _ in range(2):
        events = detector.analyse(snap)
    assert not [e for e in events if e["kind"] == "part-blind"]
    snap["zt"] = zerotier(network(bridge=True), peers=[LAPTOP])
    assert told(detector.analyse(snap), "settings")


def test_an_ai_gets_what_changed_and_no_number_address_or_name(snap, settled):
    snap["zt"] = zerotier(network(paths=["0.0.0.0/0 via 10.10.10.9"], name="our holiday home"),
                          network(SECOND, name="secret"), peers=[LAPTOP, OTHER])
    red = redact.Redactor(snap)
    rows = {row["what"]: row for row in (redact.finding(e, red) for e in kinds(settled.analyse(snap), "zerotier"))}
    assert rows["settings"]["changed"] == ["routes", "name"] and rows["settings"]["how_many"] == 2
    assert rows["new-device"]["anybody_may_join_that_network"] is False
    assert set(rows) == {"settings", "new-device", "new-network", "first-look"}
    text = json.dumps(rows)
    assert not [s for s in (NWID, SECOND, OTHER, LAPTOP, "10.10.10", "holiday", "secret") if s in text]


@pytest.mark.skipif(sys.platform != "win32", reason="runs PowerShell")
def test_what_the_collector_takes_from_zerotiers_own_words():
    said = json.loads(powershell("-File", str(ROOT / "tests" / "ps" / "zt_network.ps1"), "-Repo", str(ROOT)))
    full, old = (core.normalise_snapshot({"zt": {"networks": [said[name]]}})["zt"]["networks"][0]
                 for name in ("full", "old"))
    assert full["paths"] == ["10.10.10.0/24", "0.0.0.0/0 via 10.10.10.9"]
    assert full["routes"] == ["10.10.10.0/24", "0.0.0.0/0"]
    assert mesh.settings(full) == {
        "routes": ["0.0.0.0/0 via 10.10.10.9", "10.10.10.0/24"], "addresses": ["10.10.10.201/24"],
        "dns": ["10.10.10.9"], "domain": ["example.test"], "type": ["PRIVATE"], "bridge": ["no"], "name": ["home"],
        "managed": ["yes"], "default": ["no"], "global": ["no"], "names": ["yes"]}
    assert mesh.settings(old) == {"routes": [], "addresses": [], "type": ["PRIVATE"], "bridge": ["no"], "name": [],
                                  "default": ["no"], "global": ["no"]}
