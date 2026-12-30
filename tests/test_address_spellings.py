"""One machine has one address, however it is written: with an IPv4 address inside an IPv6 one, a zone, brackets,
capitals or zeros. Told of, trusted, never blocked and blocked must all mean the same machine."""
import copy
import ipaddress

import pytest
from test_wfp import dll

import sentinel_app as app
from conftest import LAN_IP, ZT_IP
from ztmon import core, flows, lists, respond, threat, wfp

__all__ = ["dll"]

FOUR = "203.0.113.45"
SIX = "2001:db8::45"
LINK = "fe80::1c2d:45"


def spellings(address):
    """What Windows' logs and tools, a page and a person write for the same address."""
    if ":" not in address:
        a, b, c, d = map(int, address.split("."))
        return [address, f" {address} ", f"::ffff:{address}", f"::FFFF:{address}",
                f"::ffff:{a:02x}{b:02x}:{c:02X}{d:02x}", f"0:0:0:0:0:ffff:{address}", f"[::ffff:{address}]",
                f"::ffff:{address}%12"]
    full = ipaddress.ip_address(address).exploded
    return [address, address.upper(), full, full.upper(), f"{address}%12", f"{full}%Ethernet 2", f"[{address}]",
            f"[{address}%7]"]


EVERY = [(a, s) for a in (FOUR, SIX, LINK) for s in spellings(a)]


@pytest.mark.parametrize("address, written", EVERY)
def test_it_is_one_address(address, written):
    assert core.norm_ip(written) == address


# ------------------------------------------------------------- told of, and trusted
def visits(snap, written):
    """The same visitor by every way the collector learns of one."""
    now = "2099-01-01T00:00:00+00:00"
    program = {"pid": 9, "proc": "svchost", "lport": 3389}
    snap["tcp"] = [{**program, "local": "0.0.0.0", "remote": "0.0.0.0", "rport": 0, "state": "Listen"},
                   {**program, "local": LAN_IP, "remote": written, "rport": 50000, "state": "Established"}]
    snap["failedLogons"] = [{"id": n, "time": now, "user": "a", "srcIp": written, "logonType": "3"} for n in range(9)]
    snap["netLogons"] = [{"id": 99, "time": now, "user": "a", "srcIp": written, "logonType": "10"}]
    snap["smbSessions"] = [{"clientIp": written, "clientUser": "a", "numOpens": 1, "sessionId": "1"}]
    return snap


def told(snap):
    return {(e["key"], e["severity"], e["source"]) for e in threat.Detector(notify=False).analyse(copy.deepcopy(snap))
            if not e["key"].startswith("expose:")}


@pytest.mark.parametrize("address, written", EVERY)
def test_a_stranger_is_told_of_the_same_way_and_a_trusted_one_is_not(snap, address, written):
    plain = told(visits(copy.deepcopy(snap), address))
    assert len({key.split(":")[0] for key, _, source in plain if source == address}) >= 3
    assert told(visits(copy.deepcopy(snap), written)) == plain
    core.save_allowlist({"ips": [address], "users": [], "vpns": []})
    trusted = told(visits(copy.deepcopy(snap), address))
    assert {key for key, _, _ in trusted} < {key for key, _, _ in plain}
    for kept in spellings(address):
        core.save_allowlist({"ips": [kept], "users": [], "vpns": []})
        assert told(visits(copy.deepcopy(snap), written)) == trusted, (kept, written)


@pytest.mark.parametrize("written", spellings(LAN_IP) + spellings(ZT_IP) + ["127.0.0.1", "::1", "::ffff:127.0.0.1"])
def test_this_pc_itself_is_no_visitor_however_it_is_written(snap, written):
    assert not {source for _, _, source in told(visits(snap, written)) if source}


@pytest.mark.parametrize("mine", [LAN_IP, ZT_IP, "fd80:1:2:3::9"])
def test_the_end_on_this_pc_is_known_in_every_spelling(snap, mine):
    """Which door somebody came in by decides how serious it is, and where the All connections card lists it."""
    snap["ztInterfaces"][0].update(ips=[ZT_IP, "fd80:1:2:3::9"], nets=[f"{ZT_IP}/24", "fd80:1:2:3::9/64"])
    snap["localIps"].append("fd80:1:2:3::9")
    both = []
    for written in spellings(mine):
        rows = visits(snap, SIX if ":" in mine else FOUR)["tcp"]
        rows[0]["local"], rows[1]["local"] = "::", written          # listening there takes in both kinds
        groups = flows.Flows(lambda pid: ("svchost", "windows"))
        groups.snapshot(copy.deepcopy(snap))
        both.append((told(snap), {(g["direction"], g["network"], g["port"]) for g in groups._groups.values()}))
    assert both[0][1] == {("in", "internet", 3389)} and len(both[0][0]) >= 3
    assert all(one == both[0] for one in both)


# ------------------------------------------------------------- never blocked
@pytest.mark.parametrize("address", [FOUR, SIX, LINK])
@pytest.mark.parametrize("what", ["own", "trusted", "lifelines"])
def test_what_must_not_be_blocked_is_known_in_every_spelling(sentinel, snap, monkeypatch, what, address):
    client, headers = sentinel
    changed = []
    monkeypatch.setattr(app.blocker, "_apply", lambda script, values: changed.append(values["ZTS_IP"]))
    for kept in spellings(address):
        now = copy.deepcopy(snap)
        core.save_allowlist({"ips": [kept] if what == "trusted" else [], "users": [], "vpns": []})
        if what == "own":
            now["localIps"] = [*now["localIps"], kept]
        if what == "lifelines":
            now["lifelines"] = [kept]
        monkeypatch.setattr(app.poller, "_snapshot", now)
        for written in spellings(address):
            assert app._refusal(now)(written) and app._belongs(now)(written), (kept, written)
            if what == "trusted":               # a lasting block on such an address is the owner's own to make
                continue
            answer = client.post("/api/block", json={"action": "block", "ip": written}, headers=headers)
            assert answer.status_code == 400 and not answer.get_json()["ok"], (kept, written)
    assert not changed


NOT_ONE_HOST = ["0.0.0.0", "::", "::%3", "127.0.0.1", "127.8.9.1", "::1", "::ffff:127.0.0.1", "::ffff:0.0.0.0",
                "224.0.0.1", "239.255.255.250", "::ffff:224.0.0.251", "ff02::1", "ff02::fb%12", "FF0E::1",
                "255.255.255.255", "::ffff:255.255.255.255", "240.0.0.1", "", "%12", "[]", "[::1]", "1.2.3",
                "1.2.3.4.5", "1.2.3.4:80", "0x7f.0.0.1", "2130706433", "127.1", "192.168.050.001", "\u0661.2.3.4",
                "2001:db8::/64", "2001:db8::1::2", "*", "any", "LocalSubnet", "Internet", "1.2.3.4,5.6.7.8",
                "1.2.3.4-1.2.3.9", "x' ; 'y"]


@pytest.mark.parametrize("written", NOT_ONE_HOST)
def test_what_is_not_one_other_machine_is_never_blocked(sentinel, snap, monkeypatch, dll, written):
    client, headers = sentinel
    monkeypatch.setattr(app.blocker, "_apply", lambda script, values: pytest.fail(f"asked to block {values}"))
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    assert app._refusal(snap)(written)
    assert client.post("/api/block", json={"action": "block", "ip": written}, headers=headers).status_code == 400
    if written != "240.0.0.1":                  # nobody has that one
        with wfp.Blocks() as blocks, pytest.raises(wfp.WfpError):
            blocks.add(written, 60)
    assert not dll.filters


# ------------------------------------------------------------- blocked
@pytest.mark.parametrize("address, written", EVERY)
def test_the_block_is_for_that_machine_and_can_be_lifted(sentinel, snap, monkeypatch, dll, address, written):
    client, headers = sentinel
    changed = []
    monkeypatch.setattr(app.blocker, "_apply", lambda script, values: changed.append(values) or "ok")
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    if not written.strip().startswith("["):     # brackets are refused there, in words
        for action in ("block", "unblock"):
            answer = client.post("/api/block", json={"action": action, "ip": written}, headers=headers)
            assert answer.status_code == 200
        assert changed[0]["ZTS_IP"] == address
        assert changed[0]["ZTS_RULE"] == changed[1]["ZTS_RULE"] == f"FirewallMate Block {address}"
    with wfp.Blocks() as blocks:
        responder = respond.Responder(blocks=blocks)
        responder.set_mode("ask", (True, ""))
        responder.consider([{"key": "k", "kind": "failed-logon", "severity": "critical", "source": written,
                             "title": "t", "meta": {"count": 9}}], lambda ip: "")
        (case,) = responder._cases.values()
        assert case["source"] == address
        blocks.add(case["source"], 60)
        (row,) = dll.filters.values()
        number = ipaddress.ip_address(address)
        assert row["conditions"][0][2] == (int(number) if number.version == 4 else number.packed)
        responder.lift(written)
        assert not dll.filters


# ------------------------------------------------------------- where a network begins and ends
def edges(text):
    net = ipaddress.ip_network(text)
    first, last = net[0], net[-1]
    return (first, last), (first - 1, last + 1)


@pytest.mark.parametrize("net", [
    "20.5.8.0/24", "20.5.8.128/25", "20.4.0.0/14", "30.0.7.3/32", "30.0.7.2/31", "2a0f:1::/32", "2a0f:1:2::/48",
    "2a0f:1:2:3::/64", "2a0f:1:2:3:8000::/65", "2a0f:1::9/128"])
def test_a_threat_list_holds_exactly_its_networks(net):
    ident = "drop6" if ":" in net else "drop4"
    found = lists._Table({ident: [ipaddress.ip_network(net)]}).find
    inside, outside = edges(net)
    for address in inside:
        for written in spellings(str(address)):
            assert found(written) == (ident, net), written
        if ":" not in net:                      # and as a network without IPv4 writes it
            assert found(str(ipaddress.ip_address("64:ff9b::") + int(address))) == (ident, net)
    for address in outside:
        assert found(str(address)) is None
    if ":" not in net:                          # its number alone, as an IPv6 address, is somebody else
        assert found(str(ipaddress.IPv6Address(int(inside[0])))) is None


@pytest.mark.parametrize("net, kind", [
    ("10.0.0.0/8", "local network"), ("172.16.0.0/12", "local network"), ("192.168.0.0/16", "local network"),
    ("169.254.0.0/16", "local network"), ("fc00::/7", "local network"), ("fe80::/10", "local network"),
    ("100.64.0.0/10", "Tailscale")])
def test_what_is_on_the_internet_and_what_is_not(net, kind):
    inside, outside = edges(net)
    for address in map(str, inside):
        assert flows.network_of(address, []) == kind
        # what a provider shares among its customers is nobody's own network
        assert threat._beyond_lan(address, set()) == (kind == "Tailscale")
    for address in map(str, outside):
        assert flows.network_of(address, []) == "internet"
        assert threat._beyond_lan(address, set())


@pytest.mark.parametrize("net", ["10.10.10.0/24", "10.10.8.0/21", "fd80:1:2:3::/64", "fc12:3456:7800::/40"])
def test_the_edges_of_a_zerotier_network(net):
    inside, outside = edges(net)
    faces = [{"nwid": "1234567890abcdef", "ips": [], "nets": [net]}]
    for address in inside:
        for written in spellings(str(address)):
            assert threat._is_zt_subnet(written, faces) == "1234567890abcdef", written
    for address in outside:
        assert threat._is_zt_subnet(str(address), faces) is None
