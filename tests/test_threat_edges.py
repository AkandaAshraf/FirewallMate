"""Edges of the detection rules: notifications, odd network shapes, firewall
verdicts, and everything that must be skipped rather than reported."""
import ipaddress
from pathlib import Path

import pytest
from patience import LONG
from staging import until

from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import core, redact, threat
from ztmon.threat import Detector


# ------------------------------------------------------------ notifications
class _Proc:
    def __init__(self, returncode=0):
        self.returncode, self.stdout, self.stderr = returncode, "", ""


def test_toast_sends_cleaned_text_as_data_and_reports_success(monkeypatch):
    seen = {}

    def fake(script, values=None, timeout=30):
        seen.update(script=script, values=values)
        return _Proc(0)

    monkeypatch.setattr(threat, "run_powershell", fake)
    assert threat.toast("Alert \u202e$(calc)", "line one\nline two " + "x" * 900) is True
    assert seen["script"] is threat._TOAST_SCRIPT
    assert seen["values"]["ZTS_TOAST_TITLE"] == "Alert $(calc)"            # shown, never run
    assert "\n" not in seen["values"]["ZTS_TOAST_BODY"] and len(seen["values"]["ZTS_TOAST_BODY"]) == 400
    assert "$(calc)" not in seen["script"]


def test_toast_never_raises(monkeypatch):
    monkeypatch.setattr(threat, "run_powershell", lambda *a, **k: _Proc(1))
    assert threat.toast("t", "b") is False

    def explode(*a, **k):
        raise OSError("no powershell")

    monkeypatch.setattr(threat, "run_powershell", explode)
    assert threat.toast("t", "b") is False


def test_new_findings_notify_once_and_at_most_four_per_pass(monkeypatch, snap):
    sent = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: sent.append(title))
    snap["tcp"] = [{"local": ZT_IP, "lport": 3389, "state": "Listen"}] + [
        {"local": ZT_IP, "lport": 3389, "remote": f"10.10.10.{n}", "rport": 50000 + n,
         "state": "Established", "onZt": True} for n in range(1, 8)]
    detector = Detector(notify=True)
    events = detector.analyse(snap)
    assert sum(1 for e in events if e["kind"] == "zt-inbound") == 7
    assert len(sent) == 4 and all(t.startswith("\U0001f6a8") for t in sent)   # capped, critical marker
    detector.analyse(snap)
    assert len(sent) == 4                                                      # nothing new, no repeat

    quiet = Detector(notify=False)
    quiet.analyse(snap)
    assert len(sent) == 4


def test_toast_async_runs_in_the_background(monkeypatch):
    import threading
    done = threading.Event()
    monkeypatch.setattr(threat, "toast", lambda title, body: done.set())
    threat._toast_async("t", "b")
    assert done.wait(LONG)


@pytest.mark.parametrize("answer", [True, False])
def test_what_became_of_a_notification_is_known_once_windows_answered(monkeypatch, answer):
    import threading
    go_on = threading.Event()
    monkeypatch.setattr(threat, "toast", lambda title, body: go_on.wait(60) and answer)
    sent = threat._toast_async("t", "b")
    assert sent.shown is None
    go_on.set()
    until(lambda: sent.shown is not None)
    assert sent.shown is answer


def test_a_full_disk_does_not_stop_the_alert(monkeypatch, snap):
    def no_space(event):
        raise OSError("disk full")

    monkeypatch.setattr(threat, "append_event", no_space)
    snap["firewall"][0]["enabled"] = False
    events = Detector(notify=False).analyse(snap)
    assert any(e["kind"] == "firewall" and e.get("new") for e in events)


def test_a_history_that_cannot_be_examined_does_not_stop_the_notification(monkeypatch, snap):
    """As on a damaged disk with Python before 3.14, where exists() raises too. The line is written if it can be."""
    told, exists = [], Path.exists
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: told.append(title))

    def damaged(path, **more):
        if path == core.ALERTS_LOG:
            raise PermissionError(13, "cannot be examined")
        return exists(path, **more)
    monkeypatch.setattr(Path, "exists", damaged)
    snap["firewall"][0]["enabled"] = False
    Detector(notify=True).analyse(snap)
    assert any("Firewall OFF" in title for title in told)
    assert [e["kind"] for e in core.read_events()] == ["firewall"]


def test_a_fault_while_writing_the_history_stops_no_notification(monkeypatch, snap):
    told = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: told.append(title))

    def broken(event):
        raise RuntimeError("not a kind that was thought of")
    monkeypatch.setattr(threat, "append_event", broken)
    snap["firewall"][0]["enabled"] = False
    detector = Detector(notify=True)
    detector.analyse(snap)
    detector.health("blind", {"failedPasses": 3})
    assert any("Firewall OFF" in title for title in told) and "cannot see" in told[-1]


def test_a_failed_snapshot_produces_no_findings():
    assert Detector(notify=False).analyse({"ok": False, "fatal": "x"}) == []


# ---------------------------------------------------------- network shapes
def test_zerotier_subnets_from_every_shape_the_collector_can_send():
    nets = threat.zt_networks([
        {"nwid": "a", "nets": ["10.10.10.201/16"]},
        {"nwid": "b", "ips": ["10.20.0.7"]},                      # older collector: assume /24
        {"nwid": "c", "ips": ["fd00::7"]},                        # and a single host for IPv6
        {"nwid": "d", "nets": ["fe80::1/64", "127.0.0.1/8", "garbage", ""]},   # all skipped
        {"nwid": "e"},
    ])
    assert [(str(net), nwid) for net, nwid in nets] == [
        ("10.10.0.0/16", "a"), ("10.20.0.0/24", "b"), ("fd00::7/128", "c")]
    assert threat._is_zt_subnet("not an address", [{"nets": ["10.10.10.0/24"]}]) is None
    assert threat._is_zt_subnet("fd00::7", [{"nets": ["10.10.10.0/24"]}]) is None       # other family
    assert threat._is_zt_subnet("10.10.10.9", [{"nets": ["10.10.10.0/24"]}]) == "zerotier"  # no id known


def test_which_firewall_profile_a_listener_is_exposed_through():
    ifaces = [{"ips": [ZT_IP], "profile": "Public"}, {"ips": ["10.20.0.7"], "profile": "Private"},
              {"ips": ["10.30.0.7"]}]
    assert threat._exposed_profiles("0.0.0.0", ifaces) == {"Public", "Private"}
    assert threat._exposed_profiles("10.20.0.7", ifaces) == {"Private"}
    assert threat._exposed_profiles("10.30.0.7", ifaces) == set()       # adapter with no known profile
    assert threat._exposed_profiles("192.168.50.20", ifaces) == set()


ZT_NETS = [ipaddress.ip_network("10.10.10.0/24")]


@pytest.mark.parametrize("spec,covers", [
    ("10.10.10.55", True), ("10.10.11.55", False),
    ("10.0.0.0/8", True), ("172.16.0.0/12", False),
    ("10.0.0.0/255.0.0.0", True), ("192.168.50.0/255.255.255.0", False),
    ("10.10.9.0-10.10.10.5", True), ("10.10.11.1-10.10.11.9", False), ("10.10.10.250-10.10.12.1", True),
    ("fd00::/8", False), ("fd00::1-fd00::9", False),
    ("DNS", False), ("DefaultGateway", False), ("dhcp", False),
    ("LocalSubnet", True), ("Internet", True), ("Intranet", True),      # can include a peer
    ("10.10.10.300", True), ("a-b", True), ("10.0.0.0/999", True),       # unparseable: assume open
])
def test_whether_a_firewall_address_scope_admits_a_zerotier_peer(spec, covers):
    assert threat._covers_zerotier(spec, ZT_NETS) is covers


def test_remote_scope_wording(snap):
    scope = threat.remote_scope
    assert scope({}, snap) == (False, "from any address")
    assert scope({"remoteAddresses": ["Any", "*", " "]}, snap) == (False, "from any address")
    assert scope({"remoteAddresses": ["192.168.50.9"]}, snap) == (True, "only from 192.168.50.9")
    narrow, text = scope({"remoteAddresses": ["192.168.50.1", "192.168.50.2", "192.168.50.3", "192.168.50.4"]}, snap)
    assert narrow and text.endswith("192.168.50.3…")                     # long lists are shortened
    wide, text = scope({"remoteAddresses": ["192.168.50.9", "10.0.0.0/8"]}, snap)
    assert not wide and "includes your ZeroTier subnet" in text


@pytest.mark.parametrize("joined", [True, False])
@pytest.mark.parametrize(("spec", "said", "with_zerotier"), [
    ("LocalSubnet", "is every device on the network this PC is on", "includes your ZeroTier subnet"),
    ("LocalSubnet6", "is every device on the network this PC is on", "includes your ZeroTier subnet"),
    ("Internet", "is anybody on the internet", None), ("Intranet", "FirewallMate cannot look up", None),
    ("???", "FirewallMate cannot look up", None), ("0.0.0.0/1", "is most of the internet", None),
    ("45.0.0.0/8", "is a large range of addresses on the internet", None)])
def test_only_a_pc_with_zerotier_hears_of_it_in_the_words_on_a_limit(snap, spec, said, with_zerotier, joined):
    if not joined:
        snap["ztInterfaces"] = []
    restricted, text = threat.remote_scope({"remoteAddresses": [spec]}, snap)
    assert not restricted and text == f"from {spec}, which " + text.split("which ", 1)[1]
    assert ((with_zerotier if joined else None) or said) in text
    assert ("ZeroTier" in text) is bool(joined and with_zerotier)


@pytest.mark.parametrize(("specs", "restricted"), [
    (["45.0.0.0/8"], False), (["0.0.0.0/3"], False), (["45.0.0.0-45.255.255.255"], False), (["2a00::/16"], False),
    (["45.7.0.0/16"], True), (["45.7.0.0/16", "45.8.0.1"], False),              # 65536 are the most, however cut up
    ([f"45.{n}.0.0/17" for n in range(2)], True), ([f"45.{n}.0.0/17" for n in range(3)], False),
    (["45.7.0.0/16", "45.7.8.0/24"], True),                                     # and none counts twice
    (["2a00:1:0::/48", "203.0.113.7"], True), (["2a00:1::/32"], True), (["2a00:1::/32", "2a00:2::/128"], False),
    (["172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"], True),     # nobody on the internet
    (["fc00::/7", "fe80::/10"], True), (["224.0.0.0/4"], True), (["172.0.0.0/8"], False), (["100.0.0.0/8"], False),
    (["192.168.0.0/15"], True), (["192.168.0.0/14"], False)])       # half of the first is a home network
def test_a_limit_to_very_many_strangers_is_none(snap, specs, restricted):
    assert threat.remote_scope({"remoteAddresses": specs}, snap)[0] is restricted


# -------------------------------------------------------- firewall verdicts
def test_allow_rule_lookup_tolerates_bad_rows(snap):
    snap["firewallAllowPorts"] = [
        {"port": "not a number", "profiles": ["Public"], "rule": "junk"},
        {"port": None, "profiles": ["Public"]},
        {"port": "3389", "profiles": ["Private"], "rule": "private only"},
        {"port": 3389, "profiles": [" ANY "], "rule": ""},
    ]
    assert threat._allow_rule_entry(3389, "Private", snap)["rule"] == "private only"
    assert threat._allow_rule_for(3389, "Public", snap) == "unnamed rule"      # the "any profile" rule
    assert threat._allow_rule_for(445, "Public", snap) is None


def fw(snap, **profile):
    snap["firewall"] = [dict({"profile": "Public", "enabled": True,
                              "effectiveInbound": "BlockInbound"}, **profile)]
    return snap


def test_reachability_verdicts(snap):
    reach = threat.port_reachable
    assert reach(3389, {"Public"}, dict(snap, firewall=[]))[0] == "unknown"
    assert reach(3389, set(), snap)[0] == "unknown"
    assert reach(3389, {"Domain"}, snap) == ("unknown", "the Domain profile could not be read")
    assert reach(3389, {"Public"}, fw(snap, enabled=False)) == ("open", "Public: firewall off")
    assert reach(3389, {"Public"}, fw(snap, effectiveInbound="AllowInbound"))[1] == "Public: inbound allowed by default"
    assert reach(3389, {"Public"}, fw(snap, effectiveInbound=None, inbound="Allow"))[0] == "open"
    verdict, why = reach(3389, {"Public"}, fw(snap, effectiveInbound="NotConfigured"))
    assert verdict == "unknown" and "notconfigured" in why
    assert reach(3389, {"Public"}, fw(snap, effectiveInbound=None, inbound=None))[1].endswith("'unset'")
    assert reach(3389, {"Public"}, fw(snap)) == ("blocked", "blocks inbound on the Public profile")
    # one that is surely open is open, whatever is not known of another
    off = fw(snap, enabled=False)
    assert reach(3389, {"Domain", "Public"}, off) == ("open", "Public: firewall off")
    odd = dict(snap, firewall=[{"profile": "Domain", "enabled": True, "effectiveInbound": "Odd"}, *off["firewall"]])
    assert reach(3389, {"Domain", "Public"}, odd) == ("open", "Public: firewall off")
    assert reach(3389, {"Domain", "Public"}, fw(snap)) == ("unknown", "the Domain profile could not be read")

    snap = fw(snap)
    snap["firewallRulesScanned"] = False
    verdict, why = reach(3389, {"Public"}, snap)
    assert verdict == "unknown" and "elevated collector" in why

    snap["firewallRulesScanned"] = True
    snap["firewallAllowPorts"] = [{"port": 3389, "profiles": ["Public"], "rule": "RDP in",
                                   "remoteAddresses": ["192.168.50.9"]}]
    assert reach(3389, {"Public"}, snap) == ("open", 'Public: allowed by "RDP in" (only from 192.168.50.9)')
    snap["firewallAllowPorts"][0]["remoteAddresses"] = []
    assert reach(3389, {"Public"}, snap) == ("open", 'Public: allowed by "RDP in"')


# -------------------------------------------- things that must not be reported
def listen_and_connect(snap, remote, lport=3389, **extra):
    snap["tcp"] = [{"local": ZT_IP, "lport": lport, "state": "Listen"},
                   dict({"local": ZT_IP, "lport": lport, "remote": remote, "rport": 50000,
                         "state": "Established", "onZt": True, "ztNwid": NWID}, **extra)]
    return snap


def kinds(events, kind):
    return [e for e in events if e["kind"] == kind]


def test_trusted_own_and_empty_remotes_raise_no_inbound_alert(analyse, snap):
    from ztmon import core
    core.save_allowlist({"ips": [PEER], "users": []})
    assert kinds(analyse(listen_and_connect(snap, f"::ffff:{PEER}")), "zt-inbound") == []
    assert kinds(analyse(listen_and_connect(snap, LAN_IP)), "zt-inbound") == []
    assert kinds(analyse(listen_and_connect(snap, "")), "zt-inbound") == []
    other = analyse(listen_and_connect(snap, "10.10.10.77", lport=8080, proc=None))
    hit = kinds(other, "zt-inbound")[0]
    assert hit["severity"] == "warning" and "port 8080" in hit["title"] and hit["meta"]["proc"] == "?"


def test_successful_sign_ins_that_are_not_remote_or_are_trusted_are_skipped(analyse, snap):
    from ztmon import core
    core.save_allowlist({"ips": ["192.168.50.9"], "users": ["PC\\Trusted"]})
    snap["netLogons"] = [
        {"srcIp": "-", "user": "alice", "logonType": "3"},
        {"srcIp": "", "user": "alice", "logonType": "3"},
        {"srcIp": LAN_IP, "user": "alice", "logonType": "3"},                 # ourselves
        {"srcIp": "192.168.50.9", "user": "alice", "logonType": "3"},         # trusted address
        {"srcIp": "192.168.50.77", "user": "pc\\trusted", "logonType": "3"},  # trusted account
        {"srcIp": "192.168.50.77", "user": "SYSTEM", "logonType": "3"},
        {"srcIp": "192.168.50.77", "user": "ANONYMOUS LOGON", "logonType": "3"},
        {"srcIp": "192.168.50.77", "user": "", "logonType": "3", "time": "2026-01-02T03:04:05.1"},
    ]
    threat.remember_sources("PC\\Trusted", snap)
    hits = kinds(analyse(snap), "remote-logon")
    assert len(hits) == 1
    assert hits[0]["title"].endswith("an unknown account") and hits[0]["severity"] == "warning"
    assert hits[0]["detail"] == "Network logon from 192.168.50.77 at 2026-01-02 03:04:05"


def test_file_share_sessions_from_this_pc_or_trusted_parties_are_skipped(analyse, snap):
    from ztmon import core
    core.save_allowlist({"ips": ["192.168.50.9"], "users": ["pc\\trusted"]})
    snap["smbSessions"] = [
        {"clientIp": f"::ffff:{LAN_IP}", "clientUser": "PC\\alice"},
        {"clientIp": "192.168.50.9", "clientUser": "PC\\bob"},
        {"clientIp": "192.168.50.77", "clientUser": "PC\\Trusted"},
        {"clientIp": "192.168.50.77", "clientUser": "PC\\bob", "numOpens": "many"},
        {"clientIp": None, "clientUser": None, "onZt": True},
    ]
    threat.remember_sources("pc\\trusted", snap)
    hits = kinds(analyse(snap), "smb-session")
    assert sorted(((h["source"] or ""), h["severity"], h["meta"]["numOpens"]) for h in hits) == [
        ("", "critical", 0), ("192.168.50.77", "warning", 0)]


def test_exposure_notes_only_for_sensitive_ports_reachable_through_zerotier(analyse, snap):
    snap["tcp"] = [
        {"local": ZT_IP, "lport": 8080, "state": "Listen"},        # not a sensitive service
        {"local": LAN_IP, "lport": 3389, "state": "Listen"},       # not on ZeroTier
        {"local": "::", "lport": 22, "state": "Listen", "proc": "sshd"},
    ]
    hits = kinds(analyse(snap), "exposure")
    assert len(hits) == 1 and hits[0]["meta"]["port"] == 22 and "all interfaces" in hits[0]["detail"]

    snap["ztInterfaces"] = []                                       # no ZeroTier joined: nothing to expose
    assert kinds(analyse(snap), "exposure") == []


def test_exposure_wording_follows_the_firewall_verdict(analyse, snap):
    snap["tcp"] = [{"local": ZT_IP, "lport": 3389, "state": "Listen"}]
    blocked = kinds(analyse(snap), "exposure")[0]
    assert blocked["severity"] == "info" and "firewall blocks it" in blocked["title"]

    snap["firewallAllowPorts"] = [{"port": 3389, "profiles": ["Public"], "rule": "RDP in"}]
    opened = kinds(analyse(snap), "exposure")[0]
    assert opened["severity"] == "warning" and "reachable over ZeroTier" in opened["title"]

    snap["firewall"] = []
    unknown = kinds(analyse(snap), "exposure")[0]
    assert unknown["severity"] == "info" and "unconfirmed" in unknown["detail"]


def test_wide_firewall_rules_are_graded_by_what_confines_them(analyse, snap):
    def wide(**fields):
        return dict({"rule": "wide", "profiles": ["Public"], "protocol": "Any"}, **fields)

    snap["firewallWideAllows"] = [
        wide(rule="private only", profiles=["Private", "Domain"]),              # not on ZeroTier's profile
        wide(rule="ping", protocol="ICMPv4"),
        wide(rule="store app", owner="S-1-5-21-1-2-3-1001"),
        wide(rule="scoped", remoteAddresses=["192.168.50.9"]),
        wide(rule=None, name=None, profiles=["Any"]),
    ]
    hits = {h["meta"]["rule"]: h for h in kinds(analyse(snap), "inbound-rule")}
    assert set(hits) == {"ping", "store app", "scoped", "an unnamed rule"}
    assert hits["ping"]["severity"] == "info" and "can ping this PC" in hits["ping"]["detail"]
    assert hits["store app"]["severity"] == "info" and hits["store app"]["meta"]["scoped"] is True
    assert hits["scoped"]["severity"] == "info" and hits["scoped"]["meta"]["remoteScope"] == "only from 192.168.50.9"
    assert hits["an unnamed rule"]["severity"] == "warning" and hits["an unnamed rule"]["meta"]["scoped"] is False


def test_rules_for_one_app_each_share_one_note(analyse, snap):
    def rule(n, **fields):
        return dict({"rule": f"App {n:02d}", "name": f"{{id-{n}}}", "profiles": ["Public"], "protocol": "Any",
                     "package": f"S-1-15-2-{n}"}, **fields)

    snap["firewallWideAllows"] = [rule(n) for n in range(1, 11)] + [
        {"rule": "for everybody", "name": "open", "profiles": ["Public"], "protocol": "Any"},
        {"rule": "ping", "name": "ping", "profiles": ["Public"], "protocol": "ICMPv4"}]
    told = kinds(analyse(snap), "inbound-rule")
    assert sorted(e["severity"] for e in told) == ["info", "info", "warning"]
    [apps] = [e for e in told if e["meta"].get("rules")]
    assert apps["severity"] == "info" and apps["meta"]["scoped"] is True
    assert apps["title"] == "10 firewall rules let one app each be reached without a request"
    assert "App 01, App 02" in apps["detail"] and "and 2 more" in apps["detail"] and "App 09" not in apps["detail"]
    assert apps["meta"]["names"] == [f"{{id-{n}}}" for n in range(1, 11)]
    row = redact.finding(apps, redact.Redactor({}))
    assert row["rules"] == 10 and "App 0" not in str(row) and "id-1" not in str(row)
    snap["firewallWideAllows"][0]["rule"] = "Another app"               # not the same ones any more: a new note
    assert apps["key"] != next(e["key"] for e in kinds(analyse(snap), "inbound-rule") if e["meta"].get("rules"))
    assert "not being applied" not in apps["detail"]
    snap["firewall"] = [dict(p, enabled=True, allowRules=False) for p in snap["firewall"]]
    [apps] = [e for e in kinds(analyse(snap), "inbound-rule") if e["meta"].get("rules")]
    assert "not being applied now, because the firewall is set to block all" in apps["detail"]
    snap["firewallWideAllows"] = [rule(1)]
    [alone] = kinds(analyse(snap), "inbound-rule")
    assert alone["title"] == 'Inbound allowed without a request by "App 01"' and "rules" not in alone["meta"]


def test_firewall_switched_off_is_a_warning(analyse, snap):
    snap["firewall"].append({"profile": "Private", "enabled": False})
    hits = kinds(analyse(snap), "firewall")
    assert [h["title"] for h in hits] == ["Firewall OFF for Private profile"] and hits[0]["severity"] == "warning"


def test_clean_text_makes_outside_strings_safe():
    assert threat.clean_text(None) == "" and threat.clean_text(0) == "0"
    assert threat.clean_text("a\x00b\u202ec\u200bd\r\n  e") == "abcd e"
    assert threat.clean_text("x" * 100, 10) == "x" * 9 + "…"


def test_a_listener_counts_at_its_own_address_only():
    def taken(where, local, state="Listen", port=50123):
        snap = {"tcp": [{"state": state, "local": where, "lport": 50123, "pid": 7}]}
        return threat.Listeners(snap).take({"local": local, "lport": port, "pid": 8}, 49152)

    assert taken(LAN_IP, LAN_IP) and taken("::", LAN_IP) and taken("::", "2001:db8::5")
    assert taken("0.0.0.0", LAN_IP) and taken("::ffff:0.0.0.0", LAN_IP) and taken(None, LAN_IP)
    assert not taken("127.0.0.1", LAN_IP) and not taken("192.168.50.99", LAN_IP)
    assert not taken("0.0.0.0", "2001:db8::5")
    assert not taken("0.0.0.0", LAN_IP, state="Bound") and not taken("0.0.0.0", LAN_IP, port=50124)
    assert not taken("0.0.0.0", LAN_IP, port=None)


def test_who_listened_a_moment_ago_still_counts_for_a_temporary_port_only_with_the_same_program():
    earlier = {("0.0.0.0", 50123): (0.0, 7), ("0.0.0.0", 8080): (0.0, 7), ("0.0.0.0", 50124): (0.0, None)}

    def taken(port, pid):
        return threat.Listeners({}, earlier).take({"local": LAN_IP, "lport": port, "pid": pid}, 49152)

    assert taken(50123, 7) and not taken(50123, 8)          # 8 is a browser that was given the number next
    assert taken(8080, 7) and taken(8080, 8)                # Windows gives this one to nobody
    assert taken(50123, None) and taken(50124, 8)           # not known: rather one alert too many
