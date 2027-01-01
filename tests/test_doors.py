"""New firewall rules, and those that let much in (threat._doors, novelty.new_doors)."""
import json

import pytest

from ztmon import core, novelty, redact, threat
from ztmon.threat import Detector

DAY = 86400.0
DOWNLOADS, INSTALLED, GAMES = "C:\\Users\\sam\\Downloads\\", "C:\\Program Files\\", "D:\\Games\\"
SYSTEM = "C:\\Windows\\System32\\"
SVCHOST = SYSTEM + "svchost.exe"


def rule(name="Helper", program="", profiles=("Private",), **more):
    return {"rule": name, "name": f"{{{name}}}", "program": program, "profiles": list(profiles), "protocol": "TCP",
            "service": "Any", "remoteAddresses": ["Any"], "owned": False, **more}


def port(lo, hi=None, **more):
    return rule(lo=lo, hi=hi or lo, **more)


class Pc:
    def __init__(self, monkeypatch, snap):
        self.now, self.snap = 1_800_000_000.0, snap
        monkeypatch.setattr(novelty.time, "time", lambda: self.now)
        snap["firewallRulesScanned"], snap["ztInterfaces"] = True, []
        self.detector = Detector(notify=False)

    def look(self, programs=(), ports=(), after=1800.0, **more):
        self.now += after
        self.snap.update({"firewallAllowPrograms": list(programs), "firewallAllowPorts": list(ports), **more})
        return [e for e in self.detector.analyse(self.snap)
                if e["key"].startswith(("fwrule:new", "fwrule:there", "rule:"))]


@pytest.fixture
def pc(monkeypatch, snap):
    return Pc(monkeypatch, snap)


def told(events):
    return [(e["severity"], e["title"]) for e in events]


def test_a_rule_that_was_not_there_is_told_for_a_day(pc):
    assert pc.look([rule("Chat", INSTALLED + "Chat\\chat.exe")]) == []
    rows = [rule("Chat", INSTALLED + "Chat\\chat.exe"), rule("Helper", DOWNLOADS + "update.exe"),
            rule("Helper", DOWNLOADS + "update.exe", protocol="UDP")]
    (event,) = pc.look(rows)
    assert event["severity"] == "warning" and event["new"] is True
    assert event["title"] == ("A firewall rule now lets others reach update (in a folder where any program can put "
                              "files)")
    assert 'The rule "Helper" is new, was switched on, or' in event["detail"] and "from any address" in event["detail"]
    assert event["meta"]["name"] == "{Helper}"                      # the button on the card switches off this one
    assert "sam" not in json.dumps(event)
    (event,) = pc.look(rows, after=DAY - 3600)
    assert "new" not in event
    assert pc.look(rows, after=3600) == [] and pc.look(rows, after=30 * DAY) == []


def test_the_same_after_a_restart(pc):
    pc.look()
    assert len(pc.look([rule("Helper", DOWNLOADS + "update.exe")])) == 1
    pc.detector = Detector(notify=False)
    assert len(pc.look([rule("Helper", DOWNLOADS + "update.exe")])) == 1        # still within its day
    pc.detector = Detector(notify=False)
    assert pc.look([rule("Helper", DOWNLOADS + "update.exe")], after=DAY) == []


@pytest.mark.parametrize("row, severity, words", [
    (rule(program=INSTALLED + "Chat\\chat.exe"), "info", "reach chat"),
    (rule(program=GAMES + "game.exe"), "warning", "game (outside the Program Files folder)"),
    (port(3389, program=SVCHOST, service="TermService"), "warning", "RDP (port 3389)"),
    (port(445, program="System"), "warning", "SMB / file sharing (port 445)"),
    (port(5900, 5910), "warning", "VNC (the ports 5900 to 5910)"),
    (port(8080), "warning", "any program at port 8080"),
    (port(1024, 65000), "warning", "any program at the ports 1024 to 65000, RDP among them"),
    (port(2, 65535), "warning", "any program at the ports 2 to 65535, RDP among them"),
    (port(2, 65535, profiles=["Private"], program=SVCHOST), "warning", "svchost at the ports 2 to 65535, RDP"),
    (port(3000, 4001, program=SYSTEM + "demo.exe"), "warning", "demo at the ports 3000 to 4001, RDP among them"),
    (port(3000, 3100, program=SYSTEM + "demo.exe"), "info", "demo at the ports 3000 to 3100"),
    (rule(program=SVCHOST), "warning", "svchost at any port"),
    (rule(program="System"), "warning", "System at any port"),
    (rule(program=SVCHOST, service="Demo"), "info", "the Windows service Demo (any port)"),
    (rule(program=SVCHOST, service="TermService"), "warning", "the Windows service TermService (any port)"),
    (rule(program=SVCHOST, service="LanmanServer"), "warning", "the Windows service LanmanServer (any port)"),
    (rule(program=SYSTEM + "demo.exe"), "info", "demo at any port"),
    (rule(program=SYSTEM + "WindowsPowerShell\\v1.0\\powershell.exe"), "warning", "powershell at any port"),
    (port(4444, program=SYSTEM + "rundll32.exe"), "warning", "rundll32 at port 4444"),
    (rule(program=SVCHOST, service="Demo", keyword="RPC"), "warning", "Demo at the ports that Windows calls RPC"),
    (rule(program=SVCHOST, keyword="Teredo"), "info", "svchost at the ports that Windows calls Teredo"),
    (rule(keyword="Teredo"), "warning", "any program at the ports that Windows calls Teredo"),
    (rule(program="C:\\Windows\\..\\Users\\Public\\tool.exe"), "warning", "tool (in a folder where any"),
    (port(8080, program=SVCHOST, service="Demo"), "info", "the Windows service Demo (port 8080)"),
    (port(5000, program=SVCHOST), "info", "svchost at port 5000"),
    (port(5000, program=DOWNLOADS + "a.exe"), "warning", "a (in a folder where any program can put files)"),
    (port(0, 65535), "warning", "any program at any port")])
def test_how_serious_a_new_rule_is(pc, row, severity, words):
    pc.look()
    (event,) = (pc.look(firewallAllowOther=[row]) if "keyword" in row else pc.look(ports=[row]) if "lo" in row
                else pc.look([row]))
    assert event["severity"] == severity and words in event["title"] and "on home and work networks" in event["detail"]


def test_what_is_told_elsewhere_or_is_made_by_windows_itself_is_left_out(pc):
    pc.look()
    everything = port(0, 65535, profiles=["Public"])
    assert pc.look(firewallWideAllows=[everything], ports=[everything, port(8080, owned=True), port(None), rule(),
                          port(3389, owned=True, forApp=True), port(445, owned=True, forApp=None)]) == []


@pytest.mark.parametrize("lo", [0, 1])
def test_a_rule_for_everything_that_is_not_told_elsewhere_is_told_here(pc, lo):
    # Windows' way to write it is "Any", and that one is told by _wide_rules. "1-65535" lets in as much.
    pc.look()
    (event,) = pc.look(ports=[port(lo, 65535, profiles=["Any"])])
    assert event["severity"] == "warning" and "any program at any port" in event["title"]
    assert "also on public networks" in event["detail"]


def test_a_port_for_remote_control_counts_whichever_program_the_rule_names(pc):
    server = INSTALLED + "Example\\server.exe"
    assert pc.look(ports=[port(8080, program=server)]) == []
    (event,) = pc.look(ports=[port(8080, program=server), port(3389, program=server)])
    assert event["severity"] == "warning" and event["title"].endswith("reach server at port 3389: RDP")
    assert event["meta"]["opens"] == "program" and event["meta"]["port"] == 3389


def test_from_work_networks_to_home_networks_is_wider(pc):
    work, both = port(3389, profiles=["Domain"]), port(3389, profiles=["Domain", "Private"])
    (event,) = pc.look(ports=[work])
    assert "RDP (port 3389) on work networks (a domain) only" in event["detail"]
    (event,) = [e for e in pc.look(ports=[both]) if e["key"].startswith("fwrule:new")]
    assert "on home and work networks" in event["detail"]
    pc.now += DAY
    assert not [e for e in pc.look(ports=[work]) if e["key"].startswith("fwrule:new")]


def test_a_rule_for_work_and_one_for_home_are_one_opening(pc):
    pc.look()
    (event,) = pc.look(ports=[port(5900, profiles=["Domain"]), port(5900, profiles=["Private"])])
    assert event["meta"]["profiles"] == ["Domain", "Private"]


def test_a_rule_for_the_programs_of_an_account_is_not_one_for_an_app(pc):
    # Both have an owner. An app from the store can take no port that its rule does not name, and is one program.
    pc.look()
    (event,) = pc.look(ports=[port(3389, owned=True, forApp=False)])
    assert event["severity"] == "warning" and "RDP (port 3389)" in event["title"]
    (event,) = [e for e in pc.look(ports=[port(0, 65535, owned=True, forApp=False)]) if "everything" in str(e["meta"])]
    assert event["severity"] == "warning" and "any one of that account can take connections" in event["detail"]


def test_a_rule_that_is_made_wider_is_new_and_one_made_narrower_is_not(pc):
    program = DOWNLOADS + "update.exe"
    some, home = rule(program=program, remoteAddresses=["203.0.113.9"]), rule(program=program)
    public = rule(program=program, profiles=["Any"])
    assert pc.look([some]) == []                                    # only for one address: nothing at the first look
    (event,) = pc.look([home])
    assert "on home and work networks" in event["detail"]
    assert len(pc.look([public])) == 1 and "also on public networks" in pc.look([public])[0]["detail"]
    pc.now += DAY
    assert pc.look([home]) == [] and pc.look([some]) == []


@pytest.mark.parametrize("some", [["LocalSubnet"], ["Intranet"], ["Internet"], ["LocalSubnet", "10.0.0.0/8"]])
def test_a_rule_for_the_network_around_that_is_made_one_for_everybody_is_new(pc, some):
    program = DOWNLOADS + "update.exe"
    here, everybody = rule(program=program, remoteAddresses=some), rule("Second", program)
    assert [e["key"] for e in pc.look([here])] == ["fwrule:there"]

    def new(rows):
        return [e for e in pc.look(rows) if e["key"].startswith("fwrule:new")]
    (event,) = new([here, everybody])                               # a second rule beside the first
    assert event["meta"]["name"] == "{Second}" and "from any address" in event["detail"]
    assert len(new([everybody])) == 1                               # or the first one changed
    pc.now += DAY
    assert new([here]) == [] and new([here]) == []                  # made narrower again


@pytest.mark.parametrize("over", ["TCP", "TCP and UDP"])
def test_a_rule_for_the_network_around_that_an_earlier_version_knew_is_no_news(pc, over):
    # Until then it was written down like a rule for everybody, and one for work networks together with it.
    here = port(445, program="System", remoteAddresses=["LocalSubnet"])
    work = port(445, program="System", profiles=["Domain"])
    both = [port(445, program="System")]
    pc.look(ports=both, firewallUdpAllowPorts=both if "UDP" in over else [])
    pc.detector = Detector(notify=False)
    after = pc.look(ports=[here, work], firewallUdpAllowPorts=[here, work] if "UDP" in over else [])
    assert [e["key"] for e in after] == ["fwrule:there"]


def test_a_rule_for_a_large_range_is_as_open_as_one_for_anybody_and_was_known_before(pc, monkeypatch):
    program = DOWNLOADS + "update.exe"
    large = rule(program=program, remoteAddresses=["45.0.0.0/8"])
    with monkeypatch.context() as as_before:                        # as 2.3.0 counted
        as_before.setattr(threat, "_STRANGERS", {4: 1 << 30, 6: 1 << 125})
        assert pc.look([large]) == []
    events = pc.look([large])
    assert [e["key"] for e in events] == ["fwrule:there"] and events[0]["severity"] == "warning"     # and not as new


def test_a_rule_for_other_addresses_is_told_and_what_it_says_is_true(pc):
    program = DOWNLOADS + "update.exe"
    some, other = (rule(program=program, remoteAddresses=[a]) for a in ("203.0.113.9", "198.51.100.7"))
    assert pc.look([some]) == []
    (event,) = pc.look([other])                                     # the rule is the same, and lets somebody else in
    assert "only from 198.51.100.7" in event["detail"]
    assert "is new, was switched on, or lets in more than before" in event["detail"]


def test_that_zerotier_comes_up_makes_no_rule_new(pc):
    # What a rule lets in changes with that, and the rule does not.
    row = port(3389, remoteAddresses=["10.10.10.0/24"])
    assert pc.look(ports=[row]) == []                               # nobody is there whom it lets in
    up = [{"name": "ZT", "ifIndex": 77, "nwid": "1234567890abcdef", "ips": ["10.10.10.201"],
           "nets": ["10.10.10.201/24"], "profile": "Private"}]
    (event,) = pc.look(ports=[row], ztInterfaces=up)
    assert event["key"] == "fwrule:there" and event["severity"] == "warning"
    assert [e["key"] for e in pc.look(ports=[port(3389, remoteAddresses=["10.10.10.0/25"])])] == [
        "fwrule:new:" + next(iter(threat._what_rules_let_in(pc.snap, threat.CONTROL_PORTS)))]


def test_tcp_and_udp_are_two_ways_in(pc):
    known, more = port(4444, protocol="UDP"), port(4444)
    assert [e["key"] for e in pc.look(firewallUdpAllowPorts=[known])] == ["fwrule:there"]
    (event,) = (e for e in pc.look(ports=[more]) if e["key"].startswith("fwrule:new"))
    assert "(TCP and UDP)" in event["detail"] and event["meta"]["protocol"] == "TCP and UDP"
    pc.now += DAY
    assert all(e["key"] == "fwrule:there" for e in pc.look(ports=[more], firewallUdpAllowPorts=[]))  # less than before
    found = {e["meta"]["port"]: e["detail"] for e in pc.look(ports=[port(5555)], firewallUdpAllowPorts=[known])
             if e["key"].startswith("fwrule:new")}
    assert set(found) == {5555, 4444} and "UDP" not in found[5555]          # 4444 was closed to UDP, and is open again


def test_a_rule_that_differs_in_the_name_of_the_file_is_another_one(pc):
    folder = "C:\\Users\\sam\\AppData\\Local\\Chat\\app-1.0.9035\\"
    known = [rule("Chat", folder + "chat.exe"), rule("Setup", DOWNLOADS + "setup1.exe")]
    pc.look(known)

    def new(path):
        return [e["severity"] for e in pc.look([*known, rule("Other", path)]) if e["key"].startswith("fwrule:new")]
    assert new(folder.replace("1.0.9035", "9.9.9") + "chat.exe") == []          # a new version in a folder of its own
    assert new(DOWNLOADS + "setup2.exe") == ["warning"] and new(DOWNLOADS + "setupbad0.exe") == ["warning"]
    assert new(folder.replace("Chat", "Chat2b") + "chat.exe") == ["warning"]


def test_a_new_rule_for_one_address_says_so(pc):
    pc.look()
    (event,) = pc.look([rule(program=DOWNLOADS + "update.exe", remoteAddresses=["203.0.113.9"])])
    assert event["severity"] == "warning" and "only from 203.0.113.9" in event["detail"]


def test_where_there_is_no_room_for_all_the_remote_desktop_is_named(pc):
    many = [port(8000 + n) for n in range(40)]
    (event,) = pc.look(ports=[*many, port(3389), port(0, 65535)])
    assert "any program at any port" in event["detail"] and "RDP (port 3389)" in event["detail"]
    assert "and 30 more" in event["detail"]
    more = [port(9000 + n) for n in range(40)]
    found = pc.look(ports=[*many, *more, port(3389), port(445), port(0, 65535)])
    assert "SMB / file sharing (port 445)" in found[0]["title"]
    assert [e["title"] for e in found if e["title"].startswith("33 more")]


def test_a_new_version_of_a_program_is_not_a_new_opening(pc):
    def chat(version):
        return rule("Chat", f"C:\\Users\\sam\\AppData\\Local\\Chat\\app-{version}\\chat.exe")
    pc.look([chat("1.0.9001")])
    assert [e["key"] for e in pc.look([chat("1.0.9002")])] == ["fwrule:there"]


def test_what_was_there_at_the_first_look_is_told_once_together(pc):
    rows = [rule("Game", GAMES + "game.exe"), rule("Chat", DOWNLOADS + "chat.exe"),
            rule("Chat", INSTALLED + "x\\x.exe")]
    (event,) = pc.look(rows, [port(3389)])
    assert event["severity"] == "warning" and event["title"] == "3 openings in the firewall deserve a look"
    assert "RDP (port 3389)" in event["detail"] and "x.exe" not in event["detail"] and "sam" not in json.dumps(event)
    assert event["meta"]["ruleCount"] == 3
    assert told(pc.look(rows, [port(3389)], after=DAY)) == [("info", "3 openings in the firewall deserve a look")]
    assert "new" not in pc.look(rows, [port(3389)], after=30 * DAY)[0]
    (event,) = pc.look(rows[:1])
    assert event["title"] == "One opening in the firewall deserves a look"


def test_after_an_update_the_first_look_is_no_news(pc):
    pc.look()
    kept = json.loads((core.DATA / "baseline.json").read_text(encoding="utf-8"))
    del kept["doors"]                                               # as 2.1.0 and older wrote it
    (core.DATA / "baseline.json").write_text(json.dumps(kept), encoding="utf-8")
    pc.detector = Detector(notify=False)
    assert [e["key"] for e in pc.look([rule(program=DOWNLOADS + "update.exe")])] == ["fwrule:there"]


def test_when_the_rules_were_not_read_nothing_is_learned(pc):
    assert pc.look(firewallRulesScanned=False) == [] and pc.detector.baseline.doors is None
    rows = [rule(program=DOWNLOADS + "update.exe")]
    assert [e["key"] for e in pc.look(rows, firewallRulesScanned=True)] == ["fwrule:there"]
    assert pc.look(rows, firewallRulesScanned=False) == []
    assert [e["key"] for e in pc.look(rows, firewallRulesScanned=True)] == ["fwrule:there"]


@pytest.mark.parametrize("part, changed", [
    ("App", {"firewallAllowPrograms": [], "firewallAllowPorts": []}), ("Service", {"service": None}),
    ("Address", {"remoteAddresses": ["Any"]})])
def test_rules_that_were_read_in_part_are_no_news(pc, monkeypatch, part, changed):
    clock = [5000.0]
    monkeypatch.setattr(threat.time, "monotonic", lambda: clock[0])
    rows = [port(3389, program=SVCHOST, service="TermService"),
            port(445, program="System", remoteAddresses=["192.168.50.7"])]
    new = rule("Helper", DOWNLOADS + "update.exe")
    failed = {"errors": {f"firewall{part}Filters": "it did not answer"}, "programs": [new]}
    half = {"ports": [{**row, **changed} for row in rows], **failed} if part != "App" else {**failed, "programs": []}

    def keys(events):
        return [e["key"].rsplit(":", 1)[0] for e in events]
    assert pc.look(**half) == [] and pc.detector.baseline.doors is None         # at the first look
    assert keys(pc.look(ports=rows, errors={})) == ["fwrule"]                   # so these were there before
    assert keys(pc.look([new], rows, errors={})) == ["fwrule:new", "fwrule"]
    clock[0] += 1800
    assert keys(pc.look(**half)) == ["fwrule:new", "fwrule"]                    # the card stays, and no other comes
    assert keys(pc.look([new], rows, errors={})) == ["fwrule:new", "fwrule"]
    clock[0] += 1800
    pc.look(**half)
    clock[0] += Detector.IN_PART_SECONDS
    late = [e for e in pc.look(**half) if e["key"].startswith("fwrule:new")]
    assert len(late) == (1 if part == "App" else 2)         # not for ever: then what is there is judged, with a word
    assert sum("did not give all details" in e["detail"] for e in late) == (0 if part == "App" else 2)


def test_a_rule_for_a_program_is_told_also_when_the_services_were_not_read(pc):
    rows = [port(3389, program=SVCHOST, service="TermService")]
    pc.look(ports=rows, errors={})
    found = pc.look([rule("Helper", DOWNLOADS + "update.exe", service=None)], [{**rows[0], "service": None}],
                    errors={"firewallServiceFilters": "it did not answer"})
    (event,) = [e for e in found if e["key"].startswith("fwrule:new")]
    assert event["severity"] == "warning" and "reach update" in event["title"]
    pc.detector = Detector(notify=False)                            # nor after a restart
    found = pc.look([rule("Other", DOWNLOADS + "other.exe", service=None)], [{**rows[0], "service": None}],
                    errors={"firewallServiceFilters": "it did not answer"})
    assert ["reach other" in e["title"] for e in found if e["key"].startswith("fwrule:new")] == [True]


def test_what_the_carried_rules_lack_is_carried_with_them(monkeypatch, snap):
    rows, lacks = [port(3389, program=SVCHOST, service=None)], {"firewallServiceFilters": "it did not answer"}
    half = {**snap, "auditPass": True, "firewallRulesScanned": True, "firewallAllowPorts": rows, "errors": lacks}
    none = {**snap, "auditPass": True, "firewallRulesScanned": False, "errors": {"firewallPortFilters": "timed out"}}
    plain, whole = {**none, "auditPass": False, "errors": {}}, {**half, "errors": {}}
    passes = iter([half, plain, none, plain, whole, plain])
    monkeypatch.setattr(core, "run_collector", lambda **kwargs: json.loads(json.dumps(next(passes))))
    poller, said = core.Poller(firewall_rules_seconds=3600), []
    for _ in range(6):
        poller._pass()
        now = poller.snapshot
        assert now["firewallAllowPorts"] == rows and now["firewallRulesScanned"] is True
        said.append("firewallServiceFilters" in now["errors"])
    assert said == [True] * 4 + [False] * 2


def test_what_a_reading_in_part_lacks_was_not_closed(pc):
    rows = [port(3389, program=SVCHOST, service="TermService"), rule(program=DOWNLOADS + "a.exe")]
    pc.look(ports=rows[:1], programs=rows[1:], errors={})
    for part, left in (("Service", rows[1:]), ("App", []), ("Address", rows[1:])):
        pc.detector = Detector(notify=False)                        # it has no whole reading to go by
        pc.look(left, errors={f"firewall{part}Filters": "it did not answer"})
    pc.look(errors={"firewallPolicyStore": "it did not answer"})
    assert [e["key"] for e in pc.look(ports=rows[:1], programs=rows[1:], errors={})] == ["fwrule:there"]


@pytest.mark.parametrize("later", [False, True])
def test_an_opening_that_was_closed_and_is_there_again_is_news(pc, later):
    rows = [port(3389)]
    pc.look(ports=[] if later else rows)
    pc.look(ports=rows)
    assert pc.look(after=2 * DAY) == []                             # switched off, as the card says one can
    pc.detector = Detector(notify=False)
    (event,) = pc.look(ports=rows, after=2 * DAY)
    assert event["key"].startswith("fwrule:new") and event["severity"] == "warning" and event["new"] is True
    assert pc.look(ports=rows, after=DAY) == []


def test_a_rule_that_is_made_narrower_and_wide_again_is_news(pc):
    wide, narrow = port(3389), port(3389, remoteAddresses=["203.0.113.9"])
    pc.look(ports=[wide])
    assert pc.look(ports=[narrow]) == []
    (event,) = pc.look(ports=[wide], after=2 * DAY)
    assert event["key"].startswith("fwrule:new") and "from any address" in event["detail"]


def test_a_new_rule_that_is_made_narrower_stays_news_for_its_day(pc):
    program = DOWNLOADS + "update.exe"
    wide, narrow = rule(program=program, profiles=["Any"]), rule(program=program, remoteAddresses=["203.0.113.9"])
    pc.look()
    assert len(pc.look([wide])) == 1
    (event,) = pc.look([narrow])
    assert event["severity"] == "warning" and "only from 203.0.113.9" in event["detail"]
    assert len(pc.look([narrow], after=DAY - 7200)) == 1 and pc.look([narrow], after=7200) == []


def test_a_rule_that_is_put_back_as_it_was_is_no_news(pc):
    program = DOWNLOADS + "update.exe"
    wide, narrow = rule(program=program, profiles=["Any"]), rule(program=program)
    pc.look()
    pc.look([narrow])
    pc.look([narrow], after=3 * DAY)
    assert len(pc.look([wide])) == 1
    assert pc.look([narrow]) == []


def test_a_rule_that_came_while_the_clock_was_ahead_is_told_once(pc):
    rows = [rule(program=DOWNLOADS + "update.exe")]
    pc.look()
    assert pc.look(rows)[0]["new"] is True
    pc.now -= 400 * DAY
    (event,) = pc.look(rows)
    assert "new" not in event
    assert pc.look(rows, after=DAY) == [] and pc.look(rows, after=400 * DAY) == []


def test_what_came_last_has_a_card_of_its_own(pc):
    pc.look()
    rows = [rule(program=f"{DOWNLOADS}{chr(97 + n)}.exe") for n in range(12)]
    assert len(pc.look(rows)) == Detector.DOORS_SHOWN + 1
    found = pc.look([*rows, rule(program=DOWNLOADS + "z.exe")])
    assert "reach z " in found[0]["title"] and found[0]["new"] is True
    (rest,) = [e for e in found if e["key"] == "fwrule:new:more"]
    assert rest["title"].startswith("5 more") and "new" not in rest
    crowd = [rule(program=f"{DOWNLOADS}x{chr(97 + n)}.exe") for n in range(20)]
    (rest,) = [e for e in pc.look([*rows, *crowd]) if e["key"] == "fwrule:new:more"]
    assert rest["new"] is True                                      # some of those have no card


def test_when_what_is_known_cannot_be_read_nothing_is_called_new(pc, monkeypatch):
    pc.look()
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
    pc.detector = Detector(notify=False)
    assert pc.look([rule(program=DOWNLOADS + "update.exe")]) == []


def test_many_at_once_share_a_card_and_the_serious_ones_come_first(pc):
    pc.look()
    rows = [rule(f"Part {n}", f"{INSTALLED}Suite\\{chr(97 + n)}.exe") for n in range(20)]
    found = pc.look([*rows, rule(program=DOWNLOADS + "z.exe")])
    assert len(found) == Detector.DOORS_SHOWN + 1
    assert found[0]["title"].startswith("A firewall rule now lets others reach z ")
    assert told(found)[-1] == ("info", "13 more firewall rules now let others reach something on this PC")
    bad = [rule(program=f"{DOWNLOADS}{chr(97 + n)}.exe") for n in range(20)]
    assert told(pc.look([*rows, *bad]))[-1][0] == "warning"


@pytest.mark.parametrize("idle", [
    {"firewallOwners": [{"name": "Example Security", "state": "on"}]},
    {"firewall": [{"profile": p, "enabled": True, "inbound": "Block", "effectiveInbound": "BlockInbound",
                   "allowRules": False} for p in ("Domain", "Private", "Public")]}])
def test_a_rule_that_is_not_applied_is_a_note_until_it_is(pc, idle):
    before = {key: pc.snap.get(key) for key in idle}
    first = [rule("Game", GAMES + "game.exe")]
    assert told(pc.look(first, **idle)) == [("info", "One opening in the firewall deserves a look")]
    rows = [*first, rule(program=DOWNLOADS + "update.exe")]
    found = pc.look(rows, **idle)
    assert {e["severity"] for e in found} == {"info"} and len(found) == 2
    assert all("not being applied now" in e["detail"] for e in found)
    found = pc.look(rows, **before)
    assert {e["severity"] for e in found} == {"warning"} and all(e["new"] for e in found) and len(found) == 2


def test_a_rule_that_came_while_none_was_applied_is_told_when_it_is(pc):
    other = {"firewallOwners": [{"name": "Example Security", "state": "on"}], "firewallOwnersRead": True}
    gone = {"firewallOwners": [], "firewallOwnersRead": True}
    rows = [rule(program=DOWNLOADS + "update.exe")]
    assert pc.look(**other) == []
    assert told(pc.look(rows, **other))[0][0] == "info"
    assert pc.look(rows, after=3 * DAY, **other) == []              # its day as a note is over
    assert pc.look(rows, firewallOwners=[], firewallOwnersRead=False) == []             # that says nothing
    pc.detector = Detector(notify=False)
    (event,) = pc.look(rows, **gone)
    assert event["severity"] == "warning" and event["new"] is True and "not being applied" not in event["detail"]
    assert len(pc.look(rows, after=DAY - 3600)) == 1 and pc.look(rows, after=3600) == []
    assert pc.look(rows, **other) == [] and pc.look(rows, **gone) == []         # and that was all
    # made narrower meanwhile, it is still one that nobody was warned of
    wide, narrow = rule(program=GAMES + "a.exe", profiles=["Any"]), rule(program=GAMES + "a.exe")
    pc.look([wide], **other)
    assert pc.look([narrow], after=3 * DAY, **other) == []
    assert told(pc.look([narrow], **gone))[0][0] == "warning"


def test_the_ai_gets_what_is_opened_and_no_names_of_rules(pc, snap):
    pc.look([rule("Sam's game", GAMES + "game.exe")])
    found = pc.look([rule("Sam's game", GAMES + "game.exe"), rule("Sam's helper", DOWNLOADS + "update.exe")],
                    [port(3389)])
    red = redact.Redactor(snap)
    rows = {e["key"].split(":")[1] + str(e["meta"].get("port") or ""): redact._finding(e, red) for e in found}
    assert rows["new"]["new_or_lets_in_more_than_before"] is True and rows["new"]["lets_others_reach"] == "program"
    assert rows["new"]["process"] == "update" and rows["new"]["program_in_a_folder_open_to_all"] is True
    assert rows["new3389"]["lets_others_reach"] == "remote control" and rows["new3389"]["port"] == 3389
    assert rows["there"]["rules"] == 1 and "Sam" not in json.dumps(rows)


@pytest.mark.parametrize("junk", [{"doors": 7}, {"doors": {"a": 1, "b": [1], "c": [True, 2], "d": ["x", 1]}}])
def test_junk_in_what_was_kept(pc, junk):
    pc.look()
    kept = json.loads((core.DATA / "baseline.json").read_text(encoding="utf-8"))
    (core.DATA / "baseline.json").write_text(json.dumps({**kept, **junk}), encoding="utf-8")
    pc.detector = Detector(notify=False)
    assert not [e for e in pc.look([rule(program=DOWNLOADS + "update.exe")]) if e["key"].startswith("rule:")]


def test_the_list_does_not_grow_without_end(monkeypatch):
    base, now = novelty.Baseline(), [1_800_000_000.0]
    monkeypatch.setattr(novelty.time, "time", lambda: now[0])
    base.new_doors({"stays": []})
    for n in range(5):
        now[0] += 60
        base.new_doors({"stays": [], **{f"{n}-{k}": [] for k in range(900)}})
    assert len(base.doors) == novelty.MAX_DOORS and "stays" in base.doors and "4-0" in base.doors
    now[0] += novelty.FORGET_SECONDS + 1
    base.new_doors({"stays": []})
    assert list(base.doors) == ["stays"]


