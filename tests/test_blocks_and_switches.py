"""When a block or a switched rule stops being what it was: a filter Windows dropped, an address that became the
router or was trusted, a PC that ignores its own rules, a rule that was changed while it was off.

The switching script runs for real, with commands that stand in for Windows' firewall: no rule on this PC is
read or changed.
"""
import json
import os

import pytest
from test_firewall import rule
from test_fwcheck import healthy  # noqa: F401 - a fixture
from test_fwcheck_windows import _PROFILE_FAKES, COLLECTOR, between, run

import sentinel_app as app
from conftest import PEER
from ztmon import block, core, fwcheck, respond, wfp
from ztmon import firewall as fw

windows_only = pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
ROUTER, STRANGER = "192.168.50.1", "203.0.113.45"
REAL_SWITCH, REAL_LIMITS = fw._switch_rule, fw._read_limits


# ------------------------------------------------------- the switching script itself
FILTERS = {
    "Port": {"Protocol": "TCP", "LocalPort": ["5000", "80"], "RemotePort": "Any", "IcmpType": "Any",
             "DynamicTarget": "Any"},
    "Application": {"Program": r"C:\Demo\demo.exe", "Package": None},
    "Address": {"LocalAddress": "Any", "RemoteAddress": "192.0.2.0/24"},
    "Service": {"Service": "Any"},
    "InterfaceType": {"InterfaceType": "Any"},
    "Interface": {"InterfaceAlias": "Any"},
    "Security": {"Authentication": "NotRequired", "Encryption": "NotRequired", "OverrideBlockRules": False,
                 "LocalUser": "Any", "RemoteUser": "Any", "RemoteMachine": "Any"},
}
STAND_IN = r"""
$script:world = ConvertFrom-Json $env:ZTS_WORLD
function Get-NetFirewallRule { [CmdletBinding()] param($PolicyStore, $Name) $script:world.rule }
function Set-NetFirewallRule { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject, $Enabled)
  process { [Console]::Error.WriteLine("SWITCHED $Enabled") } }
foreach ($kind in 'Port', 'Application', 'Address', 'Service', 'InterfaceType', 'Interface', 'Security') {
  Set-Item "function:Get-NetFirewall${kind}Filter" ([ScriptBlock]::Create(@"
    [CmdletBinding()] param([Parameter(ValueFromPipeline)]`$InputObject)
    process { if ('$kind' -eq `$script:world.broken) { throw 'Zugriff verweigert' }
              `$script:world.filters.'$kind' }
"@))
}
"""


class World:
    """One rule, kept in memory, behind the real script."""

    def __init__(self, monkeypatch):
        self.rule = {"Name": "Demo-In", "Direction": "Inbound", "Action": "Allow", "Enabled": "True",
                     "Profile": "Public", "EdgeTraversalPolicy": "Block"}
        self.filters, self.broken, self.switched = json.loads(json.dumps(FILTERS)), "", []
        monkeypatch.setattr(fw, "run_powershell", self.powershell)
        monkeypatch.setattr(fw, "_switch_rule", REAL_SWITCH)
        monkeypatch.setattr(fw, "_read_limits", REAL_LIMITS)
        monkeypatch.setattr(fw, "_read_rules", lambda names: [rule(enabled=self.rule["Enabled"] == "True")])
        monkeypatch.setattr(fw, "_look_at_programs", lambda rules: None)

    def powershell(self, script, values=None, timeout=60):
        given = json.dumps({"rule": self.rule, "filters": self.filters, "broken": self.broken})
        proc = core.run_powershell(STAND_IN + script, {**(values or {}), "ZTS_WORLD": given}, timeout=60)
        for line in proc.stderr.splitlines():
            if line.startswith("SWITCHED "):
                self.switched.append(line.split()[1])
                self.rule["Enabled"] = line.split()[1]
        return proc


@pytest.fixture
def world(monkeypatch):
    return World(monkeypatch)


@windows_only
def test_a_rule_is_switched_off_and_on_again_when_nothing_changed(world):
    fw.switch_off("Demo-In")
    assert world.switched == ["False"]
    [entry] = fw.load_record()
    assert fw._LIMITS.fullmatch(entry["limits"])
    fw.switch_on("Demo-In")
    assert world.switched == ["False", "True"] and fw.load_record() == []


@windows_only
@pytest.mark.parametrize("kind, change", [
    ("Service", {"Service": "TermService"}), ("Port", {"RemotePort": "443"}), ("Port", {"IcmpType": "8"}),
    ("Port", {"LocalPort": ["5000", "80", "3389"]}), ("Application", {"Package": "S-1-15-2-1"}),
    ("Address", {"RemoteAddress": "Any"}), ("InterfaceType", {"InterfaceType": "Wireless"}),
    ("Interface", {"InterfaceAlias": "Ethernet"}), ("Security", {"Authentication": "Required"}),
    ("Security", {"OverrideBlockRules": True}), ("Security", {"RemoteUser": "D:(A;;CC;;;WD)"}),
    ("rule", {"Profile": "Any"}), ("rule", {"EdgeTraversalPolicy": "Allow"}), ("rule", {"Owner": "S-1-5-21-1"})])
def test_a_rule_changed_in_anything_while_it_was_off_stays_off(world, kind, change):
    fw.switch_off("Demo-In")
    before = fw.load_record()
    (world.rule if kind == "rule" else world.filters[kind]).update(change)
    with pytest.raises(fw.FirewallError, match="changed since, so nothing was changed"):
        fw.switch_on("Demo-In")
    assert world.switched == ["False"] and world.rule["Enabled"] == "False"
    assert fw.load_record() == before                       # still there to be undone by hand


@windows_only
@pytest.mark.parametrize("broken", list(FILTERS))
def test_what_cannot_be_read_is_never_switched(world, broken):
    world.broken = broken
    with pytest.raises(fw.FirewallError, match="could not be read in full, so nothing was changed"):
        fw.switch_off("Demo-In")
    assert world.switched == [] and fw.load_record() == []
    world.broken = ""
    fw.switch_off("Demo-In")
    world.broken = broken
    with pytest.raises(fw.FirewallError, match="could not be read in full, so nothing was changed"):
        fw.switch_on("Demo-In")
    assert world.switched == ["False"] and len(fw.load_record()) == 1


@windows_only
@pytest.mark.parametrize("filters", [None, [FILTERS["Service"], FILTERS["Service"]], {}])
def test_no_answer_two_answers_or_half_an_answer_is_not_read(world, filters):
    world.filters["Service"] = filters
    with pytest.raises(fw.FirewallError, match="could not be read in full"):
        fw.switch_off("Demo-In")
    assert world.switched == []


@windows_only
def test_the_order_windows_lists_things_in_does_not_matter(world):
    fw.switch_off("Demo-In")
    world.filters["Port"]["LocalPort"].reverse()
    fw.switch_on("Demo-In")
    assert world.switched == ["False", "True"]


@windows_only
def test_a_rule_that_changes_between_the_look_and_the_switch_is_left_alone(world, monkeypatch):
    def look(name):
        limits = REAL_LIMITS(name)
        world.filters["Service"]["Service"] = "TermService"
        return limits
    monkeypatch.setattr(fw, "_read_limits", look)
    with pytest.raises(fw.FirewallError, match="changed since"):
        fw.switch_off("Demo-In")
    assert world.switched == [] and fw.load_record() == []


@windows_only
def test_a_rule_recorded_by_2_0_0_can_still_be_switched_on(world):
    fw.switch_off("Demo-In")
    record = json.loads(fw._record_path().read_text(encoding="utf-8"))
    del record["off"][0]["limits"]
    fw._record_path().write_text(json.dumps(record), encoding="utf-8")
    fw.switch_on("Demo-In")
    assert world.switched == ["False", "True"]


@pytest.mark.parametrize("said", ["", "ok", "limits", "limits abc", "sha256:" + "0" * 64])
def test_an_answer_that_is_no_hash_is_no_answer(monkeypatch, said):
    monkeypatch.setattr(fw, "run_powershell", lambda *a, **k: type("R", (), {
        "stdout": said, "stderr": "", "returncode": 0})())
    with pytest.raises(fw.FirewallError, match="could not be read, so nothing was changed"):
        REAL_LIMITS("Demo-In")


@pytest.mark.parametrize("problem", [fw.subprocess.TimeoutExpired("powershell", 1), OSError(2, "gone")])
def test_a_look_that_fails_changes_nothing(monkeypatch, problem):
    def broken(*args, **kwargs):
        raise problem
    monkeypatch.setattr(fw, "run_powershell", broken)
    with pytest.raises(fw.FirewallError, match="so nothing was changed"):
        REAL_LIMITS("Demo-In")


# ------------------------------------------- a PC that ignores the rules made on it
@windows_only
@pytest.mark.parametrize("said, from_active, expect", [
    ("False", True, False), ("True", True, True), ("NotConfigured", True, True), ("False", False, None),
    ("NotConfigured", False, None)])
def test_whether_rules_made_here_count_is_collected(said, from_active, expect):
    row = {"Name": "Public", "Enabled": "True", "DefaultInboundAction": "Block", "DefaultOutboundAction": "Allow",
           "AllowInboundRules": "True", "AllowLocalFirewallRules": said, "DisabledInterfaceAliases": None}
    fakes = _PROFILE_FAKES if from_active else _PROFILE_FAKES.replace(
        "return $world.profiles", "if ($PolicyStore) { throw 'no' }; return $world.profiles")
    script = (fakes + between(COLLECTOR, "function Note(", "$elevated = ")
              + between(COLLECTOR, "$firewall = NewList", "# Who filters the traffic.")
              + "ConvertTo-Json -Depth 4 -Compress -InputObject "
                "([ordered]@{ ok = $true; errors = $errors; firewall = AsArray $firewall })")
    [got] = core.normalise_snapshot(run(script, {"ZTS_WORLD": json.dumps({"profiles": [row]})}))["firewall"]
    assert got["localRules"] is expect


def test_a_block_is_not_called_working_where_a_policy_ignores_it(healthy):  # noqa: F811
    assert fwcheck.not_in_force(healthy) == ""
    healthy["firewall"][2]["localRules"] = False                # Public, the one in use
    for off in (False, True):
        said = fwcheck.not_in_force(healthy, switching_off=off)
        assert "ignore the rules made here on Public networks" in said and "no effect there" in said
    healthy["firewallActiveProfiles"] = ["Private"]
    assert fwcheck.not_in_force(healthy) == ""                  # not in use: the block counts where this PC is
    [profiles] = [i for i in fwcheck.check(healthy, [])["items"] if i["id"] == "profiles"]
    assert "ignore the rules made on this PC on Public networks" in profiles["detail"]


@pytest.mark.parametrize("value", [None, "missing"])
def test_not_knowing_whether_rules_count_is_said(healthy, value):  # noqa: F811
    healthy["firewall"][2]["localRules"] = value
    if value == "missing":
        del healthy["firewall"][2]["localRules"]
    assert "Could not tell" in fwcheck.not_in_force(healthy)
    assert fwcheck.first_layer(healthy)[0] is False


# --------------------------------- an address that became one of ours after it was blocked
@pytest.fixture
def page(sentinel, snap, monkeypatch):
    client, headers = sentinel
    snap.update(lifelines=[], lifelinesRead=True)
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    monkeypatch.setattr(app.detector, "analyse", lambda given: [])
    monkeypatch.setattr(app.detector, "notify", False)
    told = []
    app.responder._tell = lambda title, text: told.append((title, text))

    class Page:
        blocks = app.responder.blocks

        def trust(self, value, bucket="ips"):
            return client.post("/api/allowlist", json={"action": "add", "bucket": bucket, "value": value},
                               headers=headers).get_json()

        def post(self, path, **body):
            got = client.post(path, json=body, headers=headers)
            assert got.status_code == 200, got.get_json()

        def state(self):
            return client.get("/api/state", headers=headers).get_json()
    p = Page()
    p.told = told
    return p


def history():
    return [(e["title"], e["detail"]) for e in core.read_events() if e["kind"] == "response"]


def test_a_blocked_address_that_becomes_the_router_is_let_go(page, snap):
    page.blocks.held = {ROUTER: 3600, STRANGER: 3600}
    app._on_snapshot(snap)
    assert set(page.blocks.held) == {ROUTER, STRANGER} and history() == []
    snap["lifelines"] = [ROUTER]
    app._on_snapshot(snap)
    assert set(page.blocks.held) == {STRANGER}
    [row] = [e for e in core.read_events() if e["kind"] == "response"]
    assert row["severity"] == "warning" and row["title"] == f"Block on {ROUTER} lifted: check your network"
    assert "because it is this PC's router, DNS or DHCP server. It had been blocked for: not known" in row["detail"]
    assert len(page.told) == 1 and ROUTER in page.told[0][1] and "check your network" in page.told[0][0]


def blocked_by_an_answer(address):
    event = {"key": f"fail:{address}", "severity": "critical", "kind": "failed-logon", "source": address,
             "title": "9 failed sign-ins", "meta": {"count": 9}}
    app.responder.consider([event], lambda ip: "")
    case = app.responder.next_case()
    app.responder.taken(case["id"])
    app.responder.decide(case["id"], "block_hour", "", "claude", lambda ip: "", "")
    app.responder.approve(case["id"], lambda ip: "")


def test_a_blocked_machine_does_not_free_itself_by_acting_as_a_router(page, snap):
    snap.update(lifelines=["192.168.50.1"], routers=["192.168.50.1"])
    app._on_snapshot(snap)
    blocked_by_an_answer("2001:db8:50::66")
    page.told.clear()
    # it announces itself as a second router, and as the DNS server
    snap.update(lifelines=["192.168.50.1", "2001:db8:50::66"], routers=["192.168.50.1", "2001:db8:50::66"])
    for _ in range(3):
        app._on_snapshot(snap)
    assert set(page.blocks.held) == {"2001:db8:50::66"}
    warnings = [e for e in core.read_events() if e["severity"] == "warning"]
    assert len(warnings) == 1 and "9 failed sign-ins" in warnings[0]["detail"] and "stays" in warnings[0]["detail"]
    assert len(page.told) == 1 and "Check your network" in page.told[0][0]
    said = page.state()["response"]["blockProblem"]
    assert "acts as this PC's router" in said and "Unblock now" in said
    # it stops, and does it again: that is news
    snap["lifelines"] = ["192.168.50.1"]
    app._on_snapshot(snap)
    assert page.state()["response"]["blockProblem"] == ""
    snap["lifelines"] = ["192.168.50.1", "2001:db8:50::66"]
    app._on_snapshot(snap)
    assert len(page.told) == 2 and set(page.blocks.held) == {"2001:db8:50::66"}


def test_in_another_network_the_new_router_is_let_go_with_what_it_was_blocked_for(page, snap):
    """Also where an address of this PC goes with it, as one of a VPN does: the router is what a network is known by."""
    snap.update(lifelines=["192.168.50.1"], routers=["192.168.50.1"],
                netKinds=[{"ip": "10.77.7.5", "profile": "Private"}, {"ip": "192.168.50.7", "profile": "Private"}])
    app._on_snapshot(snap)
    blocked_by_an_answer("192.168.8.1")
    snap.update(lifelines=["192.168.8.1"], routers=["192.168.8.1"],
                netKinds=[{"ip": "10.77.7.5", "profile": "Private"}, {"ip": "192.168.8.7", "profile": "Public"}])
    app._on_snapshot(snap)
    assert page.blocks.held == {}
    [row] = [e for e in core.read_events() if e["severity"] == "warning"]
    assert "blocked for: 9 failed sign-ins" in row["detail"] and "hostile machine" in row["detail"]


@pytest.mark.parametrize("by", ["the owner", "the AI"])
def test_a_block_is_measured_by_the_routers_it_was_judged_by(page, snap, monkeypatch, by):
    """The network changes, and the block is made before the next look at the blocks. The machine that is blocked
    then calls itself a router beside the one that was there all the time: it does not free itself."""
    snap.update(lifelines=["192.168.50.1"], routers=["192.168.50.1"])
    app._on_snapshot(snap)
    hostile = "2001:db8:8::66"
    app.responder.consider([{"key": "x", "severity": "critical", "kind": "failed-logon", "source": hostile,
                             "title": "9 failed sign-ins", "meta": {"count": 9}}], lambda ip: "")
    case = app.responder.next_case()
    snap.update(lifelines=["192.168.8.1"], routers=["192.168.8.1"])             # the look that is judged by
    monkeypatch.setattr(app.responder, "mode", "auto" if by == "the AI" else "ask")
    monkeypatch.setattr(app.responder, "auto_problem", lambda first: "")
    page.post("/api/advisor/decision", state="asking", id=case["id"])
    page.post("/api/advisor/decision", state="decided", id=case["id"], choice="block_hour", reason="x",
              provider="claude")
    if by == "the owner":
        assert page.blocks.held == {}
        page.post("/api/respond", action="approve", id=case["id"])
    assert set(page.blocks.held) == {hostile}
    snap.update(lifelines=["192.168.8.1", hostile], routers=["192.168.8.1", hostile])
    app._on_snapshot(snap)
    assert set(page.blocks.held) == {hostile} and "acts as this PC's router" in page.state()["response"]["blockProblem"]


def test_a_block_made_before_any_router_was_known_is_lifted(page, snap):
    blocked_by_an_answer("192.168.8.1")
    snap.update(lifelines=["192.168.8.1"], routers=["192.168.8.1"])
    app._on_snapshot(snap)
    assert page.blocks.held == {}


@pytest.mark.parametrize("moved", [False, True])
def test_in_a_network_without_a_router_a_blocked_machine_does_not_free_itself_either(page, snap, moved):
    """There was no router to know the network by, and so its word alone lifted the block."""
    snap.update(lifelines=[], routers=[], netKinds=[{"ip": "169.254.7.9", "profile": "Public"}])
    app._on_snapshot(snap)
    blocked_by_an_answer("169.254.8.1")
    page.told.clear()
    snap.update(lifelines=["169.254.8.1"], routers=["169.254.8.1"])
    if moved:
        snap["netKinds"] = [{"ip": "169.254.99.9", "profile": "Public"}]
    app._on_snapshot(snap)
    assert set(page.blocks.held) == (set() if moved else {"169.254.8.1"}) and len(page.told) == 1
    if not moved:
        assert "still in the network where it had no router" in page.state()["response"]["blockProblem"]
        assert "The block stays" in history()[0][1]


def test_trust_ends_the_block_whatever_the_machine_calls_itself(page, snap):
    snap.update(lifelines=["192.168.50.1"], routers=["192.168.50.1"])
    app._on_snapshot(snap)
    blocked_by_an_answer(PEER)
    snap["lifelines"] = ["192.168.50.1", PEER]
    app._on_snapshot(snap)
    assert set(page.blocks.held) == {PEER}
    page.trust(PEER)
    assert page.blocks.held == {}


@pytest.mark.parametrize("change", [{"lifelinesRead": False}, {"stale": True}, {"lifelines": None}])
def test_not_knowing_the_router_lifts_nothing(page, snap, change):
    page.blocks.held = {STRANGER: 3600}
    snap.update(change)
    app._on_snapshot(snap)
    assert set(page.blocks.held) == {STRANGER} and page.told == []


def test_a_trusted_list_that_cannot_be_read_lifts_nothing(page, snap):
    page.blocks.held = {STRANGER: 3600}
    core.ALLOWLIST.write_text("{", encoding="utf-8")
    app._on_snapshot(snap)
    assert set(page.blocks.held) == {STRANGER}


def test_trusting_an_address_ends_its_temporary_block_at_once(page):
    page.blocks.held = {PEER: 3600, STRANGER: 3600}
    answer = page.trust(PEER)
    assert answer["ok"] and answer["warning"] == "" and set(page.blocks.held) == {STRANGER}


def test_trusting_an_address_says_that_its_lasting_block_stays(page, monkeypatch):
    monkeypatch.setattr(app, "_blocks", [{"ip": PEER, "enabled": True}, {"ip": STRANGER, "enabled": True}])
    monkeypatch.setattr(app, "_blocks_at", app.time.time())
    assert [b["conflict"] for b in page.state()["blocked"]] == ["", ""]
    assert "still blocked by a lasting block" in page.trust(PEER)["warning"]
    assert [b["conflict"] for b in page.state()["blocked"]] == ["it is trusted", ""]
    app._blocks[0]["enabled"] = False                           # a rule that is off blocks nothing
    assert page.state()["blocked"][0]["conflict"] == "" and page.trust(PEER)["warning"] == ""


def test_a_lasting_block_on_what_is_now_the_router_is_pointed_out(page, snap, monkeypatch):
    monkeypatch.setattr(app, "_blocks", [{"ip": ROUTER, "enabled": True}])
    monkeypatch.setattr(app, "_blocks_at", app.time.time())
    snap["lifelines"] = [ROUTER]
    assert "router" in page.state()["blocked"][0]["conflict"]


def test_a_block_that_cannot_be_lifted_is_said_and_tried_again(page, snap, monkeypatch):
    page.blocks.held = {ROUTER: 3600}
    snap["lifelines"] = [ROUTER]
    real = page.blocks.remove

    def refused(ip):
        raise wfp.WfpError("Windows said no")
    monkeypatch.setattr(page.blocks, "remove", refused, raising=False)
    app._on_snapshot(snap)
    said = page.state()["response"]["blockProblem"]
    assert ROUTER in said and "should be lifted" in said and "Windows said no" in said and page.told == []
    monkeypatch.setattr(page.blocks, "remove", real, raising=False)
    app._on_snapshot(snap)
    assert page.blocks.held == {} and page.state()["response"]["blockProblem"] == ""


def test_a_case_says_why_its_block_ended(page, snap):
    event = {"key": f"fail:{ROUTER}", "severity": "critical", "kind": "failed-logon", "source": ROUTER,
             "title": "x", "meta": {"count": 9}}
    app.responder.consider([event], lambda ip: "")
    case = app.responder.next_case()
    app.responder.taken(case["id"])
    app.responder.decide(case["id"], "block_hour", "", "claude", lambda ip: "", "")
    app.responder.approve(case["id"], lambda ip: "")
    assert set(page.blocks.held) == {ROUTER}
    snap["lifelines"] = [ROUTER]
    app._on_snapshot(snap)
    [shown] = app.responder.view((True, "x"))["cases"]
    assert shown["state"] == "closed" and "router" in shown["note"]


def test_blocks_made_again_after_a_restart_are_written_down(monkeypatch):
    class Again(type(app.responder.blocks)):
        given = [["192.0.2.7", "192.0.2.8"], []]

        def restored(self):
            return self.given.pop(0)
    responder = respond.Responder(blocks=Again())
    responder.consider([], lambda ip: "")
    responder.consider([], lambda ip: "")
    assert [title for title, _ in history()] == ["Temporary blocks made again"]
    assert "192.0.2.7, 192.0.2.8" in history()[0][1] and block.RULE_PREFIX not in history()[0][1]
