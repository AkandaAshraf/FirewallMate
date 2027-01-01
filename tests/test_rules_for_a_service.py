"""Rules that are for one Windows service, and programs that Windows names by a short path.

A rule that names no program and no port, but one service, lets in nothing but
that service. It was counted as open to everybody, and harden.ps1 switched it
off. What Windows does not say is never taken for "only one service": the page
then keeps its warning, and harden.ps1 leaves the rule alone and names it.
"""
import ctypes
import json
import os
import sys

import pytest
from test_evasion import SSHD, SVCHOST, fw_snap, program_rule
from test_firewall import rule
from test_fwcheck_windows import COLLECTOR, between, run
from test_install_hardening import ROOT

from ztmon import core, fwcheck, threat
from ztmon import firewall as fw

HARDEN = (ROOT / "harden.ps1").read_text(encoding="ascii")


def windows(test):
    return pytest.mark.integration(pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell only")(test))


# ------------------------------------------------------------- what the page says
def every_port(**extra):
    return dict({"lo": 0, "hi": 65535, "profiles": ["Public"], "rule": "Example", "program": "", "owned": False,
                 "remoteAddresses": ["Any"]}, **extra)


@pytest.mark.parametrize("service, verdict", [("ExampleService", "unknown"), ("Any", "open"), ("*", "open"),
                                              ("", "open"), (None, "open")])
def test_every_port_for_one_service_is_not_every_port_for_everybody(snap, service, verdict):
    fw_snap(snap, firewallAllowPorts=[every_port(service=service)])
    said, why = threat.port_reachable(22, {"Public"}, snap, {"path": SSHD})
    assert said == verdict and ("for one Windows service" in why) is (verdict == "unknown")


def test_a_rule_for_a_service_that_names_the_port_still_opens_it(snap):
    fw_snap(snap, firewallAllowPorts=[every_port(service="sshd", lo=22, hi=22)])
    assert threat.port_reachable(22, {"Public"}, snap, {"path": SSHD})[0] == "open"
    # and one for a service hides no rule that is open to everybody
    fw_snap(snap, firewallAllowPorts=[every_port(service="ExampleService"), every_port(rule="wide", service="Any")])
    assert threat.port_reachable(22, {"Public"}, snap, {"path": SSHD}) == ("open", 'Public: allowed by "wide"')


def test_a_program_that_is_the_service_is_let_in_by_its_rule(snap):
    # only svchost.exe hosts many services
    fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD, service="sshd")])
    assert threat.port_reachable(22, {"Public"}, snap, {"path": SSHD})[0] == "open"
    fw_snap(snap, firewallAllowPrograms=[program_rule(SVCHOST, service="TermService")])
    assert threat.port_reachable(3389, {"Public"}, snap, {"path": SVCHOST})[0] == "unknown"


WIDE = {"rule": "Example wide", "name": "Example-Wide", "protocol": "Any", "profiles": ["Public"], "owner": "",
        "package": "", "service": "Any", "remoteAddresses": ["Any"]}


@pytest.mark.parametrize("change, severity, says", [
    ({}, "warning", "so anything listening can accept the traffic."),
    ({"service": "*"}, "warning", "so anything listening can accept the traffic."),
    ({"service": None}, "warning", "whether it is for one Windows service only could not be read"),
    ({"service": "ExampleService"}, "info", "confined to one Windows service"),
    ({"package": "S-1-15-2-1"}, "info", "confined to one app's container"),
    ({"owner": "S-1-5-21-1"}, "info", "confined to one app's container"),
    ({"owner": "S-1-5-21-1", "forApp": True}, "info", "confined to one app's container"),
    ({"owner": "S-1-5-21-1", "forApp": False}, "warning", "any program of that account can accept the traffic"),
])
def test_only_a_rule_that_confines_nothing_is_a_warning(snap, analyse, change, severity, says):
    snap["firewallWideAllows"] = [{**WIDE, **change}]
    [event] = [e for e in analyse(snap) if e["kind"] == "inbound-rule"]
    assert event["severity"] == severity and says in event["detail"]
    assert event["meta"]["scoped"] is (severity == "info")


@pytest.mark.parametrize("service, wide", [("ExampleService", False), ("Any", True), ("*", True), (None, True)])
def test_the_firewall_card_and_the_check_count_only_rules_open_to_everything(snap, service, wide):
    row = fw.describe(rule(localPorts=["Any"], protocol="Any", service=service))
    assert row["open"] is wide and row["service"] == ("" if wide else "ExampleService")
    found = {i["id"]: i for i in fwcheck._rule_items([row], snap, False)}
    assert (found["wide"]["state"] == "ok") is not wide


def test_the_check_says_that_a_rule_with_every_port_for_one_service_is_not_counted():
    left_out = "Nor is a rule that opens every port to one Windows service and names no program."
    row = fw.describe(rule(localPorts=["Any"], protocol="Any", service="ExampleService", edge="Allow"))
    found = {i["id"]: i for i in fwcheck._rule_items([row], {}, False)}
    for key in ("sensitive", "wide", "programs"):
        assert found[key]["state"] == "ok" and left_out in found[key]["detail"]
    # where such a rule does count, nothing says that it does not
    assert found["edge"]["rules"] == [row["name"]]
    for item in fwcheck._rule_items([], {}, False):
        assert (left_out in item["detail"]) is (item["id"] in ("sensitive", "wide", "programs"))


# --------------------------------------------------- what is read, on made-up rules
FAKES = r"""
$ErrorActionPreference = 'Stop'
$world = ConvertFrom-Json $env:ZTS_WORLD
$on = @{}; foreach ($r in $world) { $on[$r.name] = [bool]$r.on }
$asked = New-Object System.Collections.ArrayList
function One($r) {
  [PSCustomObject]@{ InstanceID = $r.name; Name = $r.name; DisplayName = $r.name; Direction = 'Inbound'
                     Action = 'Allow'; Enabled = $(if ($on[$r.name]) { 'True' } else { 'False' })
                     Profile = 'Public'; Owner = $r.owner
                     DisplayGroup = ''; Group = ''; EdgeTraversalPolicy = 'Block'
                     PolicyStoreSourceType = $(if ($r.source) { $r.source } else { 'Local' }) } |
    ForEach-Object { if ($null -ne $r.family) { $_ | Add-Member PackageFamilyName $r.family }; $_ }
}
function Get-NetFirewallRule { [CmdletBinding()] param($PolicyStore, $Direction, $Action, $Enabled, $Name)
  if ($PolicyStore -and $env:ZTS_NO_STORE) { throw 'the store is not there' }
  foreach ($r in $world) {
    if ($r.source -and -not $PolicyStore) { continue }      # not among this PC's own settings, which are the default
    if ((-not $Name -or $r.name -ceq $Name) -and (-not $Enabled -or $on[$r.name])) { One $r }
  }
}
function Get-NetFirewallApplicationFilter { [CmdletBinding()]
  param([Parameter(ValueFromPipeline)]$Of, [switch]$All, $PolicyStore)
  process { foreach ($r in $world) { if ($All -or $r.name -ceq $Of.Name) {
    [PSCustomObject]@{ InstanceID = $r.name; Program = $r.program; Package = $r.package } } } }
}
function Get-NetFirewallPortFilter { [CmdletBinding()]
  param([Parameter(ValueFromPipeline)]$Of, [switch]$All, $PolicyStore)
  process { foreach ($r in $world) { if ($All -or $r.name -ceq $Of.Name) {
    $protocol = $(if ($r.protocol) { $r.protocol } else { 'TCP' })
    [PSCustomObject]@{ InstanceID = $r.name; Protocol = $protocol; LocalPort = $r.port } } } }
}
function Get-NetFirewallAddressFilter { [CmdletBinding()]
  param([Parameter(ValueFromPipeline)]$Of, [switch]$All, $PolicyStore)
  process { foreach ($r in $world) { if ($All -or $r.name -ceq $Of.Name) {
    [PSCustomObject]@{ InstanceID = $r.name; RemoteAddress = 'Any'; LocalAddress = 'Any' } } } }
}
function Get-NetFirewallServiceFilter { [CmdletBinding()]
  param([Parameter(ValueFromPipeline)]$Of, [switch]$All, $PolicyStore)
  process {
    if ($env:ZTS_BROKEN) { throw 'the service filters cannot be read' }
    foreach ($r in $world) { if ($null -ne $r.service -and ($All -or $r.name -ceq $Of.Name)) {
      if (-not $All) { [void]$asked.Add($r.name) }
      [PSCustomObject]@{ InstanceID = $r.name; Service = $r.service } } } }
}
function Disable-NetFirewallRule($Name) { $on[$Name] = $false }
function Enable-NetFirewallRule($Name) { $on[$Name] = $true }
"""


def made_up(name, service="Any", program="Any", port="Any", on=True, **more):
    return {"name": name, "service": service, "program": program, "port": port, "on": on, **more}


def values(rules, broken=False, **extra):
    return {"ZTS_WORLD": json.dumps(rules), "ZTS_BROKEN": "1" if broken else "", **extra}


RULES = [made_up("open"), made_up("oneService", "ExampleService"), made_up("everyService", "*"),
         made_up("notSaid", None), made_up("port", "sshd", port="22"), made_up("program", "sshd", SSHD)]


def collected(rules, broken=False):
    script = (FAKES + "$errors = [ordered]@{}; $IncludeFirewallRules = $true; $elevated = $true\n"
              + between(COLLECTOR, "function Note(", "$elevated = ")
              + between(COLLECTOR, "$ownDrive = @{}", "$procNames = @{}")
              + between(COLLECTOR, "# Enabled inbound Allow rules", "# " + "-" * 49 + " posture")
              + "ConvertTo-Json -Depth 5 -Compress -InputObject ([ordered]@{ ok = $true; errors = $errors; "
                "firewallRulesScanned = $firewallRulesScanned; firewallWideAllows = AsArray $firewallWideAllows; "
                "firewallAllowPorts = AsArray $firewallAllowPorts; "
                "firewallAllowPrograms = AsArray $firewallAllowPrograms; "
                "firewallAllowOther = AsArray $firewallAllowOther; "
                "firewallUdpAllowPorts = AsArray $firewallUdpAllowPorts })")
    return core.normalise_snapshot(run(script, values(rules, broken)))


@windows
@pytest.mark.parametrize("broken", [False, True])
def test_the_collector_says_which_service_a_rule_is_for(broken):
    snap = collected(RULES, broken)
    assert snap["firewallRulesScanned"] is True                 # the rest is read all the same
    assert list(snap["errors"]) == (["firewallServiceFilters"] if broken else [])
    service = {"open": "Any", "oneService": "ExampleService", "everyService": "*", "notSaid": None, "port": "sshd",
               "program": "sshd"}
    said = {r["rule"]: r["service"] for key in ("firewallWideAllows", "firewallAllowPorts", "firewallAllowPrograms")
            for r in snap[key]}
    assert said == (dict.fromkeys(service) if broken else service)


@windows
def test_the_collector_tells_a_rule_for_an_app_from_one_for_an_account():
    """Windows gives both an owner. The app is named by its container, or only by its family."""
    whose = {"container": {"package": "S-1-15-2-1", "family": ""}, "family": {"family": "Example.App_1"},
             "account": {"family": ""}, "olderWindows": {}}
    rules = [made_up(name + kind, port=at, owner="S-1-5-21-1-1001", **more) for name, more in whose.items()
             for kind, at in (("", "Any"), ("Port", "3389"), ("Rpc", "RPC"))]
    snap = collected(rules)
    assert snap["firewallRulesScanned"] is True and not snap["errors"]
    says = {"container": True, "family": True, "account": False, "olderWindows": None}
    assert {r["rule"]: r["forApp"] for r in snap["firewallWideAllows"]} == says
    assert {r["rule"]: r["forApp"] for r in snap["firewallAllowPorts"]} == {
        "account": False, **{name + "Port": for_app for name, for_app in says.items()}}
    assert {r["rule"]: (r["owned"], r["forApp"]) for r in snap["firewallAllowOther"]} == {
        name + "Rpc": (True, for_app) for name, for_app in says.items()}
    snap.update(firewall=[{"profile": "Public", "enabled": True, "effectiveInbound": "BlockInbound"}])
    said, why = threat.port_reachable(22, {"Public"}, snap, {"path": SSHD})
    assert said == "unknown" and "for the programs of one account" in why


@windows
def test_the_list_of_rules_tells_one_for_an_account_from_one_for_an_app():
    whose = {"container": {"package": "S-1-15-2-1", "family": ""}, "family": {"family": "Example.App_1"},
             "account": {"family": ""}, "olderWindows": {}}
    rules = [made_up(name, port="22", owner="S-1-5-21-1-1001", **more) for name, more in whose.items()]
    rows = {r["name"]: fw.describe(r) for r in run(FAKES + fw._LIST, values([*rules, made_up("anyone")]))}
    assert [name for name, row in rows.items() if row["forAccount"]] == ["account"]
    assert [name for name, row in rows.items() if not row["owned"]] == ["anyone"]


@windows
def test_a_port_in_other_digits_does_not_end_the_reading_of_the_rules():
    odd = "\u0664\u0664\u0665"                             # digits to a pattern, but not to [int]
    snap = collected([made_up("odd", port=odd), made_up("range", port=f"{odd}-9"), *RULES])
    assert snap["firewallRulesScanned"] is True and not snap["errors"]
    read = {r["rule"] for r in snap["firewallAllowPorts"]}
    assert "port" in read and not {"odd", "range"} & read


@windows
def test_all_ports_by_number_are_any_port():
    snap = collected([made_up("zero", port="0-65535"), made_up("one", port="1-65535"), made_up("less", port="2-65535"),
                      made_up("program", program=SSHD, port="1-65535")])
    assert [r["rule"] for r in snap["firewallWideAllows"]] == ["zero", "one"]
    assert {(r["rule"], r["lo"], r["hi"]) for r in snap["firewallAllowPorts"]} == {
        ("zero", 0, 65535), ("one", 0, 65535), ("less", 2, 65535)}
    assert [r["rule"] for r in snap["firewallAllowPrograms"]] == ["program"]


@windows
def test_the_port_mapper_is_port_135_in_either_spelling():
    """The cmdlets write the keyword without a dash, netsh and the registry with one."""
    snap = collected([made_up("cmdlets", "RPCSS", SVCHOST, "RPCEPMap"), made_up("netsh", "RPCSS", SVCHOST, "RPC-EPMap"),
                      made_up("chosenLater", "ExampleService", SVCHOST, "RPC")])
    assert {(r["rule"], r["lo"], r["hi"]) for r in snap["firewallAllowPorts"]} == {
        ("cmdlets", 135, 135), ("netsh", 135, 135)}
    assert [r["rule"] for r in snap["firewallAllowOther"]] == ["chosenLater"]


@windows
@pytest.mark.parametrize("broken", [False, True])
def test_the_list_of_rules_stands_without_the_services(broken):
    rows = {r["name"]: fw.describe(r) for r in run(FAKES + fw._LIST, values(RULES, broken))}
    assert len(rows) == len(RULES) and all(r["known"] for r in rows.values())
    wide = {"open", "everyService", "notSaid"} | ({"oneService"} if broken else set())
    assert {name for name, r in rows.items() if r["open"]} == wide


# ------------------------------------------------------------------- harden.ps1
def hardened(rules, tmp_path, then="", broken=False, no_store=""):
    script = (FAKES + "$IncludePing = $false; $log = $env:ZTS_LOG\n"
              + between(HARDEN, "function Test-OpenToPublic(", "function Show-OtherFirewall {")
              + "$first = @{} + $on\n$said = @(. {\n"
              + between(HARDEN, "$rules = @(Get-NetFirewallRule", "if (-not $targets.Count) {")
              + then + "} 6>&1 | ForEach-Object { [string]$_ })\n"
              "$same = -not @($first.Keys | Where-Object { $first[$_] -ne $on[$_] }).Count\n"
              "ConvertTo-Json -Compress ([ordered]@{ targets = @($targets | ForEach-Object { $_.name }) -join ','\n"
              "  off = @($off) -join ','; asked = $asked -join ','; same = $same; said = $said -join ' ' })")
    return run(script, values(rules, broken, ZTS_LOG=str(tmp_path / "harden-log.json"), ZTS_NO_STORE=no_store))


OFF = "$off = @($on.Keys | Where-Object { -not $on[$_] } | Sort-Object)\n"


@windows
def test_harden_closes_what_is_open_to_everything_and_undo_puts_it_back(tmp_path):
    got = hardened(RULES, tmp_path, "[void](Close-Rules $log $targets)\n" + OFF + "[void](Restore-Rules $log)\n")
    assert got["targets"] == "open,everyService" and got["off"] == "everyService,open"
    assert got["same"] is True and not list(tmp_path.iterdir())             # as before, and no log is left
    assert "Left alone: 1 rule(s) for one Store app, one user or one Windows service only." in got["said"]
    assert "its program, port or service could not be read: notSaid" in got["said"]
    assert got["asked"] == "open,oneService,everyService"                   # not about rules that are narrow anyway


@windows
def test_harden_closes_a_rule_that_names_every_port_by_number_and_undo_puts_it_back(tmp_path):
    world = [made_up("one", port="1-65535"), made_up("zero", port="0-65535"), made_up("less", port="2-65535"),
             made_up("program", program=SSHD, port="1-65535")]
    got = hardened(world, tmp_path, "[void](Close-Rules $log $targets)\n" + OFF + "[void](Restore-Rules $log)\n")
    assert got["targets"] == "one,zero" and got["off"] == "one,zero" and got["same"] is True


@windows
def test_harden_changes_nothing_when_the_services_cannot_be_read(tmp_path):
    with pytest.raises(AssertionError, match="the service filters cannot be read"):
        hardened(RULES, tmp_path, "[void](Close-Rules $log $targets)\n", broken=True)
    assert not list(tmp_path.iterdir())             # its list is written before the first rule is switched


@windows
def test_undo_still_restores_a_rule_for_a_service_that_an_older_version_closed(tmp_path):
    (tmp_path / "harden-log.json").write_text(json.dumps({"disabled": [{"name": "oneService"}]}), encoding="utf-8")
    was_off = [made_up("oneService", "ExampleService", on=False), made_up("another", on=False)]
    got = hardened(was_off, tmp_path, "[void](Restore-Rules $log)\n" + OFF)
    assert got["off"] == "another" and "re-enabled  oneService" in got["said"]


NOTHING = "no unrestricted inbound Allow rule applies on Public"


@windows
@pytest.mark.parametrize("world,store,says", [
    ([made_up("port", port="22"), made_up("oneService", "ExampleService")], "", None),
    ([made_up("byPolicy", "ExampleService", source="GroupPolicy"), made_up("narrow", port="22", source="Dynamic"),
      made_up("program", program=SSHD, source="GroupPolicy")], "", None),
    ([made_up("notSaid", None)], "", "What the 1 rule(s) named above let in is not known."),
    ([made_up("ping", protocol="ICMPv4")], "", "1 rule(s) for ping (ICMP) apply on Public and stay on. -IncludePing"),
    ([made_up("byPolicy", source="GroupPolicy"), made_up("byWindows", source="Dynamic")], "",
     "2 unrestricted rule(s) apply on Public that policy set or a Windows feature added. "
     "This script does not switch them:   byPolicy   byWindows"),
    ([made_up("notSaid", None, source="GroupPolicy")], "", "does not switch them:   notSaid"),
    ([made_up("port", port="22")], "1", "could not be read: the store is not there")])
def test_harden_says_that_nothing_is_open_only_if_it_knows(tmp_path, world, store, says):
    got = hardened(world, tmp_path, "Show-NothingToClose $found\n", no_store=store)
    assert got["targets"] == "" and got["same"] is True
    assert (NOTHING in got["said"]) is (says is None)
    assert ("No rule was found that this script switches off." in got["said"]) is (says is not None)
    assert says is None or says in got["said"]


def test_harden_asks_what_is_known_before_it_says_that_nothing_is_open():
    assert HARDEN.count(NOTHING) == 1
    part = HARDEN[HARDEN.index("if (-not $targets.Count) {"):]
    assert "  Show-NothingToClose $found" in part[:part.index("return")]


REAL = r"""
$ErrorActionPreference = 'Stop'
$rules = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-25000' -Direction Inbound)
$apps = @{}; $ports = @{}; $services = @{}; $from = @{}
foreach ($f in @($rules | Get-NetFirewallApplicationFilter)) { $apps[[string]$f.InstanceID] = $f }
foreach ($f in @($rules | Get-NetFirewallPortFilter)) { $ports[[string]$f.InstanceID] = $f }
foreach ($f in @($rules | Get-NetFirewallServiceFilter)) { $services[[string]$f.InstanceID] = $f }
$found = Select-Targets $rules $apps $ports $services $from $true
$answered = @($rules | Where-Object { $services[[string]$_.InstanceID].Service }).Count
ConvertTo-Json -Compress ([ordered]@{ rules = $rules.Count; answered = $answered
  chosen = @($found.targets | ForEach-Object { $_.name }) -join ','; unread = @($found.unread) -join ',' })
"""


@windows
def test_harden_never_chooses_the_rules_windows_itself_needs_for_the_network():
    """Windows' own Core Networking rules, as they are on this PC. Without them IPv6 stops working."""
    got = run(between(HARDEN, "function Test-OpenToPublic(", "function Get-UndoRefusal(") + REAL, {}, timeout=110)
    assert got["rules"] > 5 and got["answered"] == got["rules"]
    assert got["chosen"] == "" and got["unread"] == ""


# ------------------------------------------------------------- short forms of a path
def short(path: str) -> str:
    buffer = ctypes.create_unicode_buffer(520)
    ctypes.windll.kernel32.GetShortPathNameW(path, buffer, 520)
    return buffer.value


@windows
def test_a_rule_and_its_program_are_compared_by_their_full_paths():
    folder = os.environ["ProgramFiles"]
    if "~" not in short(folder):
        pytest.skip("this drive keeps no short names")
    program = folder + "\\Example Folder\\server.exe"                       # not there, and no less a path
    snap = collected([made_up("short", program=short(folder) + "\\Example Folder\\server.exe")])
    assert [r["program"] for r in snap["firewallAllowPrograms"]] == [program]
    snap.update(firewall=[{"profile": "Public", "enabled": True, "effectiveInbound": "BlockInbound"}])
    assert threat.port_reachable(22, {"Public"}, snap, {"path": program})[0] == "open"
    assert threat.port_reachable(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"


@windows
def test_only_paths_on_a_drive_of_this_pc_are_looked_up():
    paths = ["\\\\server.invalid\\share\\PROGRA~1\\x.exe", "System", "", "C:\\Plain\\x.exe", "1:\\A~1\\x.exe",
             "%ProgramFiles%\\A~1\\x.exe"]
    script = (between(COLLECTOR, "$ownDrive = @{}", "$procNames = @{}")
              + "$paths = ConvertFrom-Json $env:ZTS_PATHS\n"
                "ConvertTo-Json -Compress -InputObject @($paths | ForEach-Object { LongPath $_ })")
    assert run(script, {"ZTS_PATHS": json.dumps(paths)}) == paths

