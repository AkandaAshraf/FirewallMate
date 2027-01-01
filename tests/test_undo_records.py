"""What was switched off or blocked must stay known, and undone means undone.

Each test here failed on the code before it.
"""
import json
import sys

import pytest
from test_firewall import rule
from test_install_hardening import HELPERS, ROOT, powershell

from ztmon import block, core, respond
from ztmon import firewall as fw

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")


# ---------------------------------------------------------------- harden.ps1
@windows_only
def test_harden_writes_its_list_before_it_switches_anything(tmp_path):
    out = powershell("-File", str(HELPERS / "harden_log.ps1"), "-Repo", str(ROOT), "-Dir", str(tmp_path))
    r = json.loads(out.splitlines()[-1])
    assert (r["closed"], r["logBeforeTheFirst"]) == (2, "a,b")
    assert r["secondRunKeepsTheFirst"] == "c,a,b"
    assert (r["closedOfFour"], r["logAfterFailures"], r["patternLeftAlone"]) == (1, "a", True)
    for how in ("damaged", "held"):
        assert "No rule was changed" in r[how]["said"] and r[how]["ruleStillOn"] is True
    assert r["damaged"]["log"] == '{"disabled": [{"na'                       # kept as it was
    assert (r["restored"], r["logAfterUndo"]) == (1, "b")                    # the one that failed can be tried again
    assert (r["restoredLater"], r["logAtTheEnd"], r["leftBehind"]) == (1, "-", 0)


@windows_only
def test_an_undo_without_a_list_says_so_and_waits_to_be_read(tmp_path):
    """The window that harden.ps1 opens for itself closed at once, and the rules could be taken for restored."""
    text = (ROOT / "harden.ps1").read_text(encoding="ascii")
    start = text.index("if ($Undo) {")
    out = powershell("-Command", f"$Undo = $true; $logPath = '{tmp_path / 'harden-log.json'}'\n"
                     "function Read-Host { 'waited' }\nfunction Restore-Rules { 'not here' }\n"
                     + text[start:text.index("\n}\n", start) + 3] + "'went on'")
    assert "Nothing was switched on" in out and "they may still be off" in out
    assert out.splitlines()[-1] == "waited" and "not here" not in out


# --------------------------------------------- the card's list of switched-off rules
@pytest.fixture
def windows(monkeypatch):
    rules = {}
    monkeypatch.setattr(fw, "_read_rules",
                        lambda names: [r for r in rules.values() if r["enabled"] or r["name"] in names])
    monkeypatch.setattr(fw, "_switch_rule", lambda name, on, limits: rules[name].update(enabled=on))
    monkeypatch.setattr(fw, "_look_at_programs", lambda rules: None)
    return rules


def test_a_rule_with_hundreds_of_addresses_can_be_switched_back_on(windows):
    windows["Long"] = rule(name="Long", remote=[f"198.51.{n // 250}.{n % 250}/255.255.255.255" for n in range(400)])
    assert len(fw.fingerprint(windows["Long"])) > 2000
    fw.switch_off("Long")
    assert fw._refresh()["off"][0]["canSwitchOn"] is True
    fw.switch_on("Long")
    assert windows["Long"]["enabled"] is True and fw.load_record() == []
    fw.switch_off("Long")
    windows["Long"]["remote"].append("203.0.113.9")
    with pytest.raises(fw.FirewallError, match="changed since"):
        fw.switch_on("Long")


def test_what_an_earlier_version_wrote_down_can_be_switched_on(windows):
    windows["Old"] = rule(name="Old", enabled=False)
    fw._record_path().write_text(json.dumps({"off": [{"name": "Old", "fingerprint": fw.fingerprint(windows["Old"])}]}),
                                 encoding="utf-8")
    fw.switch_on("Old")
    assert windows["Old"]["enabled"] is True


def test_no_rule_is_switched_off_that_cannot_be_written_down(windows, monkeypatch):
    monkeypatch.setattr(fw, "RECORD_LIMIT", 2)
    for name in "ABC":
        windows[name] = rule(name=name)
    fw.switch_off("A")
    fw.switch_off("B")
    with pytest.raises(fw.FirewallError, match="no more can be remembered"):
        fw.switch_off("C")
    assert windows["C"]["enabled"] is True and {r["name"] for r in fw.load_record()} == {"A", "B"}


# ------------------------------------------------------------- permanent blocks
STAND_IN = r"""
$script:rules = @(%s)
function Get-NetFirewallRule { [CmdletBinding()] param($DisplayName, $Name)
  if ($env:ZTS_BROKEN) { Write-Error 'the service does not answer' -Category ResourceUnavailable; return }
  $hit = @($script:rules | Where-Object {
    $it = $_
    ($DisplayName -and @($DisplayName | Where-Object { $it.DisplayName -like $_ }).Count) -or
    ($Name -and $it.Name -like $Name) })
  if (-not $hit.Count -and "$DisplayName$Name" -notlike '*`**') {
    Write-Error 'No rule' -Category ObjectNotFound; return }
  $hit }
function New-NetFirewallRule { [CmdletBinding()]
  param($Name, $DisplayName, $Direction, $Action, $RemoteAddress, $Profile, $Enabled, $Description)
  $made = [PSCustomObject]@{ Name = $Name; DisplayName = $DisplayName; Direction = $Direction; Action = $Action
                             RemoteAddress = $RemoteAddress; Profile = $Profile; Enabled = $Enabled }
  $script:rules += $made; $made }
function Get-NetFirewallAddressFilter { [CmdletBinding()] param([Parameter(ValueFromPipeline)]$InputObject)
  process { $InputObject } }
function Set-NetFirewallRule { [CmdletBinding()] param($DisplayName, $Enabled)
  $script:rules | Where-Object { $_.DisplayName -eq $DisplayName } | ForEach-Object { $_.Enabled = $Enabled } }
function Remove-NetFirewallRule { [CmdletBinding(SupportsShouldProcess)]
  param([Parameter(ValueFromPipeline)]$InputObject, $DisplayName)
  process { if (-not $env:ZTS_STUCK) { $script:rules = @($script:rules | Where-Object {
    -not (($InputObject -and $_.Name -eq $InputObject.Name) -or
          ($DisplayName -and $_.DisplayName -eq $DisplayName)) }) } } }
"""
MARKED, NUMBER = "FirewallMate-Block-old", "{0A1B2C3D-0000-4000-8000-0123456789ab}"


def there(name=MARKED, title="FirewallMate Block 203.0.113.5", action="Allow", way="Inbound", at="'Any'"):
    return (f"[PSCustomObject]@{{ Name = '{name}'; DisplayName = '{title}'; Direction = '{way}'; Action = '{action}';"
            f" RemoteAddress = {at}; Profile = 'Public'; Enabled = 'False' }}")


CHANGED = there()
SHOW = "\nConvertTo-Json -Compress -InputObject @($script:rules)"


@pytest.fixture
def fake_firewall(monkeypatch):
    """block.py's own scripts, with commands that stand in for Windows' firewall."""
    left = []

    def run(there="", **env):
        def powershell_with_stand_ins(script, values=None, timeout=60):
            proc = core.run_powershell(STAND_IN % there + script + SHOW, {**(values or {}), **env}, timeout=timeout)
            left[:] = json.loads(proc.stdout.strip().splitlines()[-1]) if proc.returncode == 0 else []
            return proc
        monkeypatch.setattr(block, "run_powershell", powershell_with_stand_ins)
        return left
    return run


@windows_only
def test_a_block_rule_that_was_changed_is_replaced_not_switched_on(fake_firewall):
    left = fake_firewall(CHANGED)
    block.block("203.0.113.5")
    [now] = left
    assert (now["Action"], now["Direction"], now["RemoteAddress"], now["Profile"], now["Enabled"]) == (
        "Block", "Inbound", "203.0.113.5", "Any", "True")


@windows_only
def test_unblock_says_so_when_it_did_not_happen(fake_firewall):
    left = fake_firewall(CHANGED)
    block.unblock("203.0.113.5")
    assert left == []
    fake_firewall()
    block.unblock("203.0.113.5")                                    # nothing there: nothing to do
    fake_firewall(CHANGED, ZTS_BROKEN="1")
    with pytest.raises(block.BlockError, match="does not answer"):
        block.unblock("203.0.113.5")
    fake_firewall(CHANGED, ZTS_STUCK="1")
    with pytest.raises(block.BlockError, match="still there"):
        block.unblock("203.0.113.5")


OURS = {"marked and changed": there(),
        "of 2.2.0": there(NUMBER, action="Block", at="'203.0.113.5'"),
        "of 1.6.0": there(NUMBER, "ZTSentinel Block 203.0.113.5", "Block", at="@('203.0.113.5')")}
OTHERS = {"named by somebody": there("my-rule", action="Block", at="'203.0.113.5'"),
          "one that lets in": there(NUMBER, at="'203.0.113.5'"),
          "outgoing": there(NUMBER, action="Block", way="Outbound", at="'203.0.113.5'"),
          "two addresses": there(NUMBER, action="Block", at="@('203.0.113.5', '203.0.113.6')"),
          "another address": there(NUMBER, action="Block", at="'203.0.113.6'"),
          "everybody": there(NUMBER, action="Block"),
          "a network": there(NUMBER, action="Block", at="'203.0.113.5/255.255.255.0'")}


@windows_only
@pytest.mark.parametrize("rule_there", OURS.values(), ids=OURS)
def test_a_rule_of_an_earlier_version_is_still_ours(fake_firewall, rule_there):
    left = fake_firewall(rule_there)
    block.unblock("203.0.113.5")
    assert left == []


@windows_only
@pytest.mark.parametrize("rule_there", OTHERS.values(), ids=OTHERS)
def test_somebody_elses_rule_with_our_name_is_left_alone(fake_firewall, rule_there):
    """Anybody can call a rule so. It was replaced, or removed, with ours."""
    left = fake_firewall(rule_there)
    block.block("203.0.113.5")
    theirs, ours = left
    assert not theirs["Name"].startswith(block.MARK)
    assert ours["Name"].startswith(block.MARK) and (ours["Action"], ours["Enabled"]) == ("Block", "True")
    both = rule_there + "; " + there()
    left = fake_firewall(both)
    with pytest.raises(block.BlockError, match=r"'FirewallMate Block 203\.0\.113\.5' stays, because FirewallMate did"
                       ) as told:
        block.unblock("203.0.113.5")
    assert told.value.removed
    fake_firewall(rule_there)
    with pytest.raises(block.BlockError) as told:
        block.unblock("203.0.113.5")
    assert not told.value.removed                                       # none of ours was there
    left = fake_firewall(both)
    with pytest.raises(block.BlockError):
        block.unblock("203.0.113.5")
    assert [row["Name"] for row in left] == [theirs["Name"]]            # ours is gone all the same


@windows_only
def test_a_rule_that_blocks_nobody_is_not_listed_as_a_block(monkeypatch):
    """One with our name that lets in was shown as a block that is on."""
    on = {"plain": there(NUMBER, action="Block", at="'203.0.113.5'"), "marked": there(action="Block"),
          "lets in": there(), "outgoing": there(action="Block", way="Outbound"),
          "off": there(action="Block").replace("Enabled = 'True'", "Enabled = 'False'")}
    rows = [row.replace("'False'", "'True'") if name != "off" else row for name, row in on.items()]
    monkeypatch.setattr(block, "run_powershell", lambda script, values=None, timeout=60: core.run_powershell(
        STAND_IN % "; ".join(rows) + script, values, timeout=timeout))
    assert [row["enabled"] for row in block.list_blocks()] == [True, True, False, False, False]


@windows_only
def test_a_block_that_was_given_another_name_is_still_listed(monkeypatch):
    """It blocks as before, and the page said that nothing does."""
    rows = [there(title="Kitchen tablet", action="Block", at="'203.0.113.5'").replace("'False'", "'True'"),
            there("FirewallMate-Block-two", action="Block", at="'203.0.113.6'").replace("'False'", "'True'"),
            there("my-rule", "Kitchen printer", "Block", at="'203.0.113.7'")]
    monkeypatch.setattr(block, "run_powershell", lambda script, values=None, timeout=60: core.run_powershell(
        STAND_IN % "; ".join(rows) + script, values, timeout=timeout))
    assert [(row["rule"], row["ip"], row["enabled"]) for row in block.list_blocks()] == [
        ("FirewallMate Block 203.0.113.5", "203.0.113.6", True), ("Kitchen tablet", "203.0.113.5", True)]


MANY = r"""
$script:rules = @(1..%d | ForEach-Object { [PSCustomObject]@{ Name = "FirewallMate-Block-$_"; InstanceID = "id-$_"
  DisplayName = "FirewallMate Block 203.0.113.$_"; Direction = 'Inbound'; Action = 'Block'; Enabled = 'True' } })
$script:asked = 0
function Get-NetFirewallAddressFilter { [CmdletBinding()]
  param([Parameter(ValueFromPipeline)]$InputObject, [switch]$All)
  process {
    $script:asked++
    if ($All -and $env:ZTS_REFUSED) { Write-Error 'Access is denied' -Category PermissionDenied; return }
    $them = @(if ($All) { $script:rules } else { $InputObject })
    foreach ($r in $them) {
      [PSCustomObject]@{ InstanceID = $r.InstanceID; RemoteAddress = '203.0.113.' + ($r.InstanceID -split '-')[1] } }
    if ($All) { foreach ($n in 1, 2) { [PSCustomObject]@{ InstanceID = 'id-7'; RemoteAddress = '198.51.100.7' } } }
  } }
"""


@windows_only
@pytest.mark.parametrize("many, refused, asks", [(60, "", 2), (60, "1", 61), (3, "", 3)])
def test_a_long_list_of_blocks_does_not_ask_for_each_rule(monkeypatch, many, refused, asks):
    """A hundred questions took longer than the time there is, and then no block could be undone on the page."""
    asked = []

    def with_stand_ins(script, values=None, timeout=60):
        proc = core.run_powershell(STAND_IN % "" + MANY % many + script + "\n$script:asked",
                                   {**(values or {}), "ZTS_REFUSED": refused}, timeout=60)
        assert proc.returncode == 0, proc.stderr
        proc.stdout, _, said = proc.stdout.strip().rpartition("\n")
        asked.append(int(said))
        return proc
    monkeypatch.setattr(block, "run_powershell", with_stand_ins)
    assert [(row["ip"], row["rule"]) for row in block.list_blocks()] == [
        (f"203.0.113.{n}", f"FirewallMate Block 203.0.113.{n}") for n in range(1, many + 1)]
    assert asked == [asks]                              # all at once, and once more for the one that is there twice


@pytest.mark.parametrize("ip, places, blocked", [
    ("203.0.113.5", "203.0.113.5", True), ("203.0.113.5", "203.0.113.6", False),
    ("203.0.113.5", "203.0.113.4, 203.0.113.5", True), ("203.0.113.5", "203.0.113.0/255.255.255.0", True),
    ("203.0.113.5", "203.0.113.1-203.0.113.9", True), ("203.0.113.5", "203.0.113.6-203.0.113.9", False),
    ("203.0.113.5", "2001:db8::1-2001:db8::9", False), ("2001:db8::5", "2001:db8::/32", True),
    ("2001:db8::5", "2001:0DB8:0::5", True), ("203.0.113.5", "Any", True), ("203.0.113.5", "LocalSubnet", False)])
def test_what_a_rule_says_about_its_addresses_is_understood(ip, places, blocked):
    row = {"ip": places, "rule": "FirewallMate Block 203.0.113.9", "enabled": True}
    assert bool(block.still_blocked(ip, [row])) is blocked
    assert block.still_blocked(ip, [{**row, "enabled": False}]) == ""


@windows_only
def test_ipv6_is_the_same_address_however_it_is_written(fake_firewall):
    left = fake_firewall(there(NUMBER, "FirewallMate Block 2001:db8::9", "Block", at="'2001:0DB8:0:0::9'"))
    block.unblock("2001:db8::9")
    assert left == []


@windows_only
def test_the_setup_of_the_zip_asks_the_same(fake_firewall):
    """setup.ps1 has the function a second time: it runs where nothing of the program may be there any more."""
    text = (ROOT / "setup.ps1").read_text(encoding="ascii")
    start = text.index("function Test-OurBlock(")
    functions = text[start:text.index("function Show-WhatStays", start)]
    renamed = there(title="Kitchen tablet", action="Block", at="'203.0.113.7'")
    rows = [*OURS.values(), *OTHERS.values(), there("x", "Something else"), renamed.replace(MARKED, MARKED + "-2")]
    # each its own number, as Windows gives them: what is removed goes by that
    rows = [row.replace("0123456789ab", f"{n:012x}") for n, row in enumerate(rows)]
    script = (STAND_IN % "; ".join(rows) + "function Say($text) { $script:said += @($text) }\n" + functions
              + "Remove-OurBlocks\nConvertTo-Json -Compress -InputObject @($script:said, $script:rules)")
    said = core.run_powershell(script, timeout=60)
    assert said.returncode == 0, said.stderr
    lines, left = json.loads(said.stdout.strip().splitlines()[-1])
    assert len(left) == len(OTHERS) + 1 and f"removed {len(OURS) + 1} firewall block rule(s)" in lines
    refused = "NOT removed: the firewall rule FirewallMate Block 203.0.113.5. "
    assert sum(line.startswith(refused) for line in lines) == len(OTHERS)


# ------------------------------------------------------------------- the rest
def test_the_emergency_write_does_not_vouch_for_another_firewall(tmp_path, monkeypatch):
    from conftest import PretendBlocks
    first = (True, "Windows Firewall is on")
    mate = respond.Responder(blocks=PretendBlocks())
    mate.tested(True, first)
    mate.set_mode("ask", first)

    def full(path, text):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as during:
        during.setattr(core, "_atomic_write", full)
        assert mate._save()
    again = respond.Responder(blocks=PretendBlocks())
    assert again.mode == "ask" and again.auto_problem((True, "Example Security is on"))


def test_half_a_line_does_not_take_the_next_alert_with_it():
    alert = {"key": "k", "severity": "critical", "kind": "x", "title": "the one that matters", "ts": "2030"}
    core.append_event(alert)
    with core.ALERTS_LOG.open("ab") as fh:
        fh.write(b'{"key": "cut sh')
    core.append_event({**alert, "title": "and the next"})
    assert [e["title"] for e in core.read_events()] == ["and the next", "the one that matters"]


@pytest.mark.parametrize("written,meant", [("[fd00:1::9]", "fd00:1::9"), ("[fe80::1%12]", "fe80::1"),
                                           ("[::ffff:10.0.0.5]", "10.0.0.5"), ("[junk]", "[junk]")])
def test_an_address_in_square_brackets_is_an_address(written, meant):
    assert core.norm_ip(written) == meant
