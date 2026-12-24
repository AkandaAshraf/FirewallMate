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
    ($DisplayName -and $_.DisplayName -eq $DisplayName) -or ($Name -and $_.Name -eq $Name) })
  if (-not $hit.Count) { Write-Error 'No rule' -Category ObjectNotFound; return }
  $hit }
function New-NetFirewallRule { [CmdletBinding()]
  param($DisplayName, $Direction, $Action, $RemoteAddress, $Profile, $Enabled, $Description)
  $made = [PSCustomObject]@{ Name = 'new'; DisplayName = $DisplayName; Direction = $Direction; Action = $Action
                             RemoteAddress = $RemoteAddress; Profile = $Profile; Enabled = $Enabled }
  $script:rules += $made; $made }
function Set-NetFirewallRule { [CmdletBinding()] param($DisplayName, $Enabled)
  $script:rules | Where-Object { $_.DisplayName -eq $DisplayName } | ForEach-Object { $_.Enabled = $Enabled } }
function Remove-NetFirewallRule { [CmdletBinding(SupportsShouldProcess)]
  param([Parameter(ValueFromPipeline)]$InputObject, $DisplayName)
  process { if (-not $env:ZTS_STUCK) { $script:rules = @($script:rules | Where-Object {
    -not (($InputObject -and $_.Name -eq $InputObject.Name) -or
          ($DisplayName -and $_.DisplayName -eq $DisplayName)) }) } } }
"""
CHANGED = ("[PSCustomObject]@{ Name = 'old'; DisplayName = 'FirewallMate Block 203.0.113.5'; Direction = 'Inbound';"
           " Action = 'Allow'; RemoteAddress = 'Any'; Profile = 'Public'; Enabled = 'False' }")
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
