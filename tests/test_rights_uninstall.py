"""Removing everything says what it takes away for good and what it leaves, and
deletes with administrator rights only where nobody else can plant a link.
"""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from ztmon import core

ROOT = Path(__file__).resolve().parent.parent
SETUP = (ROOT / "setup.ps1").read_text(encoding="ascii")
SHELL = core.POWERSHELL if os.name == "nt" else shutil.which("pwsh")


def purge(tmp_path, locked=True):
    """Run setup's own purge lines on a throwaway state folder. The firewall is replaced."""
    start = SETUP.index("    if ($Purge) {\n") + len("    if ($Purge) {\n")
    lines = SETUP[start:SETUP.index("\n    } else {", start)]
    names = re.findall(r"^function (Show-\S+|Get-OffRules|Remove-Tree|Say)\b", SETUP, re.MULTILINE)
    script = tmp_path / "purge.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        f". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP -Names {', '.join(repr(n) for n in names)})\n"
        f"function Test-LockedDir($path) {{ ${locked} -and [IO.Directory]::Exists($path) }}\n"
        "function Get-NetFirewallRule { }\n"
        "$dataDir = $env:ZTS_STATE; $oldDataDir = $env:ZTS_OLD_STATE; $oldDest = $env:ZTS_OLD_STATE + '-program'\n"
        "$ForUser = 'PC\\sam'\n" + lines + "\n", encoding="ascii")
    env = dict(os.environ, ZTS_LOADER=str(ROOT / "tests" / "ps" / "Import-Functions.ps1"),
               ZTS_SETUP=str(ROOT / "setup.ps1"), ZTS_STATE=str(tmp_path / "FirewallMate"),
               ZTS_OLD_STATE=str(tmp_path / "ZeroTierSentinel"))
    proc = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return proc.stdout


@pytest.fixture
def state(tmp_path):
    folder = tmp_path / "FirewallMate"
    folder.mkdir()
    (folder / "harden-log.json").write_text(json.dumps(
        {"disabled": [{"name": "{1}", "displayName": "Example wide rule"}]}), encoding="utf-8")
    return folder


needs_powershell = pytest.mark.skipif(not SHELL, reason="needs PowerShell")


@needs_powershell
def test_the_rules_harden_switched_off_are_named_before_its_undo_log_goes(tmp_path, state):
    out = purge(tmp_path)
    assert not state.exists()
    assert "Example wide rule" in out and "harden.ps1 -Undo cannot restore them" in out


@needs_powershell
@pytest.mark.parametrize("text", ["", "{broken", "[]", "5", "{}"])
def test_a_record_that_cannot_be_read_is_said_before_it_goes(tmp_path, state, text):
    (state / "firewall-off.json").write_text(text, encoding="ascii")
    out = purge(tmp_path)
    assert "switched off with FirewallMate (firewall-off.json) could not be read" in out
    assert "Some may still be off" in out and "Example wide rule" in out


@needs_powershell
def test_an_empty_record_says_nothing(tmp_path, state):
    (state / "firewall-off.json").write_text('{"off": []}', encoding="ascii")
    (state / "harden-log.json").write_text('{"disabled": []}', encoding="ascii")
    out = purge(tmp_path)
    assert "could not be read" not in out and "switched off" not in out


@needs_powershell
def test_what_stays_is_named(tmp_path, state):
    aside = tmp_path / "FirewallMate.set-aside-20260101-000000-abcdef01"
    aside.mkdir()
    out = purge(tmp_path)
    assert aside.name in out and aside.is_dir()
    assert "%APPDATA%\\FirewallMate" in out and "%LOCALAPPDATA%\\FirewallMate" in out and "PC\\sam" in out


@needs_powershell
def test_what_the_ai_helper_left_goes_if_it_is_empty_and_is_named_if_not(tmp_path, state):
    empty, used, other = (tmp_path / f"FirewallMate-ai-{end}" for end in ("0" * 16, "12345678deadbeef", "of-mine"))
    for folder in (empty, used, other):
        folder.mkdir()
    (used / "notes.txt").write_text("x", encoding="ascii")
    out = purge(tmp_path)
    assert not empty.exists() and (used / "notes.txt").is_file() and other.is_dir()
    assert used.name in out and empty.name not in out and other.name not in out


@needs_powershell
def test_a_state_folder_others_can_write_is_not_deleted_with_our_rights(tmp_path, state):
    out = purge(tmp_path, locked=False)
    assert state.is_dir() and "NOT removed" in out and "removed state" not in out


@needs_powershell
def test_the_state_of_the_old_version_goes_too_unless_that_version_is_still_installed(tmp_path, state):
    old, program = tmp_path / "ZeroTierSentinel", tmp_path / "ZeroTierSentinel-program"
    old.mkdir()
    (old / "api.key").write_text("k", encoding="ascii")
    program.mkdir()
    purge(tmp_path)
    assert old.is_dir()
    program.rmdir()
    purge(tmp_path)
    assert not old.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows paths")
def test_setup_also_ends_what_the_dashboards_started(tmp_path):
    # the PowerShell of an ended dashboard keeps the program's folder in use
    script = tmp_path / "family.ps1"
    script.write_text("""
. (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP -Names 'Get-OurChildren')
$dest = 'C:\\pf\\FirewallMate'; $oldDest = 'C:\\pf\\ZeroTierSentinel'
function Get-CimInstance {
    foreach ($row in @(12, 11, 150, 'C:\\win\\powershell.exe'), @(11, 10, 101, 'C:\\py\\pythonw.exe'),
                     @(10, 1, 100, 'C:\\pf\\zerotiersentinel\\.venv\\Scripts\\pythonw.exe'),
                     @(13, 11, 50, 'C:\\win\\powershell.exe'), @(14, 1, 160, 'C:\\win\\powershell.exe'),
                     @($PID, 11, 200, 'C:\\win\\powershell.exe'), @(15, 1, 1, $null)) {
        [pscustomobject]@{ ProcessId = $row[0]; ParentProcessId = $row[1]; ExecutablePath = $row[3]
                           CreationDate = (Get-Date '2026-01-01').AddSeconds($row[2]) }
    }
}
(@(Get-OurChildren) | ForEach-Object { $_.ProcessId }) -join ','
""", encoding="ascii")
    env = dict(os.environ, ZTS_LOADER=str(ROOT / "tests" / "ps" / "Import-Functions.ps1"),
               ZTS_SETUP=str(ROOT / "setup.ps1"))
    proc = subprocess.run([core.POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=60, check=False)
    assert proc.stdout.strip() == "10,11,12", proc.stderr


def test_a_setup_that_fails_leaves_the_tasks_of_one_program_only():
    text = (ROOT / "setup.ps1").read_text(encoding="ascii")
    trap = text[text.index("\ntrap {"):text.index("$sys32 = ")]
    order = [trap.index(part) for part in ("$script:oldInUse", "Unregister-ScheduledTask", "'ZeroTier Sentinel' -Err")]
    assert order == sorted(order)
    assert "elseif ($script:updating)" in trap
    assert text.count("$registered += ") == 3 and text.count("Register-ScheduledTask @") == 1
    # the folder alone does not decide which state counts
    assert "if ($oldInUse -and (Test-LockedDir $oldDataDir) -and (Test-LockedDir $dataDir)" in text


@pytest.mark.skipif(os.name != "nt", reason="elsewhere a folder in use can be deleted")
@pytest.mark.parametrize("ends", [True, False])
def test_the_zip_setup_waits_for_a_program_that_still_holds_the_old_folder(tmp_path, ends):
    """Its waiting is replaced, so that no clock counts: the program that holds the folder ends at the third look."""
    old = tmp_path / "ZeroTierSentinel"
    old.mkdir()
    script = tmp_path / "remove.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        ". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP -Names 'Remove-OldProgram', 'Remove-Tree', 'Say')\n"
        "function Get-OldTasks { }\n"
        "function Test-AdminOnlyPath($path) { $true }\n"
        "$script:looks = 0; $oldDest = $env:ZTS_OLD\n"
        "$holder = Start-Process $env:ComSpec -ArgumentList '/c echo here > ..\\here.txt & pause' "
        "-WorkingDirectory $oldDest -WindowStyle Hidden -PassThru\n"
        "while (-not [IO.File]::Exists(\"$oldDest\\..\\here.txt\")) { [Threading.Thread]::Sleep(20) }\n"
        "function Start-Sleep {\n"
        "  $script:looks++\n"
        "  if ($env:ZTS_ENDS -and $script:looks -eq 3) { $holder.Kill(); $holder.WaitForExit() }\n"
        "}\n"
        "try { Remove-OldProgram; \"looks $script:looks\" }\n"
        "finally { if (-not $holder.HasExited) { $holder.Kill() } }\n",
        encoding="ascii")
    env = dict(os.environ, ZTS_LOADER=str(ROOT / "tests" / "ps" / "Import-Functions.ps1"),
               ZTS_SETUP=str(ROOT / "setup.ps1"), ZTS_OLD=str(old), ZTS_ENDS="1" if ends else "")
    proc = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=120, env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert ("removed program" in proc.stdout and not old.exists()) is ends
    assert ("NOT removed completely" in proc.stdout) is not ends
    assert ends or "looks 19" in proc.stdout
