"""Removing everything says what it takes away for good and what it leaves, and
deletes with administrator rights only where nobody else can plant a link.
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ztmon import core

ROOT = Path(__file__).resolve().parent.parent
SETUP = (ROOT / "setup.ps1").read_text(encoding="ascii")
SHELL = core.POWERSHELL if os.name == "nt" else shutil.which("pwsh")


def purge(tmp_path, locked=True, keep=False):
    """Run setup's own purge lines on a throwaway state folder, or with `keep` those of the plain uninstall.
    The firewall is replaced."""
    start = SETUP.index("    if ($Purge) {\n") + len("    if ($Purge) {\n")
    other = SETUP.index("\n    } else {\n", start)
    lines = SETUP[other + len("\n    } else {\n"):SETUP.index("\n    }\n", other + 1)] if keep else SETUP[start:other]
    names = re.findall(r"^function (Show-\S+|Get-OffRules|Remove-Tree|Remove-Soon|Remove-OurBlocks|Test-OurBlock"
                       r"|Say)\b", SETUP, re.MULTILINE)
    script = tmp_path / "purge.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        f". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP -Names {', '.join(repr(n) for n in names)})\n"
        f"function Test-LockedDir($path) {{ ${locked} -and [IO.Directory]::Exists($path) }}\n"
        "function Get-NetFirewallRule { }\n"
        "$dataDir = $env:ZTS_STATE; $oldDataDir = $env:ZTS_OLD_STATE; $oldDest = $env:ZTS_OLD_STATE + '-program'\n"
        f"$ForUser = 'PC\\sam'; $Purge = ${not keep}\n" + lines + "\n", encoding="ascii")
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


def uninstalled(tmp_path, *switches):
    """Run setup's whole part for removing, over a copy that the one-file installer made. Its uninstaller is replaced:
    it deletes the state if it is told to, and says nothing here, as the real one."""
    program = tmp_path / "program"
    program.mkdir()
    (program / "unins000.exe").write_text("x", encoding="ascii")
    start = SETUP.index("if ($Uninstall) {\n    Write-Host ''")
    script = tmp_path / "uninstall.ps1"
    names = re.findall(r"^function (Show-\S+|Get-OffRules|Remove-Tree|Remove-Soon|Remove-OurBlocks|Test-OurBlock"
                       r"|Say)\b", SETUP, re.MULTILINE)
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        f". (& '{ROOT / 'tests' / 'ps' / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' "
        f"-Names {', '.join(repr(n) for n in names)})\n"
        f"$dest = '{program}'; $dataDir = '{tmp_path / 'FirewallMate'}'\n"
        f"$oldDataDir = $oldDest = '{tmp_path / 'none'}'; $sys32 = '{ROOT}'\n"
        "$ForUser = 'PC\\sam'; $Uninstall = $NoPause = $true\n"
        + "".join(f"${name} = $true\n" for name in switches) +
        "function Test-LockedDir($path) { [IO.Directory]::Exists($path) }\n"
        "function Get-NetFirewallRule { }\n"
        f"function Get-RoamingFolder($account) {{ '{tmp_path}' }}\n"
        "function Start-Process($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru, [switch]$NoNewWindow) {\n"
        "  if (-not $Wait -or -not $NoNewWindow) { throw 'not like this' }\n"
        "  \"ran $(Split-Path -Leaf $FilePath) $ArgumentList\" | Out-Host\n"
        "  if ($ArgumentList -contains '/PURGE') { [IO.Directory]::Delete($dataDir, $true) }\n"
        "  [pscustomobject]@{ ExitCode = 0 }\n}\n"
        # what only an install from the zip needs, and what changes this PC
        "function Close-Windows { 'not here' }\nfunction Stop-Dashboards { 'not here' }\nfunction Remove-Item { }\n"
        "function Get-ScheduledTask { }\nfunction Unregister-ScheduledTask { }\n"
        + SETUP[start:SETUP.index("\n}\n", start) + 3], encoding="utf-8-sig")
    done = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    assert done.returncode == 0 and "not here" not in done.stdout, done.stdout + done.stderr
    return done.stdout


@needs_powershell
@pytest.mark.parametrize("purges", [True, False])
def test_setup_says_the_same_when_it_starts_the_uninstaller_of_the_installer(tmp_path, state, purges):
    """It said "Uninstalled." and nothing else, and with -Purge the record of the rules was gone too."""
    (state / "firewall-off.json").write_text('{"off": [{"displayName": "Example closed rule"}]}', encoding="ascii")
    key = tmp_path / "FirewallMate" if not purges else tmp_path / "ZeroTierSentinel"
    key.mkdir(exist_ok=True)
    (key / "claude-key.bin").write_text("x", encoding="ascii")
    out = uninstalled(tmp_path, *["Purge"] * purges)
    assert ("ran unins000.exe /SILENT /SUPPRESSMSGBOXES" + " /PURGE" * purges + "\n") in out
    assert out.count("Example closed rule") == 1 and state.exists() is not purges
    assert out.count("Example wide rule") == 1 and ("Or reinstall" in out) is not purges
    assert ("The firewall blocks you added stay ACTIVE." in out) is not purges
    assert "the Claude API key of PC\\sam is still stored" in out and "%LOCALAPPDATA%\\FirewallMate" in out
    assert out.strip().endswith("Uninstalled.")


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
def test_the_way_the_uninstaller_is_started_hands_on_how_it_ended_and_waits_for_its_copy(tmp_path):
    """What this version of PowerShell does with these switches, tried with programs of Windows."""
    [line] = [text.strip() for text in SETUP.splitlines() if "Start-Process $ownUninstaller" in text]
    copy = "import pathlib, time; time.sleep(2); pathlib.Path('done').write_text('x')"
    (tmp_path / "copy.py").write_text(copy, encoding="ascii")
    (tmp_path / "first.py").write_text(
        "import subprocess, sys; subprocess.Popen([sys.executable, '-I', 'copy.py']); sys.exit(3)", encoding="ascii")
    script = (f"$ownUninstaller = '{sys.executable}'; $how = '-I', 'first.py'\n{line}\n"
              "\"code $($run.ExitCode) $([IO.File]::Exists((Join-Path $PWD 'done')))\"")
    done = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-Command", script], cwd=tmp_path,
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    assert done.stdout.strip() == "code 3 True", done.stdout + done.stderr


def uninstalled_zip(tmp_path, hold=()):
    """The same for an install from the zip, started in the program's folder, where the README's lines for harden.ps1
    go. No clock counts, and nothing outside `tmp_path` is touched."""
    program = tmp_path / "program"
    program.mkdir()
    (program / "setup.ps1").write_text("x", encoding="ascii")
    (tmp_path / "menu").mkdir()
    (tmp_path / "menu" / "FirewallMate.lnk").write_text("x", encoding="ascii")
    (tmp_path / "FirewallMate.lnk").write_text("x", encoding="ascii")
    names = re.findall(r"^function (Show-\S+|Get-OffRules|Remove-Tree|Remove-Soon|Say)\b", SETUP, re.MULTILINE)
    start = SETUP.index("if ($Uninstall) {\n    Write-Host ''")
    script = tmp_path / "uninstall.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        f". (& '{ROOT / 'tests' / 'ps' / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' "
        f"-Names {', '.join(repr(n) for n in names)})\n"
        f"$dest = '{program}'; $dataDir = '{tmp_path / 'FirewallMate'}'; $menuDir = '{tmp_path / 'menu'}'\n"
        f"$oldDataDir = $oldDest = '{tmp_path / 'none'}'; $sys32 = '{ROOT}'; $DesktopDir = '{tmp_path}'\n"
        "$ForUser = 'PC\\sam'; $Uninstall = $Purge = $NoPause = $true; $apps = @(@{ Link = 'FirewallMate.lnk' })\n"
        "function Test-LockedDir($path) { [IO.Directory]::Exists($path) }\nfunction Test-AdminOnlyPath { $true }\n"
        f"function Get-RoamingFolder($account) {{ '{tmp_path}' }}\n"
        "function Close-Windows { }\nfunction Stop-Dashboards { }\nfunction Start-Sleep { }\n"
        "function Get-ScheduledTask { }\nfunction Unregister-ScheduledTask { }\n"
        "function Remove-Item($LiteralPath) {\n"          # never the registry of this PC
        "  if ($LiteralPath -like 'HKLM:*') { return }\n  [IO.File]::Delete($LiteralPath)\n}\n"
        "function Remove-OurBlocks { Write-Host "
        "\"blocks go, setup there: $([IO.File]::Exists(\"$dest\\setup.ps1\"))\" }\n"
        + "".join(f"$held{n} = [IO.File]::Open('{file}', 'Open', 'Read', 'ReadWrite')\n"
                  for n, file in enumerate(hold)) + SETUP[start:SETUP.index("\n}\n", start) + 3],
        encoding="utf-8-sig")
    done = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          cwd=program, capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


@pytest.mark.skipif(os.name != "nt", reason="elsewhere a folder in use can be deleted")
def test_an_uninstall_started_in_the_folder_of_the_program_removes_everything(tmp_path, state):
    """Setup kept that folder in use itself."""
    out = uninstalled_zip(tmp_path)
    assert not [name for name in ("program", "menu", "FirewallMate", "FirewallMate.lnk") if (tmp_path / name).exists()]
    assert "NOT removed" not in out and "blocks go, setup there: True" in out
    assert out.strip().endswith("Uninstalled.")


@pytest.mark.skipif(os.name != "nt", reason="elsewhere a file in use can be deleted")
@pytest.mark.parametrize("held", ["program/setup.ps1", "menu/FirewallMate.lnk", "FirewallMate.lnk",
                                  "FirewallMate/harden-log.json"])
def test_a_file_in_use_does_not_keep_an_uninstall_from_the_rest(tmp_path, state, held):
    """It stopped there. The blocks stayed on, and the setup that it said to run again was deleted already."""
    out = uninstalled_zip(tmp_path, [tmp_path / held])
    there = [name for name in ("program", "menu", "FirewallMate", "FirewallMate.lnk") if (tmp_path / name).exists()]
    assert there == [held.split("/")[0]]
    assert out.count("NOT removed") == 1 and "Delete it yourself." in out
    assert "blocks go, setup there: True" in out and "Example wide rule" in out
    assert "%LOCALAPPDATA%\\FirewallMate" in out and out.strip().endswith("Uninstalled.")


@needs_powershell
def test_the_plain_uninstall_names_the_rules_that_stay_off_too(tmp_path, state):
    (state / "firewall-off.json").write_text(json.dumps(
        {"off": [{"name": f"r{n}", "displayName": f"Card rule {n:02}"} for n in range(31)]}), encoding="utf-8")
    out = purge(tmp_path, keep=True)
    assert state.is_dir() and "Kept your alert history" in out
    assert "31 firewall rule(s) switched off on the dashboard stay off:" in out
    assert out.count("Card rule") == 30 and "Card rule 29" in out
    assert "1 firewall rule(s) switched off by harden.ps1 stay off:" in out and "Example wide rule" in out
    # both records are kept, so a new install can still switch them on
    assert "switch them on from the dashboard" in out and "restore them with harden.ps1 -Undo" in out
    assert "cannot restore them" not in out
    out = purge(tmp_path)
    assert "Card rule 29" in out and "Reinstall" not in out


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
    order = [trap.index(part) for part in ("$script:oldInUse", "Unregister-ScheduledTask", "'ZeroTier Sentinel', ")]
    assert order == sorted(order)
    assert "elseif ($script:updating -and -not $script:loose)" in trap
    assert text.count("$registered += ") == 4 and text.count("Register-ScheduledTask @") == 1
    assert text.count("\n    $loose = $true\n    throw ") == 1
    # the folder alone does not decide which state counts
    assert "if ($oldInUse -and (Test-LockedDir $oldDataDir) -and (Test-LockedDir $dataDir)" in text

# The tasks of a PC, and what the commands of Windows would do with them
STAND_IN = """
$tasks = @($env:ZTS_TASKS -split ';')
function Get-ScheduledTask($TaskName, $TaskPath, $ErrorAction) { if ($tasks -contains $TaskName) { $TaskName } }
function Start-ScheduledTask($TaskName, $ErrorAction) {
    if ($tasks -notcontains $TaskName -or $TaskName -eq $env:ZTS_OFF) { throw 'none, or switched off' }
    "start $TaskName" | Out-Host
}
function Disable-ScheduledTask($TaskName, $TaskPath, $ErrorAction) {
    if ($TaskName -eq $env:ZTS_REFUSES) { throw 'refused' }
    "off $TaskName" | Out-Host
}
function Unregister-ScheduledTask($TaskName, $TaskPath, [switch]$Confirm) { "delete $TaskName" | Out-Host }
function Test-OurTask($Name) { $tasks -contains $Name }
function Set-OnPurpose($Why) { "said on purpose $Why" | Out-Host }
$NoPause = $true
$apps = @{ Task = 'FirewallMate' }, @{ Task = 'FirewallMate Active Sessions' }
$listsTask, $guardTask, $advisorTask = 'FirewallMate Lists', 'FirewallMate Guard', 'FirewallMate Advisor'
"""
OURS = ("FirewallMate", "FirewallMate Active Sessions", "FirewallMate Lists", "FirewallMate Guard")


def failed_setup(tmp_path, state, tasks, refuses="", reason="the reason", off=""):
    text = (ROOT / "setup.ps1").read_text(encoding="ascii")
    trap = text[text.index("\ntrap {"):text.index("\n}\n", text.index("\ntrap {")) + 3]
    script = tmp_path / "trap.ps1"
    script.write_text("$ErrorActionPreference = 'Stop'" + trap + STAND_IN + state + "\nthrow 'the reason'\n",
                      encoding="utf-8-sig")       # Windows PowerShell reads a folder's name rightly only with the mark
    env = dict(os.environ, ZTS_TASKS=";".join(tasks), ZTS_REFUSES=refuses, ZTS_OFF=off)
    done = subprocess.run([core.POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script)], env=env,
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, check=False)
    assert done.returncode == 1 and f"Setup stopped: {reason}" in done.stdout, done.stdout + done.stderr
    return done.stdout, re.findall(r"^(?:start|off|delete) .+$", done.stdout, re.MULTILINE)


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
@pytest.mark.parametrize("helper", [True, False])
def test_a_setup_that_fails_starts_again_what_it_stopped(tmp_path, helper):
    has = [*OURS, "FirewallMate Advisor"] if helper else OURS
    said, ran = failed_setup(tmp_path, "$updating = $true", has)
    assert ran == ["start FirewallMate"] + ["start FirewallMate Advisor"] * helper
    assert "FirewallMate was started again." in said and "switched off" not in said
    # and nothing that was not there
    assert failed_setup(tmp_path, "$updating = $false", ())[1] == []


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
@pytest.mark.parametrize("refuses", ["", "FirewallMate"])
def test_a_setup_that_finds_a_folder_others_can_change_leaves_nothing_that_would_run_from_it(tmp_path, refuses):
    """It was started again from there, as administrator."""
    has = [*OURS, "FirewallMate Advisor"]
    said, ran = failed_setup(tmp_path, "$updating = $loose = $true", has, refuses)
    assert ran == [f"off {name}" for name in has if name != refuses]
    assert "It does not watch this PC until setup has gone well." in said and "started again" not in said
    assert ("NOT switched off: the task FirewallMate." in said) is bool(refuses)
    # the program with the old name has a folder of its own, and goes on
    said, ran = failed_setup(tmp_path, "$oldInUse = $loose = $true", ["ZeroTier Sentinel"])
    assert ran == ["start ZeroTier Sentinel"] and "FirewallMate was switched off" not in said


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
@pytest.mark.parametrize(("state", "name"), [("$updating = $true", "FirewallMate"),
                                             ("$oldInUse = $true", "ZeroTier Sentinel")])
def test_a_setup_that_fails_says_so_if_what_watched_cannot_be_started_again(tmp_path, state, name):
    """Its task can be switched off, by a setup before that failed for example. Nothing was said about it."""
    said, ran = failed_setup(tmp_path, state, [name, f"{name} Advisor"], off=name)
    assert f"{name} could not be started again, so it does not watch this PC now." in said
    assert ran == [f"start {name} Advisor"] and "was started again" not in said


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
def test_a_folder_of_the_old_program_without_its_task_does_not_keep_firewallmate_from_going_on(tmp_path):
    said, ran = failed_setup(tmp_path, "$updating = $oldInUse = $true; $registered = @('FirewallMate Guard')", OURS)
    assert ran == ["delete FirewallMate Guard", "start FirewallMate"] and "FirewallMate was started again." in said


# What setup does for the Python environment, with a stand-in for every Python that it starts
ENVIRONMENT = """
. (& '{loader}' -ScriptPath '{setup}' -Names 'Get-VenvHome', 'Remove-Tree', 'Move-Soon', 'Restore-Environment')
function Say($text) {{ }}
function Start-Sleep {{ }}
function Test-PythonRuns($exe) {{ $true }}
function Start-Python {{
    $global:LASTEXITCODE = 0
    if ($args -contains 'venv') {{
        [void][IO.Directory]::CreateDirectory("$dest\\.venv\\Lib\\site-packages\\pip")
        [IO.File]::WriteAllText("$dest\\.venv\\pyvenv.cfg", 'home = {home}')
        [IO.File]::WriteAllText("$dest\\.venv\\which", 'new')
    }}
    if ($args -contains '{fails}') {{ {then}; $global:LASTEXITCODE = 1 }}
}}
$dest = '{dest}'; $basePython = '{base}\\python.exe'; $updating = $true
"""


def make_environment(folder, home, packages=True):
    (folder / "Lib" / "site-packages" / ("flask" if packages else "pip")).mkdir(parents=True)
    (folder / "pyvenv.cfg").write_text(f"home = {home}\n", encoding="utf-8")
    (folder / "which").write_text("before", encoding="ascii")


def rebuilt(tmp_path, fails="none", then="", hold="", reason="the reason"):
    """Runs that part and what follows a failure. Another Python than before is the one to use now."""
    text = (ROOT / "setup.ps1").read_text(encoding="ascii")
    part = text[text.index("    $venv = Join-Path $dest '.venv'\n"):text.index("} finally {\n    $env:TEMP = $oldTemp")]
    for python in "$basePython", "$venvPython":
        assert f"& {python} -I " in part
        part = part.replace(f"& {python} -I ", "Start-Python -I ")
    start = ENVIRONMENT.format(loader=ROOT / "tests" / "ps" / "Import-Functions.ps1", setup=ROOT / "setup.ps1",
                               home=tmp_path / "py", base=tmp_path / "newer", dest=tmp_path / "dest", fails=fails,
                               then=then)
    said, ran = failed_setup(tmp_path, start + hold + part, OURS, reason=reason)
    there = {name: (tmp_path / "dest" / name / "which").read_text(encoding="ascii")
             for name in (".venv", ".venv-old") if (tmp_path / "dest" / name / "which").is_file()}
    return said, ran, there


@pytest.fixture
def environment(tmp_path):
    (tmp_path / "py").mkdir()
    (tmp_path / "py" / "python.exe").write_text("x", encoding="ascii")
    (tmp_path / "dest" / "ztmon").mkdir(parents=True)
    (tmp_path / "dest" / "ztmon" / "clean_start.py").write_text("x", encoding="ascii")
    make_environment(tmp_path / "dest" / ".venv", tmp_path / "py")
    return tmp_path / "dest" / ".venv"


HOLD = "$global:held = [IO.File]::Open('{}', 'Open', 'Read', 'ReadWrite')"
NO_PIP, NO_VENV = "pip could not install the dependencies", "could not create the Python environment"


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
@pytest.mark.parametrize(("fails", "reason"), [("install", NO_PIP), ("venv", NO_VENV)])
def test_a_setup_that_cannot_make_the_python_environment_leaves_the_one_before(tmp_path, environment, fails, reason):
    """It was deleted first. What was started again then could not run, and setup said that it was."""
    said, ran, there = rebuilt(tmp_path, fails, reason=reason)
    assert there == {".venv": "before"} and ran == ["start FirewallMate"]
    assert "FirewallMate was started again." in said


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
@pytest.mark.parametrize("whole", [True, False])
def test_the_python_environment_before_goes_when_the_new_one_is_finished(tmp_path, environment, whole):
    # what fails later is started with the new one, also if the one before could not run
    if not whole:
        (environment / "Lib" / "site-packages" / "flask").rmdir()
    _, ran, there = rebuilt(tmp_path)
    assert there == {".venv": "new"} and ran == ["start FirewallMate"] and (environment / "setup-done").is_file()
    assert not environment.with_name(".venv-old").exists()


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
def test_an_environment_before_that_cannot_be_deleted_never_comes_back(tmp_path, environment):
    make_environment(environment.with_name(".venv-old"), tmp_path / "py")
    (environment / "setup-done").write_text("", encoding="ascii")
    (environment / "which").write_text("newer", encoding="ascii")
    hold = HOLD.format(environment.with_name(".venv-old") / "which") + "\n"
    _, ran, there = rebuilt(tmp_path, hold=hold, reason="")           # Windows says why, in its own language
    assert there == {".venv": "newer", ".venv-old": "before"} and ran == ["start FirewallMate"]


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
def test_setup_does_not_say_that_it_runs_when_no_environment_is_whole(tmp_path, environment):
    # the new one cannot be taken away again, so the one before stays aside...
    said, ran, there = rebuilt(tmp_path, "install", HOLD.format(environment / "which"), reason=NO_PIP)
    assert not ran and "It does not watch this PC until setup has gone well." in said and "again." not in said
    assert there == {".venv": "new", ".venv-old": "before"}
    # ...and the next setup finds it there
    said, ran, there = rebuilt(tmp_path, "install", reason=NO_PIP)
    assert there == {".venv": "before"} and ran == ["start FirewallMate"]


@pytest.mark.skipif(os.name != "nt", reason="runs Windows PowerShell")
@pytest.mark.parametrize("lacks", ["its Python", "the packages"])
def test_nor_when_the_one_before_could_not_run_either(tmp_path, environment, lacks):
    if lacks == "its Python":
        (tmp_path / "py" / "python.exe").unlink()
    else:
        (environment / "Lib" / "site-packages" / "flask").rmdir()
    said, ran, there = rebuilt(tmp_path, "install", reason=NO_PIP)
    assert there == {".venv": "before"} and not ran and "FirewallMate was not started" in said


def test_a_setup_that_goes_well_switches_the_ai_helper_on_again():
    text = (ROOT / "setup.ps1").read_text(encoding="ascii")
    part = text[text.index("# --- scheduled tasks and shortcuts"):]
    asked = "if ((Test-OurTask 'ZeroTier Sentinel Advisor') -or (Test-OurTask $advisorTask)) { $Advisor = $true }"
    assert part.index(asked) < part.index("Remove-ForeignTask $t") < part.index("if ($Advisor) {")


@needs_powershell
@pytest.mark.parametrize("answer", ["asked", "another account", "refused"])
def test_a_setup_that_goes_well_says_only_what_it_knows_of_the_start(tmp_path, answer):
    """It said that FirewallMate is watching now, whatever became of the start."""
    start = SETUP.rindex("try {\n    Set-OnPurpose 'started'\n    Start-ScheduledTask -TaskName 'FirewallMate'")
    script = tmp_path / "start.ps1"
    script.write_text(                                        # an error in the stand-in stops nothing by itself
        f". (& '{ROOT / 'tests' / 'ps' / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' -Names 'Say')\n"
        "function Set-OnPurpose($Why) { }\n"
        "function Start-ScheduledTask {\n    [CmdletBinding()] param($TaskName)\n"
        f"    if ('{answer}' -eq 'refused') {{ Write-Error 'the reason' }}\n}}\n"
        f"$askedFor = 'PC\\sam'; $ForUser = '{'PC' if answer == 'another account' else 'PC' + chr(92) + 'sam'}'\n"
        + SETUP[start:SETUP.index("# Setup stopped the advisor", start)], encoding="utf-8-sig")
    done = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    assert done.returncode == 0 and "watching now" not in done.stdout, done.stdout + done.stderr
    assert ("Windows was asked to start FirewallMate." in done.stdout) is (answer != "refused")
    # the owner of another account is told above when it watches, and this one cannot open it
    assert ("Open it with its shortcut" in done.stdout) is (answer == "asked")
    assert ("Could not start FirewallMate automatically: the reason" in done.stdout) is (answer == "refused")


@pytest.mark.skipif(os.name != "nt", reason="elsewhere a folder in use can be deleted")
@pytest.mark.parametrize("ends", [True, False])
def test_the_zip_setup_waits_for_a_program_that_still_holds_the_old_folder(tmp_path, ends):
    """Its waiting is replaced, so that no clock counts: the program that holds the folder ends at the third look."""
    old = tmp_path / "ZeroTierSentinel"
    old.mkdir()
    script = tmp_path / "remove.ps1"
    script.write_text(
        "$ErrorActionPreference = 'Stop'\n"
        ". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP "
        "-Names 'Remove-OldProgram', 'Remove-Soon', 'Remove-Tree', 'Say')\n"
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
