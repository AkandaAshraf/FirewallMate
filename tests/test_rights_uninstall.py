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
    names = re.findall(r"^function (Show-\S+|Get-SwitchedOffRules|Remove-Tree|Say)\b", SETUP, re.MULTILINE)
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
                          capture_output=True, text=True, timeout=60, env=env)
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
def test_what_stays_is_named(tmp_path, state):
    aside = tmp_path / "FirewallMate.set-aside-20260101-000000-abcdef01"
    aside.mkdir()
    out = purge(tmp_path)
    assert aside.name in out and aside.is_dir()
    assert "%APPDATA%\\FirewallMate" in out and "%LOCALAPPDATA%\\FirewallMate" in out and "PC\\sam" in out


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
