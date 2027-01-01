"""Where Windows and its programs are is asked of Windows, never of variables
that an ordinary program can set: the collector and restart.ps1 run elevated,
and which folder a program is in decides whether the AI is asked about it.
"""
import json
import re
import sys
from pathlib import Path

import pytest

from ztmon import core, etw, flows

ROOT = Path(__file__).resolve().parent.parent


def code(name):
    """A script without its comments."""
    lines = (ROOT / name).read_text(encoding="ascii").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


SET = "$env:SystemRoot = $env:windir = [IO.Path]::GetDirectoryName([Environment]::SystemDirectory)\n"


@pytest.mark.parametrize("name, sets", [("ztmon/collect.ps1", False), ("setup.ps1", True), ("harden.ps1", True),
                                        ("restart.ps1", True), ("launch.ps1", True)])
def test_elevated_scripts_do_not_ask_a_variable_where_windows_is(name, sets):
    """Those that somebody starts set these variables to what Windows says, before anything reads them. The collector
    gets them that way (core.powershell_env)."""
    before, found, after = code(name).partition(SET)
    assert bool(found) is sets and not re.search(r"\$\{?env:(SystemRoot|windir)\b", before, re.I)
    assert not re.search(r"\$\{?env:(SystemRoot|windir)\b\}?\s*=", after, re.I)


@pytest.mark.integration
@pytest.mark.skipif(sys.platform != "win32", reason="Windows PowerShell only")
def test_the_name_of_this_pc_is_not_what_a_variable_says():
    """How bad a failed sign-in is depends on whether it came from another PC's name."""
    [name] = re.findall(r"^  host = (.+)$", code("ztmon/collect.ps1"), re.M)
    done = core.run_powershell("ConvertTo-Json -Compress ([ordered]@{\n  host = " + name
                               + "\n  variable = $env:COMPUTERNAME\n  windows = [Net.Dns]::GetHostName()\n})",
                               {"COMPUTERNAME": "ANOTHER-PC"}, timeout=60)
    said = json.loads(done.stdout)
    assert said["variable"] == "ANOTHER-PC"             # the trap was set
    assert said["host"].upper() == said["windows"][:15].upper()


def test_the_collector_starts_windows_programs_by_full_path():
    text = code("ztmon/collect.ps1")
    assert not re.search(r"[(@{;|]\s*(netsh|auditpol)(\.exe)?\s", text)
    assert text.count("& $netshExe ") == 2 and text.count("& $auditpolExe ") == 1
    assert re.search(r"\$sys32 = \[Environment\]::GetFolderPath\('System'\)", text)


@pytest.mark.parametrize("name", ["APPDOMAIN_MANAGER_ASM", "APPDOMAIN_MANAGER_TYPE", "PSModuleAnalysisCachePath"])
def test_powershell_is_not_handed_more_variables_that_load_or_write(monkeypatch, name):
    monkeypatch.setenv(name, "planted")
    given = {key.upper(): value for key, value in core.powershell_env().items()}
    # the last one has a value of ours: the state folder, see test_rights_keys_and_desktop.py
    assert "planted" not in given.values() and (name.startswith("PS") or name.upper() not in given)


def test_a_folder_does_not_become_windows_by_setting_a_variable(monkeypatch):
    for name in ("SystemRoot", "windir", "ProgramFiles"):
        monkeypatch.setenv(name, "D:\\planted")
    assert etw.describe("D:\\planted\\svchost.exe") == ("svchost", "another folder")
    assert etw.describe("C:\\Windows\\System32\\svchost.exe") == ("svchost", "windows")


@pytest.mark.parametrize("folder", ["Temp", "Tasks", "tracing", "System32\\spool\\drivers\\color",
                                    "SysWOW64\\Tasks", "System32\\Tasks_Migrated",
                                    "System32\\Microsoft\\Crypto\\RSA\\MachineKeys"])
def test_a_copy_in_a_windows_folder_anybody_can_write_is_not_windows_own(folder):
    name, kind = etw.describe(f"C:\\Windows\\{folder}\\svchost.exe")
    assert (name, kind) == ("svchost", "user-writable folder")
    group = {"program": name, "folder": kind, "direction": "out", "protocol": "udp", "port": 53, "network": "internet",
             "guessed": False}
    assert flows.by_rule(group) == ""                       # so the AI is asked about it
    assert flows.by_rule({**group, "folder": "windows"})    # which it is not for Windows' own
