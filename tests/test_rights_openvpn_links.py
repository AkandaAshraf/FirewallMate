"""The elevated collector reads OpenVPN configs from the user's own folders. A
link must not lead it elsewhere, wherever on the way it was put: at the file,
at the config folder, or at a folder above that.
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
COLLECT = (ROOT / "ztmon" / "collect.ps1").read_text(encoding="ascii")
SHELL = core.POWERSHELL if os.name == "nt" else shutil.which("pwsh")

NAMES = ("'NewList', 'AsArray', 'Note', 'Note-LeftOut', 'Split-OvpnLine', 'Read-OvpnText', 'Read-OvpnFile', "
         "'Test-NoLinkBetween', 'Test-Below', 'Read-OvpnFolder'")


def user_folder_call():
    """The collector's own call for the user's config folder, with the folder it starts from replaced."""
    found = re.search(r"^ *(?:if \(\$env:USERPROFILE\) \{ )?(Read-OvpnFolder \(Join-Path \S+ 'OpenVPN\\config'\).*?)"
                      r"(?: \})?$", COLLECT, re.MULTILINE)
    return re.sub(r"\$(env:USERPROFILE|homeDir)", "$env:ZTS_HOME", found[1])


def connect_call():
    """The collector's own lines for OpenVPN Connect's profiles, with the two folders it asks Windows for replaced."""
    found = re.search(r"^  if \(Test-Below \$roaming \$homeDir\) \{\n.*?^  \}", COLLECT, re.MULTILINE | re.DOTALL)
    folders = "$homeDir = $env:ZTS_HOME; $roaming = $env:ZTS_ROAMING; "
    return folders + found[0]


def read(home, call=None, roaming=""):
    script = (f"$ErrorActionPreference = 'Stop'; $errors = [ordered]@{{}}; $ovpnExtensions = @('.ovpn'); "
              f"$ovpnSkipped = $false; "
              f". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_COLLECT -Names {NAMES}); "
              f"$openvpnConfigs = NewList; {call or user_folder_call()}; "
              "[ordered]@{ names = @($openvpnConfigs | ForEach-Object { $_.name }); errors = $errors; "
              "skipped = $ovpnSkipped } | "
              "ConvertTo-Json -Compress")
    env = dict(os.environ, ZTS_LOADER=str(ROOT / "tests" / "ps" / "Import-Functions.ps1"),
               ZTS_COLLECT=str(ROOT / "ztmon" / "collect.ps1"), ZTS_HOME=str(home), ZTS_ROAMING=str(roaming))
    proc = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


def link_folder(link, target):
    if os.name == "nt":                                     # a junction: any account can make one
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True,  # noqa: S607
                       capture_output=True)
    else:
        link.symlink_to(target, target_is_directory=True)


@pytest.fixture
def folders(tmp_path):
    other = tmp_path / "another-account" / "OpenVPN"
    (other / "config").mkdir(parents=True)
    (other / "config" / "theirs.ovpn").write_text("client\nremote vpn.example.net 1194\n", encoding="ascii")
    home = tmp_path / "me"
    home.mkdir()
    return home, other


needs_powershell = pytest.mark.skipif(not SHELL, reason="needs PowerShell")


@needs_powershell
def test_a_link_above_the_config_folder_is_not_followed(folders):
    home, other = folders
    link_folder(home / "OpenVPN", other)
    out = read(home)
    assert out["names"] == [] and "through a link" in out["errors"]["openvpnConfigs"]       # and it says so


@needs_powershell
@pytest.mark.parametrize("swapped", [True, False])
def test_a_folder_that_becomes_a_link_just_before_the_file_is_opened_is_noticed(folders, swapped):
    home, other = folders
    (home / "OpenVPN" / "config").mkdir(parents=True)
    (home / "OpenVPN" / "config" / "theirs.ovpn").write_text("client\n", encoding="ascii")
    kind = "Junction" if os.name == "nt" else "SymbolicLink"
    swap = (f"[IO.Directory]::Move('{home / 'OpenVPN' / 'config'}', '{home / 'before'}'); "
            f"[void](New-Item -ItemType {kind} -Path '{home / 'OpenVPN' / 'config'}' -Value '{other / 'config'}')")
    call = ("$look = ${function:Test-NoLinkBetween}; $script:looked = 0; "
            "function Test-NoLinkBetween([string]$base, [string]$path) { $fine = & $look $base $path; "
            f"if ($path -like '*.ovpn' -and ++$script:looked -eq 1 -and ${swapped}) {{ {swap} }}; $fine }}; "
            f"{user_folder_call()}; $errors['lines'] = ConvertTo-Json -Compress -Depth 5 $openvpnConfigs[0].lines")
    out = read(home, call)
    assert out["names"] == ["theirs"] and "vpn.example.net" not in out["errors"]["lines"]
    assert ("became a link" in out["errors"].get("openvpnConfigs", "")) is swapped      # and it says so
    assert ("client" in out["errors"]["lines"]) is not swapped


@needs_powershell
def test_a_plain_folder_is_read_even_in_a_home_that_was_moved(folders, tmp_path):
    home, _ = folders
    (home / "OpenVPN" / "config").mkdir(parents=True)
    (home / "OpenVPN" / "config" / "mine.ovpn").write_text("client\n", encoding="ascii")
    assert read(home) == {"names": ["mine"], "errors": {}, "skipped": False}
    link_folder(tmp_path / "moved", home)                   # C:\Users on another drive is the administrator's doing
    assert read(tmp_path / "moved")["names"] == ["mine"]
    assert read(tmp_path / "nobody") == {"names": [], "errors": {}, "skipped": False}


@pytest.mark.skipif(os.name != "nt", reason="paths of Windows")
@pytest.mark.parametrize("link, end", [("x", ""), ("AppData", "Roaming"), ("a\\b", ""), ("a\\b", "c\\Roaming\\")])
def test_a_link_anywhere_above_the_profiles_of_openvpn_connect_is_not_followed(tmp_path, link, end):
    other, home = tmp_path / "another-account", tmp_path / "me"
    for name, folder in (("theirs", other / end), ("mine", home / "Plain" / "Roaming")):
        (folder / "OpenVPN Connect" / "profiles").mkdir(parents=True)
        (folder / "OpenVPN Connect" / "profiles" / f"{name}.ovpn").write_text("client\n", encoding="ascii")
    (home / link).parent.mkdir(parents=True, exist_ok=True)
    link_folder(home / link, other)
    out = read(home, connect_call(), f"{home}\\{link}\\{end}")
    assert out["names"] == [] and "through a link" in out["errors"]["openvpnConfigs"]
    # a plain folder is read, wherever in the account's own it is, and also in a home that was moved
    link_folder(tmp_path / "moved", home)
    for place in (home, tmp_path / "moved"):
        out = read(place, connect_call(), f"{place}\\Plain\\Roaming")
        assert out == {"names": ["mine"], "errors": {}, "skipped": False}


@needs_powershell
@pytest.mark.parametrize("place, skipped", [("", False), ("a/b", False), ("a/b/c", True), ("link", True)])
def test_a_folder_that_was_passed_over_is_known(folders, place, skipped):
    """A config that runs and was not found may lie there: it is not said to be in none of the folders."""
    home, other = folders
    folder = home / "OpenVPN" / "config"
    (folder / place.replace("link", "")).mkdir(parents=True)
    if place == "link":
        link_folder(folder / place, other / "config")
    else:
        (folder / place / "mine.ovpn").write_text("client\n", encoding="ascii")
    assert read(home) == {"names": [] if skipped else ["mine"], "errors": {}, "skipped": skipped}


@needs_powershell
def test_a_config_file_that_is_a_link_is_not_read_and_that_is_said(folders):
    home, other = folders
    (home / "OpenVPN" / "config").mkdir(parents=True)
    try:
        for name in ("a.ovpn", "a.txt"):
            (home / "OpenVPN" / "config" / name).symlink_to(other / "config" / "theirs.ovpn")
    except OSError:
        pytest.skip("this account may not make a link to a file")
    out = read(home)
    assert out["names"] == [] and "is a link, so it was not read" in out["errors"]["openvpnConfigs"]


@pytest.mark.skipif(os.name != "nt", reason="paths of Windows")
@pytest.mark.parametrize("path, below", [
    (r"C:\Users\me\AppData\Roaming", True), (r"c:\USERS\Me\x", True), (r"C:\Users\me\a\..\b", True),
    (r"C:\Users\me", False), (r"C:\Users\meister\AppData", False), (r"C:\Users\me\..\other", False),
    (r"\\server\share\Users\me\x", False), (r"D:\Users\me\x", False), ("", False), ("a|b\0", False)])
def test_settings_outside_the_folder_of_the_account_are_not_read(path, below):
    script = (". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_COLLECT -Names 'Test-Below'); "
              "foreach ($end in '', '\\') { Test-Below $env:ZTS_PATH ('C:\\Users\\me' + $end) }")
    env = dict(os.environ, ZTS_LOADER=str(ROOT / "tests" / "ps" / "Import-Functions.ps1"),
               ZTS_COLLECT=str(ROOT / "ztmon" / "collect.ps1"), ZTS_PATH=path.replace("\0", "<"))
    proc = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, env=env)
    assert proc.stdout.split() == [str(below)] * 2, proc.stderr
    assert "if (Test-Below $roaming $homeDir) {" in COLLECT


def test_whose_folders_they_are_is_not_asked_of_a_variable():
    assert not re.search(r"\$env:(USERPROFILE|APPDATA)\b", COLLECT, re.I)
