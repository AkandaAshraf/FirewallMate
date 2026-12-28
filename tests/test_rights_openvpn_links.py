"""The elevated collector reads OpenVPN configs from the user's own folders. A
link must not lead it elsewhere, wherever on the way it was put: at the file,
at the config folder, or at the OpenVPN folder above that.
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
         "'Test-NoLinkBetween', 'Read-OvpnFolder'")


def user_folder_call():
    """The collector's own call for the user's config folder, with the folder it starts from replaced."""
    found = re.search(r"^ *(?:if \(\$env:USERPROFILE\) \{ )?(Read-OvpnFolder \(Join-Path \S+ 'OpenVPN\\config'\).*?)"
                      r"(?: \})?$", COLLECT, re.MULTILINE)
    return re.sub(r"\$(env:USERPROFILE|homeDir)", "$env:ZTS_HOME", found[1])


def read(home):
    script = (f"$ErrorActionPreference = 'Stop'; $errors = [ordered]@{{}}; $ovpnExtensions = @('.ovpn'); "
              f". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_COLLECT -Names {NAMES}); "
              f"$openvpnConfigs = NewList; {user_folder_call()}; "
              "[ordered]@{ names = @($openvpnConfigs | ForEach-Object { $_.name }); errors = $errors } | "
              "ConvertTo-Json -Compress")
    env = dict(os.environ, ZTS_LOADER=str(ROOT / "tests" / "ps" / "Import-Functions.ps1"),
               ZTS_COLLECT=str(ROOT / "ztmon" / "collect.ps1"), ZTS_HOME=str(home))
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
def test_a_plain_folder_is_read_even_in_a_home_that_was_moved(folders, tmp_path):
    home, _ = folders
    (home / "OpenVPN" / "config").mkdir(parents=True)
    (home / "OpenVPN" / "config" / "mine.ovpn").write_text("client\n", encoding="ascii")
    assert read(home) == {"names": ["mine"], "errors": {}}
    link_folder(tmp_path / "moved", home)                   # C:\Users on another drive is the administrator's doing
    assert read(tmp_path / "moved")["names"] == ["mine"]
    assert read(tmp_path / "nobody") == {"names": [], "errors": {}}


def test_whose_folders_they_are_is_not_asked_of_a_variable():
    assert not re.search(r"\$env:(USERPROFILE|APPDATA)\b", COLLECT, re.I)
