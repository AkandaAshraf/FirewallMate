"""What administrator rights must not do for an ordinary program or account:
load a library from where a variable points, delete or write on the desktop of
the account, write PowerShell's own list there, and leave a key valid that
another account has read.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_install_hardening import HELPERS, powershell
from test_install_steps import SID, pc, windows  # noqa: F401

from ztmon import core, install
from ztmon import open as opener

ROOT = Path(__file__).resolve().parent.parent
OTHER = "S-1-5-21-1111111111-2222222222-3333333333-1002"
SOCKET = "import socket; socket.socket().close(); print('opened')"


# ------------------------------------------------------ where Windows is
@windows
def test_a_socket_opens_whatever_the_variable_says_windows_is(tmp_path):
    planted = dict(os.environ, SYSTEMROOT=str(tmp_path / "planted"), WINDIR=str(tmp_path / "planted"))

    def run(code):
        return subprocess.run([sys.executable, "-c", code], capture_output=True, encoding="utf-8", errors="replace",
                              timeout=60, env=planted)
    if run(SOCKET).returncode == 0:
        pytest.skip("this Windows does not look for its socket library by the variable")
    clean = f"import runpy; runpy.run_path({str(ROOT / 'ztmon' / 'clean_start.py')!r}); import os; "
    done = run(clean + SOCKET + "; print('|'.join(os.environ[n] for n in ('SystemRoot', 'windir', 'ComSpec')))")
    assert done.stdout.startswith("opened"), done.stderr[-300:]
    windows_is = str(core._known_folder("Windows")).lower()
    assert done.stdout.lower().split("\n")[1] == f"{windows_is}|{windows_is}|{windows_is}\\system32\\cmd.exe"


@windows
def test_setup_corrects_the_same_variables_before_it_starts_python():
    out = powershell("-Command", core.PS_MODULE_PATH + "; "
                     f". (& '{HELPERS / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' "
                     "-Names 'Clear-PythonEnvironment'); $env:SystemRoot = 'D:\\planted'; $env:windir = 'D:\\planted'; "
                     "$env:ComSpec = 'D:\\planted\\x.exe'; Clear-PythonEnvironment; "
                     "\"$env:SystemRoot|$env:windir|$env:ComSpec\"")
    windows_is = str(core._known_folder("Windows")).lower()
    assert out.strip().lower() == f"{windows_is}|{windows_is}|{windows_is}\\system32\\cmd.exe"


# ------------------------------------------------- PowerShell's own list
@windows
def test_powershell_keeps_no_list_of_modules():
    """Whoever holds such a file, and any program that may read it can, makes each PowerShell wait that starts then."""
    assert core.powershell_env()["PSModuleAnalysisCachePath"] == "nul"
    before = set(core.DATA.iterdir())
    # it would be written some seconds after a module was looked for, by a thread of its own
    done = core.run_powershell("Get-Command Get-NetFirewallRule | Out-Null; Get-Module -ListAvailable | Out-Null; "
                               "Start-Sleep 12; [bool](Get-Command Get-NetTCPConnection)", timeout=120)
    assert done.stdout.strip() == "True" and set(core.DATA.iterdir()) == before


@pytest.mark.parametrize("name", ["setup.ps1", "restart.ps1", "harden.ps1", "launch.ps1"])
def test_scripts_run_by_hand_keep_no_list_at_all(name):
    text = (ROOT / name).read_text(encoding="ascii")
    first = next(line for line in text[text.index("$env:PSModulePath"):].splitlines()[1:]
                 if line.strip() and not line.startswith("#"))
    assert first == "$env:PSModuleAnalysisCachePath = 'nul'"


# ---------------------------------------------- the desktop of the account
def test_nothing_with_administrator_rights_touches_the_desktop_of_an_account():
    setup, made = ((ROOT / name).read_text(encoding="ascii") for name in ("setup.ps1", "ztmon/install.py"))
    assert re.findall(r"GetFolderPath\('(\w*Desktop\w*)'\)", setup) == ["CommonDesktopDirectory"]
    assert "[string]$DesktopDir" not in setup and ".lnk" not in made and "Shell Folders" not in made


@pytest.fixture
def desktops(tmp_path, monkeypatch):
    mine, shared = tmp_path / "mine", tmp_path / "shared"
    mine.mkdir()
    shared.mkdir()
    (shared / "FirewallMate.lnk").write_bytes(b"new")
    monkeypatch.setattr(opener, "elevated", lambda: False)
    monkeypatch.setattr(core, "_known_folder", {"Desktop": mine, "CommonDesktop": shared}.get)
    (mine / "ZeroTier Sentinel.lnk").write_bytes(b"L\0" + "-File x\\Launch.ps1".encode("utf-16-le"))
    (mine / "FirewallMate.lnk").write_bytes(b"L\0\0" + b"-File x\\launch.ps1 -App sentinel")
    (mine / "Active Sessions.lnk").write_bytes("somebody's own".encode("utf-16-le"))
    (mine / "Other.lnk").write_bytes(b"launch.ps1")
    return mine, shared


def left(folder):
    return sorted(path.stem for path in folder.iterdir())


def test_the_first_start_removes_the_old_shortcuts_and_no_other(desktops):
    mine, _ = desktops
    opener.tidy_desktop()
    opener.tidy_desktop()
    assert left(mine) == ["Active Sessions", "Other"]


@pytest.mark.parametrize("why", ["administrator", "no new shortcut", "unknown"])
def test_the_old_shortcuts_stay_when_it_is_not_the_moment(desktops, monkeypatch, why):
    mine, shared = desktops
    if why == "administrator":
        monkeypatch.setattr(opener, "elevated", lambda: True)
    elif why == "no new shortcut":
        (shared / "FirewallMate.lnk").unlink()
    else:
        monkeypatch.setattr(core, "_known_folder", lambda name: None)
    opener.tidy_desktop()
    assert len(left(mine)) == 4


def test_the_board_opens_even_if_a_shortcut_cannot_be_removed(desktops, monkeypatch):
    monkeypatch.setattr(Path, "unlink", lambda self: (_ for _ in ()).throw(PermissionError()))
    monkeypatch.setattr(opener, "open_board", lambda name: "")
    monkeypatch.setattr(sys, "argv", ["open", "sentinel"])
    assert opener.main() == 0


# ------------------------------------------ a key that another account has read
def test_installing_for_another_account_makes_new_keys(pc, capsys):  # noqa: F811
    install.install(pc.new)
    for name in ("api.key", "helper.key", "allowlist.json"):
        (pc.state / name).write_text("kept", encoding="ascii")
    install.install(pc.new)                                # an update for the same account
    assert (pc.state / "api.key").is_file() and (pc.state / "helper.key").is_file()
    assert "new one is made" not in capsys.readouterr().out
    pc.others.add(pc.state)
    install.install(pc.new)
    assert [f.name for f in pc.state.iterdir()] == ["allowlist.json"]
    assert "another Windows account could read the access key" in capsys.readouterr().out


def test_the_key_of_the_old_program_is_not_carried_over_to_another_account(pc):  # noqa: F811
    pc.with_old_program()
    pc.others.add(pc.old_state)
    install.install(pc.new)
    assert (pc.state / "allowlist.json").is_file() and not (pc.state / install.KEY).exists()


@windows
def test_who_can_read_a_folder_is_asked_of_windows(tmp_path, monkeypatch):
    _, me = install.desktop_account()
    monkeypatch.setattr(install, "sddl_of", install._same_words)
    mine = install.locked_sddl(me)
    assert not install.read_by_others(mine, me)
    assert install.read_by_others(mine, OTHER) and install.read_by_others(install.locked_sddl(SID), me)
    assert install.read_by_others(mine + "(A;OICI;FR;;;WD)", me)      # everyone
    assert not install.read_by_others(install.locked_sddl("S-1-5-21-1-2-3-500"), "S-1-5-21-1-2-3-500")
    monkeypatch.setattr(install, "sddl_of", lambda path: "")
    assert install.read_by_others(mine, me)                           # not known counts as yes


@windows
def test_setup_asks_the_same(tmp_path):
    (tmp_path / "state").mkdir()
    for name in ("api.key", "helper.key", "kept.json"):
        (tmp_path / "state" / name).write_text("x", encoding="ascii")
    names = "'Get-LockedAcl','Test-ReadByOthers','Remove-Keys'"
    out = powershell("-Command", core.PS_MODULE_PATH + "; $isAdmin = $false; function Say($t, $c) { }; "
                     f". (& '{HELPERS / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' -Names {names}); "
                     "$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name; "
                     f"$d = '{tmp_path / 'state'}'; "
                     "[IO.Directory]::SetAccessControl($d, (Get-LockedAcl $me)); "
                     "$a = Test-ReadByOthers $d $me; $b = Test-ReadByOthers $d 'NT AUTHORITY\\LOCAL SERVICE'; "
                     "$c = Test-ReadByOthers $d 'no such account'; "
                     "$acl = Get-LockedAcl $me; $acl.AddAccessRule((New-Object "
                     "Security.AccessControl.FileSystemAccessRule($me, 'FullControl', "
                     "'ContainerInherit, ObjectInherit', 'None', 'Allow'))); "
                     "[IO.Directory]::SetAccessControl($d, $acl); Remove-Keys $d; \"$a $b $c\"")
    assert out.split() == ["False", "True", "True"]
    assert [f.name for f in (tmp_path / "state").iterdir()] == ["kept.json"]


@windows
def test_setup_leaves_an_update_with_the_account_it_belongs_to(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    start = setup.index("# Whose it is.")
    block = setup[start:setup.index("Stop-Dashboards", start)]
    guest = install.look_up("LG")[1]
    script = tmp_path / "owner.ps1"
    script.write_text(f"""{core.PS_MODULE_PATH}
$ErrorActionPreference = 'Stop'; $isAdmin = $false
. (& '{HELPERS / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' `
    -Names 'Get-LockedAcl', 'Test-LockedDir', 'Get-StateOwner')
function Say($text, $colour) {{ }}
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$stateOwners = 'S-1-5-18', 'S-1-5-32-544', $me.User.Value      # unelevated, the folder is the tester's own
$other = (New-Object Security.Principal.SecurityIdentifier '{guest}').Translate([Security.Principal.NTAccount]).Value
$dataDir = $oldDataDir = '{state}'
function Try-It($reader, $updating, $oldInUse) {{
    [IO.Directory]::SetAccessControl($dataDir, (Get-LockedAcl $reader))
    $ForUser = $me.Name
    {block}
    if ($askedFor -ne $me.Name) {{ 'wrong' }}
    if ($ForUser -eq $me.Name) {{ 'mine' }} elseif ($ForUser -eq $other) {{ 'theirs' }} else {{ $ForUser }}
}}
Try-It $other $true $false; Try-It $other $false $true; Try-It $other $false $false; Try-It $me.Name $true $true
[void](& icacls $dataDir /grant "*$($me.User.Value):(OI)(CI)F")
""", encoding="utf-8-sig")
    out = powershell("-File", str(script))
    # an update of either program; not after an uninstall; and nothing to say when it is theirs already
    assert out.split() == ["theirs", "theirs", "mine", "mine"]


def test_setup_makes_new_keys_before_it_lets_the_new_account_in():
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    main = setup[setup.index("# --- state folder ---"):]
    check = "if (Test-ReadByOthers $dataDir $ForUser) { Remove-Keys $dataDir }"
    assert main.index(check) < main.index("Protect-DataDir")
    assert "if ($count -and (Test-ReadByOthers $oldDataDir $ForUser)) { Remove-Keys $dataDir }" in main


@windows
def test_launch_removes_the_same_shortcuts():
    text = (ROOT / "launch.ps1").read_text(encoding="ascii")
    for name in opener.OLD_LINKS:
        assert f"'{name}'" in text
    assert text.index("if (-not $isAdmin -and") < text.index("[IO.File]::Delete($link)")
    assert shutil.which("powershell")
