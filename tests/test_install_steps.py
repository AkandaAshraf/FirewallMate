"""What the one-file installer does after copying the files (ztmon/install.py)."""
import io
import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from xml.etree import ElementTree

import pytest
from staging import until
from test_fwcheck_windows import hold
from test_install_hardening import HELPERS, powershell

from ztmon import alive, install, window

ROOT = Path(__file__).resolve().parent.parent
SID = "S-1-5-21-1-2-3-1001"
STRANGER = "S-1-5-21-1-2-3-1007"
FOLDER = Path(r"C:\Program Files\FirewallMate")
windows = pytest.mark.skipif(os.name != "nt", reason="needs Windows")
GOOD = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


@pytest.mark.parametrize("sddl, changed, swapped", [
    (f"O:BAD:PAI{GOOD}(A;OICI;0x1200a9;;;BU)", False, False),
    (f"O:BAG:SYD:PAI{GOOD}(A;OICIIO;GXGR;;;BU)(A;OICIIO;GA;;;CO)", False, False),
    (f"O:{install.TRUSTED_INSTALLER}D:PAI{GOOD}", False, False),
    (f"O:BAD:{GOOD}(A;OICI;FA;;;BU)", True, True),
    (f"O:BAD:{GOOD}(A;OICI;0x1301bf;;;AU)", True, True),
    (f"O:BAD:{GOOD}(A;CI;DCLCRPCR;;;BU)", True, False),              # may add, may not replace
    (f"O:BAD:{GOOD}(A;OICIIO;GW;;;WD)", True, False),
    (f"O:{SID}D:PAI{GOOD}", True, True),                              # its owner can allow itself anything
    ("O:BAD:NO_ACCESS_CONTROL", True, True),
    (f"O:BAD:{GOOD}(XA;;FA;;;WD;(x))", True, True),                   # not understood
    (f"O:BAD:{GOOD}(A;;ZZ;;;WD)", True, True),
    ("", True, True),
])
def test_who_can_change_a_folder(sddl, changed, swapped):
    assert install.can_be_changed(sddl) is changed
    assert install.can_be_changed(sddl, swap_only=True) is swapped


def test_a_state_folder_counts_as_locked_only_when_it_is():
    wanted = install.locked_sddl(SID)
    assert install.is_locked(wanted)
    assert not install.is_locked(wanted.replace("D:P", "D:"))            # inherits
    assert not install.is_locked(wanted.replace("O:BA", f"O:{SID}"))
    assert not install.is_locked(wanted.replace("0x1200a9", "0x1301bf"))
    assert not install.is_locked("")
    for bad in ("", "BU", "S-1-5-21-1)(A;;FA;;;WD"):
        with pytest.raises(install.SetupError):
            install.locked_sddl(bad)


@pytest.mark.parametrize("app", install.EVERY)
def test_tasks_start_the_installed_python_and_only_that(app):
    task = ElementTree.fromstring(install.task_xml(app, FOLDER, SID).split("\n", 1)[1])      # noqa: S314 - our own text
    at = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
    assert task.findtext(f".//{at}Command") == str(FOLDER / "python" / "pythonw.exe")
    assert task.findtext(f".//{at}Arguments").startswith(f'-E -s "{FOLDER / app.script}"')
    assert task.findtext(f".//{at}RunLevel") == ("HighestAvailable" if app.elevated else "LeastPrivilege")
    assert app.elevated == (app in (*install.APPS, install.GUARD))
    assert task.findtext(f".//{at}LogonType") == "InteractiveToken"
    assert (task.find(f".//{at}LogonTrigger") is None) == (app.delay is None)
    assert {e.text for e in task.iter(f"{at}UserId")} == {SID}
    # the download and the guard end by themselves, or are ended, and are not begun again; the others are kept running
    ends = {install.LISTS: "PT15M", install.GUARD: "PT4M"}.get(app)
    assert task.findtext(f".//{at}ExecutionTimeLimit") == (ends or "PT0S")
    assert (task.find(f".//{at}RestartOnFailure") is None) == bool(ends)
    # and the guard comes again and again, but never twice at once, so its time has to be shorter than that
    assert task.findtext(f".//{at}TimeTrigger//{at}Interval") == ("PT5M" if app is install.GUARD else None)
    assert alive.GRACE + 90 < 4 * 60 and task.findtext(f".//{at}MultipleInstancesPolicy") == "IgnoreNew"


@windows
def test_windows_takes_every_task_as_it_is_written(tmp_path):
    """It checks them and registers nothing."""
    for n, app in enumerate(install.EVERY):
        (tmp_path / f"{n}.xml").write_text(install.task_xml(app, FOLDER, "S-1-5-18"), encoding="utf-16")
    (tmp_path / "9.xml").write_text(install.task_xml(install.GUARD, FOLDER, "S-1-5-18").replace("PT5M", "5"), "utf-16")
    said = powershell("-Command", "$s = New-Object -ComObject Schedule.Service; $s.Connect(); $f = $s.GetFolder('\\'); "
                      f"foreach ($x in @(Get-ChildItem '{tmp_path}\\*.xml' | Sort-Object Name)) {{ try {{ [void]"
                      "$f.RegisterTask('fm-only-checked', [IO.File]::ReadAllText($x.FullName), 1, $null, $null, 3); "
                      "\"$($x.Name) good\" } catch { \"$($x.Name) bad\" } }")
    assert said.split("\n") == [*(f"{n}.xml good" for n in range(len(install.EVERY))), "9.xml bad"]


def test_the_zip_and_the_installer_register_the_same_tasks():
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    for app in install.APPS:
        assert f"Task = '{app.task}'" in setup and app.script in setup and app.about in setup
    assert f"$advisorTask = '{install.ADVISOR.task}'" in setup
    lists = setup[setup.index("Join-Path $dest 'fetch_lists.py'"):].split("# ---", 1)[0]
    assert f"$listsTask  = '{install.LISTS.task}'" in setup and f"'{install.LISTS.about}'" in lists
    assert "-RunLevel Limited" in lists and "Highest" not in lists and "New-ScheduledTaskTrigger" not in lists
    assert "-ExecutionTimeLimit (New-TimeSpan -Minutes 15)" in lists and "RestartCount" not in lists
    guard = setup[setup.index("Join-Path $dest 'guard.py'"):].split("# ---", 1)[0]
    assert f"$guardTask  = '{install.GUARD.task}'" in setup and f"'{install.GUARD.about}'" in guard
    assert "-RunLevel Highest" in guard and "RestartCount" not in guard and "-MultipleInstances IgnoreNew" in guard
    assert "-ExecutionTimeLimit (New-TimeSpan -Minutes 4)" in guard
    assert "-Once -At ([datetime]'2026-01-01') -RepetitionInterval (New-TimeSpan -Minutes 5)" in guard
    assert "$oldTasks   = " + ", ".join(f"'{name}'" for name in install.OLD_TASKS) in setup
    assert f"0x{install.WRITE:08X}" in setup and f"0x{install.SWAP:08X}" in setup


@pytest.fixture
def pretend_locked(monkeypatch):
    unlocked = set()
    monkeypatch.setattr(install, "locked", lambda path: path.is_dir() and path not in unlocked)
    return unlocked


def test_old_state_is_carried_over_with_the_key_last(tmp_path, pretend_locked, monkeypatch):
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    for name in ("allowlist.json", install.KEY, "events.jsonl", "zz.json"):
        (old / name).write_text(name, encoding="ascii")
    (new / "allowlist.json").write_text("already here", encoding="ascii")
    (new / "events.jsonl.copying").write_text("half", encoding="ascii")
    order = []
    real = install.shutil.copyfile
    monkeypatch.setattr(install.shutil, "copyfile", lambda a, b: (order.append(a.name), real(a, b)))
    assert install.copy_old_state(old, new) == 3
    assert order == ["events.jsonl", "zz.json", install.KEY]
    assert (new / "allowlist.json").read_text(encoding="ascii") == "already here"
    assert (new / "events.jsonl").read_text(encoding="ascii") == "events.jsonl"
    assert not list(new.glob("*.copying")) and len(list(old.iterdir())) == 4
    assert install.copy_old_state(old, new) == 0


@pytest.mark.parametrize("which", ["old", "new"])
def test_nothing_is_carried_from_or_into_a_folder_others_can_write(tmp_path, pretend_locked, which):
    for name in ("old", "new"):
        (tmp_path / name).mkdir()
    (tmp_path / "old" / install.KEY).write_text("planted", encoding="ascii")
    pretend_locked.add(tmp_path / which)
    assert install.copy_old_state(tmp_path / "old", tmp_path / "new") == 0
    assert not list((tmp_path / "new").iterdir())


@pytest.mark.parametrize("linked", ["data", "old"])
def test_no_link_is_followed_to_find_out_what_it_leads_to(tmp_path, monkeypatch, linked):
    data, old = tmp_path / "data", tmp_path / "old"
    link, moved = {"data": data, "old": old}[linked], []
    for folder in {data, old} - {link}:
        folder.mkdir()
        (folder / install.KEY).write_text("x", encoding="ascii")

    def here(ask):
        def asked(self, **more):
            assert self != link, "that goes to another computer"
            return ask(self, **more)
        return asked
    for name in ("is_dir", "exists"):
        monkeypatch.setattr(Path, name, here(getattr(Path, name)))
    monkeypatch.setattr(install, "is_link", lambda path: path == link)
    monkeypatch.setattr(install, "sddl_of", lambda path: "")
    monkeypatch.setattr(install, "is_locked", lambda sddl: True)
    monkeypatch.setattr(install, "read_by_others", lambda data, sid: False)
    monkeypatch.setattr(install, "move_aside", lambda path: moved.append(path) or tmp_path / "aside")
    for name in ("make_locked", "set_locked"):
        monkeypatch.setattr(install, name, lambda path, sid: None)
    monkeypatch.setattr(install, "_same_as_its_folder", lambda path: None)
    assert install.locked(link) is False
    if linked == "data":
        with pytest.raises(install.SetupError, match="could not be created"):
            install.prepare_state(data, old, SID, in_use=True)
        assert moved == [data]
    else:
        install.prepare_state(data, old, SID, in_use=True)
        assert moved == []


def test_only_alerts_come_from_a_folder_that_was_not_locked(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    alert = '{"ts": "2026-01-01", "kind": "note", "severity": "info"}'
    (old / "events.jsonl").write_text(f"secret line\n{alert}\n", encoding="utf-8")
    (old / install.KEY).write_text("planted", encoding="ascii")
    assert install.copy_history(old, new) is True
    marked = '{"ts": "2026-01-01", "kind": "note", "severity": "info", "unverified": true}\n'
    assert (new / "events.jsonl").read_text(encoding="utf-8") == marked
    assert [f.name for f in new.iterdir()] == ["events.jsonl"]
    assert install.copy_history(old, new) is False


NUMBER = "{0A1B2C3D-0000-4000-8000-0123456789ab}"


def written(address, title="FirewallMate Block", **other):
    said = {"Action": "Block", "Active": "TRUE", "Dir": "In", "RA6" if ":" in address else "RA4": address, **other}
    return "v2.31|" + "|".join(f"{k}={v}" for k, v in said.items()) + f"|Name={title} {address}|Desc=x|"


def test_only_our_own_block_rules_are_removed():
    rules = [("FirewallMate-Block-1", written("203.0.113.1")),
             ("FirewallMate-Block-2", "v2.31|Action=Allow|Active=FALSE|Dir=In|Name=FirewallMate Block 203.0.113.2|"),
             (NUMBER, written("203.0.113.9")), (NUMBER, written("203.0.113.8", "ZTSentinel Block")),
             (NUMBER, written("2001:db8::9")),
             (NUMBER, "v2.31|Action=Allow|Name=Something else|Desc=Name=FirewallMate Block 1|"),
             (NUMBER, "v2.31|Action=Allow|Name=My FirewallMate Block rule|")]
    assert install.block_rules(rules) == ([
        "FirewallMate Block 2001:db8::9", "FirewallMate Block 203.0.113.1", "FirewallMate Block 203.0.113.2",
        "FirewallMate Block 203.0.113.9", "ZTSentinel Block 203.0.113.8"], [])


@pytest.mark.parametrize("theirs", [
    ("my-rule", written("203.0.113.9")),
    (NUMBER, written("203.0.113.9", Action="Allow")), (NUMBER, written("203.0.113.9", Dir="Out")),
    (NUMBER, written("203.0.113.9", RA4="203.0.113.7")),
    (NUMBER, written("203.0.113.9", RA4="203.0.113.0/255.255.255.0")),
    (NUMBER, written("203.0.113.9") + "RA4=203.0.113.7|"),
    (NUMBER, "v2.31|Action=Block|Active=TRUE|Dir=In|Name=FirewallMate Block 203.0.113.9|")])
def test_a_name_that_somebody_else_uses_too_is_not_deleted_by_name(theirs):
    """netsh deletes every rule with the name, so one of theirs is enough."""
    ours = ("FirewallMate-Block-1", written("203.0.113.9"))
    for rules in [theirs], [ours, theirs], [theirs, ours]:
        assert install.block_rules(rules) == ([], ["FirewallMate Block 203.0.113.9"])


def test_only_pythons_from_our_folders_are_stopped():
    ours = (Path("/pf/FirewallMate"), Path("/pf/ZeroTierSentinel"))
    assert install.is_ours(Path("/PF/firewallmate/python/pythonw.exe"), ours)
    assert install.is_ours(Path("/pf/ZeroTierSentinel/.venv/Scripts/pythonw.exe"), ours)
    assert install.is_ours(Path("/pf/ZeroTierSentinel/.venv-old/Scripts/pythonw.exe"), ours)
    assert not install.is_ours(Path("/pf/FirewallMate2/python/pythonw.exe"), ours)
    assert not install.is_ours(Path("/Python314/python.exe"), ours)


def test_what_our_pythons_started_ends_with_them_and_nothing_else_does():
    ours = Path("/pf/FirewallMate/python/pythonw.exe")
    shell = Path("/win/powershell.exe")
    P = install.Program
    launcher, dashboard, reader = P(10, 1, ours, 100), P(11, 10, Path("/py/pythonw.exe"), 101), P(12, 11, shell, 150)
    older, stranger = P(13, 11, shell, 50), P(14, 1, shell, 160)          # 13: its parent had the number 11 before
    found = install.family([stranger, reader, older, dashboard, launcher], (Path("/pf/FirewallMate"),))
    assert found == [launcher, dashboard, reader]
    assert install.family([stranger, older], (Path("/pf/FirewallMate"),)) == []


def test_a_failed_change_starts_the_old_program_again(monkeypatch, tmp_path):
    started = []
    folders = {"ProgramFiles": tmp_path / "pf", "ProgramData": tmp_path / "pd", "System": tmp_path}
    (tmp_path / "pf" / install.OLD_NAME).mkdir(parents=True)
    (tmp_path / "pf" / install.NAME).mkdir()
    monkeypatch.setattr(install, "_folder", folders.__getitem__)
    monkeypatch.setattr(install, "admin_only", lambda path: True)
    monkeypatch.setattr(install, "desktop_account", lambda: ("PC\\sam", SID))
    monkeypatch.setattr(install, "task_runs", lambda name: "sentinel_app.py" if name in install.OLD_TASKS else "")
    monkeypatch.setattr(install, "sddl_of", lambda path: f"O:BAD:{GOOD}")
    monkeypatch.setattr(install, "stop", lambda *a: None)
    monkeypatch.setattr(install, "start", lambda name: bool(started.append(name)) or True)

    def broken(*a):
        raise install.SetupError("no")
    monkeypatch.setattr(install, "prepare_state", broken)
    with pytest.raises(install.SetupError):
        install.install(tmp_path / "pf" / install.NAME)
    assert started == ["ZeroTier Sentinel", "ZeroTier Sentinel Advisor"]
    with pytest.raises(install.SetupError, match="must be in"):
        install.install(tmp_path / "elsewhere")
    monkeypatch.setattr(install, "admin_only", lambda path: path.name != "python")
    with pytest.raises(install.SetupError, match="ordinary programs can change"):
        install.install(tmp_path / "pf" / install.NAME)


def test_no_powershell_and_no_import_that_makes_the_state_folder():
    text = (ROOT / "ztmon" / "install.py").read_text(encoding="utf-8")
    code = text[text.index("from __future__"):]
    # it may end the PowerShell that a dashboard started; it starts none itself
    assert "powershell" not in code.lower().replace('"pythonw.exe", "powershell.exe")', "").replace(
        "python and powershell, except", "").replace("the powershell that reads", "")
    assert set(re.findall(r'_tool\("([^"]+)"', code)) == {"schtasks.exe", "logman.exe", "netsh.exe"}
    ours = r"^[ \t]*(?:from \.|from ztmon|import ztmon).*?(?=  #|$)"
    assert re.findall(ours, code, re.MULTILINE) == ["from ztmon import clean_start",
                                                       "from . import alive, plain, window"]
    assert not re.findall(ours, (ROOT / "ztmon" / "alive.py").read_text(encoding="utf-8"), re.MULTILINE)
    for part in ("plain.py", "window.py"):
        assert not re.findall(ours, (ROOT / "ztmon" / part).read_text(encoding="utf-8"), re.MULTILINE), part


@windows
def test_what_windows_answers_is_understood(tmp_path):
    # read only, on real folders: no administrator needed
    pf, system = install._folder("ProgramFiles"), install._folder("System")
    assert pf.is_dir() and (system / "schtasks.exe").is_file()
    assert install.admin_only(system) and install.admin_only(pf)
    assert not install.admin_only(tmp_path) and not install.locked(tmp_path)
    assert install.sddl_of(tmp_path / "missing") == ""
    name, sid = install.desktop_account()
    assert name and re.fullmatch(r"S-1-[\d-]+", sid)
    child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    try:
        programs = install._programs()
        mine = next(p for p in programs if p.pid == child.pid)
        assert mine.parent == os.getpid() and mine.started > 0 and "python" in mine.path.name.lower()
        assert os.getpid() not in [p.pid for p in programs]
    finally:
        child.kill()
    assert install.task_runs("no such task of ours") == ""
    assert all(ident and "|" in rule for ident, rule in install._firewall_rules()[:5])


@windows
def test_it_does_nothing_without_administrator_rights():
    if install.ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("running as administrator")
    proc = subprocess.run([sys.executable, "-m", "ztmon.install", "--install"], cwd=ROOT, capture_output=True,
                          encoding="utf-8", errors="replace", timeout=60)
    assert proc.returncode == 1 and "needs administrator rights" in proc.stdout


# ------------------------------------------------- the steps, on a pretend PC
class PretendPC:
    """Program Files and ProgramData in a temporary folder; Windows' own
    programs answer from `tasks` and are written down instead of run."""

    def __init__(self, root, monkeypatch):
        self.programs, self.data = root / "pf", root / "pd"
        self.new, self.old = self.programs / install.NAME, self.programs / install.OLD_NAME
        self.state, self.old_state = self.data / install.NAME, self.data / install.OLD_NAME
        self.open_to_all, self.inherited, self.ran = set(), [], []
        self.others = set()                               # folders another account may read
        self.reader = {}                                  # who may read a locked folder, besides administrators
        self.tasks, self.refuses = {}, set()
        self.off = set()                                  # tasks that are switched off
        self.made_by = {}                                 # task -> who made it, if that was no administrator
        self.planted = {}                                 # and those that somebody makes just before Windows does
        (self.new / "python").mkdir(parents=True)
        (self.new / "python" / "pythonw.exe").write_text("x", encoding="ascii")
        self.data.mkdir()
        folders = {"ProgramFiles": self.programs, "ProgramData": self.data, "System": root}
        for name, stand_in in {
            "_folder": folders.__getitem__, "_tool": self.tool, "stop": lambda *a: self.ran.append("stop"),
            "locked": lambda path: path.is_dir() and path not in self.open_to_all,
            "admin_only": lambda path: path not in self.open_to_all,
            "desktop_account": lambda: ("PC\\sam", SID),
            "read_by_others": lambda path, sid: path in self.others,
            "sddl_of": lambda path: (f"O:{self.made_by.get(path.name, 'BA') if path.parent == root / 'Tasks' else 'BA'}"
                                     f"D:P{GOOD}(A;OICI;0x1200a9;;;{self.reader.get(path, SID)})"),
            "make_locked": self.make, "set_locked": self.reader.__setitem__, "inherit": self.inherited.append,
            "_firewall_rules": lambda: [(NUMBER, written("203.0.113.8", "ZTSentinel Block")),
                                        ("mine", written("203.0.113.7")), (NUMBER, "v2.31|Name=Other|")],
        }.items():
            monkeypatch.setattr(install, name, stand_in)
        monkeypatch.setattr(alive, "Board", lambda: SimpleNamespace(
            write=lambda **words: self.ran.append(f"stopped for {words['why']}"),
            remove=lambda: self.ran.append("signs removed")))
        if os.name != "nt":                               # what Windows says of all these: no account it knows
            monkeypatch.setattr(install, "look_up", lambda who: None)

    def make(self, path, sid):
        path.mkdir()
        self.open_to_all.discard(path)

    def tool(self, *args):
        what, name = args[1], args[args.index("/TN") + 1][1:] if "/TN" in args else ""
        self.ran.append(f"{what} {name}".strip() if name else " ".join(args))
        good = what not in self.refuses
        if what == "/Query":
            good = name in self.tasks
        elif good and what == "/Create":
            self.tasks[name] = Path(args[-1]).read_text(encoding="utf-16")
            if name in self.planted:
                self.made_by[name] = self.planted[name]
        elif good and what == "/Delete":
            del self.tasks[name]
            self.made_by.pop(name, None)
        elif good and what == "/Change":
            assert args[-1] == "/DISABLE" and name in self.tasks
            self.off.add(name)
        elif good and what == "/Run":
            good = name in self.tasks and name not in self.off
        if good and what == "/Create":
            self.off.discard(name)
        return subprocess.CompletedProcess(args, 0 if good else 1, self.tasks.get(name, ""), "refused")

    def plant(self, name, who=STRANGER):
        """An account that is no administrator makes a task with one of our names. It stays in charge of it, whatever
        is written into it later: that Windows does otherwise is not known."""
        self.tasks[name], self.made_by[name] = "sentinel_app.py advisor.py", who

    def with_old_program(self):
        (self.old / "ztmon").mkdir(parents=True)
        (self.old / "ztmon" / "core.py").write_text("x", encoding="ascii")
        os.chmod(self.old / "ztmon" / "core.py", 0o444)
        (self.old / "sentinel_app.py").write_text("x", encoding="ascii")
        self.old_state.mkdir()
        (self.old_state / install.KEY).write_text("old key", encoding="ascii")
        (self.old_state / "allowlist.json").write_text("{}", encoding="ascii")
        self.tasks.update({"ZeroTier Sentinel": "sentinel_app.py", "Active Sessions Monitor": "sessions_app.py"})


REAL_STOP = install.stop


@pytest.fixture
def pc(tmp_path, monkeypatch):
    return PretendPC(tmp_path, monkeypatch)


@pytest.mark.parametrize("where", ["sentinel_app.py", "advisor.py", "python/Lib/json.py", "ztmon", "added.py"])
def test_one_loose_file_is_enough_to_refuse(pc, monkeypatch, where):
    """The folder's own permissions say nothing about a file that was once given others."""
    for name in ("sentinel_app.py", "advisor.py", "python/Lib/json.py", "ztmon/core.py", "added.py",
                 ".venv/python.exe", ".venv-old/python.exe"):
        (pc.new / name).parent.mkdir(parents=True, exist_ok=True)
        (pc.new / name).write_text("x", encoding="ascii")
    good, loose = install.sddl_of(pc.new), pc.new / where
    # what is left of an install from the zip is not used any more
    rights = dict.fromkeys([pc.new / ".venv", pc.new / ".venv-old"], f"O:BAD:{GOOD}(A;;FA;;;WD)")
    monkeypatch.setattr(install, "sddl_of", lambda path: rights.get(path, good))
    assert install.changeable(pc.new) is None
    install.install(pc.new)
    pc.ran.clear()
    rights[loose] = f"O:BAD:{GOOD}(A;;0x1301bf;;;BU)"
    with pytest.raises(install.SetupError, match="can change " + re.escape(str(loose))):
        install.install(pc.new)
    # nothing was registered or started, now or at the next sign-in
    assert {what.split()[0] for what in pc.ran} == {"/Query", "/Change"} and pc.off == set(pc.tasks)
    # somebody else's file, whatever its list says, and a link, which nobody looked behind
    rights[loose] = "O:" + SID + good[good.index("D:"):]
    assert install.changeable(pc.new) == loose
    rights[loose] = good
    monkeypatch.setattr(install, "is_link", lambda path: path == loose)
    assert install.changeable(pc.new) == loose
    # an install from the zip runs with that Python, and looks at itself every day
    monkeypatch.setattr(install, "is_link", lambda path: False)
    (pc.new / ".venv").mkdir()                                            # the installation above took it away
    monkeypatch.setattr(install.sys, "prefix", str(pc.new / ".venv"))
    assert install.changeable(pc.new) == pc.new / ".venv"
    (pc.new / ".venv").rmdir()
    (pc.new / ".venv-old").mkdir()                                        # its setup would put that one back
    assert install.changeable(pc.new) == pc.new / ".venv-old"


@windows
def test_what_windows_says_of_a_file_of_its_own_and_of_one_of_ours(tmp_path):
    (tmp_path / "x.py").write_text("x", encoding="ascii")
    assert install.changeable(tmp_path) == tmp_path / "x.py"            # an account's own file
    windows_own = install._folder("System") / "WindowsPowerShell" / "v1.0" / "Modules" / "NetSecurity"
    assert windows_own.is_dir() and install.changeable(windows_own) is None


def test_a_first_install(pc, capsys):
    (pc.new / ".venv" / "Lib").mkdir(parents=True)                        # from an install from the zip
    (pc.new / ".venv-old" / "Lib").mkdir(parents=True)                    # whose last setup was cut off
    install.install(pc.new)
    assert set(pc.tasks) == {"FirewallMate", "FirewallMate Active Sessions", "FirewallMate Lists", "FirewallMate Guard"}
    assert "/Run FirewallMate Guard" not in pc.ran                       # Windows does, every five minutes
    assert "/Run FirewallMate Lists" not in pc.ran                       # only the dashboard starts it
    assert pc.state.is_dir() and not list(pc.state.iterdir()) and not list(pc.new.glob(".venv*"))
    assert pc.ran[-1] == "/Run FirewallMate" and not (pc.new / "task.xml").exists()
    assert capsys.readouterr().out.endswith("installed\n")


def test_the_setup_of_the_zip_goes_when_the_installer_takes_over(pc):
    (pc.new / "setup.ps1").write_text("old", encoding="ascii")
    (pc.new / "launch.ps1").write_text("old", encoding="ascii")           # what somebody pinned may still start it
    install.install(pc.new)
    assert not (pc.new / "setup.ps1").exists() and (pc.new / "launch.ps1").is_file()


def test_an_environment_of_the_zip_that_is_in_use_does_not_stop_the_new_version(pc, monkeypatch, capsys):
    """One open file in it was enough: the new version was in place, and nothing started it."""
    (pc.new / ".venv").mkdir()
    real = install.remove_tree

    def in_use(path):
        if path.name == ".venv":
            raise PermissionError(13, "in use", str(path / "python.exe"))
        real(path)
    monkeypatch.setattr(install, "remove_tree", in_use)
    monkeypatch.setattr(install.time, "sleep", lambda seconds: None)
    install.install(pc.new, advisor=True)
    assert pc.ran[-2:] == ["/Run FirewallMate", "/Run FirewallMate Advisor"]
    said = capsys.readouterr().out
    assert f"NOT removed completely: {pc.new / '.venv'} (in use: " in said and said.endswith("installed\n")


def test_zerotier_sentinel_is_replaced_and_its_state_kept(pc, capsys):
    pc.with_old_program()
    pc.tasks["ZeroTier Sentinel Advisor"] = "advisor.py"
    install.install(pc.new)
    assert (pc.state / install.KEY).read_text(encoding="ascii") == "old key"
    assert (pc.old_state / install.KEY).is_file()                         # the way back
    assert set(pc.tasks) == {"FirewallMate", "FirewallMate Active Sessions", "FirewallMate Lists",
                             "FirewallMate Guard", "FirewallMate Advisor"}
    assert not pc.old.exists()
    assert pc.ran.index("stop") < pc.ran.index("/Create FirewallMate") < pc.ran.index("/Delete ZeroTier Sentinel")
    assert "/Run FirewallMate Advisor" in pc.ran and pc.state / install.KEY in pc.inherited
    assert "carried over 2 file(s)" in capsys.readouterr().out


def belongs_to(pc) -> set:
    """The account in every task, and the one that may read the state folder."""
    return {sid for name, task in pc.tasks.items() if name not in install.OLD_TASKS
            for sid in re.findall(r"<UserId>([^<]+)<", task)} | {pc.reader[pc.state]}


# Windows writes "LG" for the local guest, an account that every Windows has
@windows
@pytest.mark.parametrize("before", ["FirewallMate", "ZeroTier Sentinel", "both"])
def test_an_update_from_another_accounts_desktop_changes_no_owner(pc, capsys, before):
    if before != "ZeroTier Sentinel":
        install.install(pc.new)
        pc.reader[pc.state] = "LG"
    if before != "FirewallMate":
        pc.with_old_program()
        pc.reader[pc.old_state] = "LG"
        if before == "both":                              # that one's folder may be anybody's
            pc.open_to_all.add(pc.old_state)
    capsys.readouterr()
    install.install(pc.new)
    [owner] = belongs_to(pc)
    assert re.fullmatch(r"S-1-5-21-[\d-]+-501", owner)
    said = [line for line in capsys.readouterr().out.splitlines() if line.startswith(install.STAYS)]
    assert len(said) == 1 and "PC\\sam" in said[0] and "uninstall" in said[0]


@pytest.mark.parametrize("reader", [SID, "S-1-5-21-1-2-3-9999", "BU", "SY"])
def test_an_update_goes_to_whoever_is_there_if_nobody_else_owns_it(pc, capsys, reader):
    # it is theirs already; or that account is gone; or the reader is no person
    install.install(pc.new)
    pc.reader[pc.state] = reader
    install.install(pc.new)
    assert belongs_to(pc) == {SID} and "stays with" not in capsys.readouterr().out


@windows
def test_after_an_uninstall_another_account_can_have_it(pc, capsys):
    install.install(pc.new)
    install.uninstall(pc.new, purge=False)
    assert not pc.tasks and "signs removed" in pc.ran
    pc.reader[pc.state] = "LG"
    install.install(pc.new)
    assert belongs_to(pc) == {SID}
    # nor does a folder count that others could have made
    pc.reader[pc.state] = "LG"
    pc.open_to_all.add(pc.state)
    install.install(pc.new)
    assert belongs_to(pc) == {SID} and "stays with" not in capsys.readouterr().out


def test_an_account_name_the_console_cannot_show_does_not_stop_the_install(monkeypatch):
    out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
    monkeypatch.setattr(sys, "stdout", out)
    install.say("for account PC\\\u041e\u043b\u044f")
    assert out.buffer.getvalue() == b"for account PC\\???\n"


def test_an_old_program_that_others_can_change_is_left_for_the_owner(pc, capsys):
    pc.with_old_program()
    pc.open_to_all.add(pc.old)
    install.install(pc.new)
    assert pc.old.is_dir() and "NOT removed: ordinary programs can change" in capsys.readouterr().out


def test_a_task_that_another_account_made_says_nothing_and_does_not_stay(pc, capsys):
    """Neither that this is an update, nor that the owner wants the AI helper, nor does its maker stay in charge."""
    names = [app.task for app in install.EVERY]
    pc.reader[pc.state] = "LG"                                      # whose the state folder was before
    make = pc.make
    for name in names:
        pc.plant(name)
    make(pc.state, STRANGER)
    pc.reader[pc.state] = "LG"
    install.install(pc.new)
    said = capsys.readouterr().out
    assert belongs_to(pc) == {SID} and "stays with" not in said and not pc.made_by
    assert install.ADVISOR.task not in pc.tasks and len(pc.tasks) == len(names) - 1
    assert said.count("that another account had made") == len(names) - 1
    # in an update only what is not ours is deleted first: the rest is the way back if it fails
    pc.plant("FirewallMate Guard")
    pc.plant("FirewallMate Advisor")
    pc.ran.clear()
    install.install(pc.new)
    assert sorted(line for line in pc.ran if line.startswith("/Delete")) == [
        "/Delete FirewallMate Advisor", "/Delete FirewallMate Guard"]
    assert not pc.made_by and install.ADVISOR.task not in pc.tasks


@pytest.mark.parametrize("how", ["not deleted", "made again"])
def test_nothing_is_started_that_another_account_is_in_charge_of(pc, how):
    pc.plant("FirewallMate Guard")
    if how == "not deleted":
        pc.refuses.add("/Delete")
    else:
        pc.planted["FirewallMate Guard"] = STRANGER
    with pytest.raises(install.SetupError, match="Delete it in Windows Task Scheduler"):
        install.install(pc.new)
    assert not any(line.startswith("/Run") for line in pc.ran)
    assert ("/Create FirewallMate Guard" in pc.ran) is (how == "made again")


def test_after_a_failure_no_task_of_another_account_is_started(pc, capsys):
    for name in ("ZeroTier Sentinel", "ZeroTier Sentinel Advisor"):
        pc.plant(name)
    pc.refuses.add("/Create")
    with pytest.raises(install.SetupError, match="refused"):
        install.install(pc.new)
    assert not any(line.startswith("/Run") for line in pc.ran) and "again" not in capsys.readouterr().out


def test_where_windows_asks_nobody_what_the_account_itself_made_is_ours(pc, monkeypatch):
    install.install(pc.new, advisor=True)
    pc.made_by = dict.fromkeys(pc.tasks, "LA")                      # as Windows writes the built-in administrator
    monkeypatch.setattr(install, "look_up", {"LA": ("PC\\admin", STRANGER)}.get)
    monkeypatch.setattr(install, "maker", lambda: STRANGER)
    pc.ran.clear()
    install.install(pc.new)
    assert not any(line.startswith("/Delete") for line in pc.ran) and install.ADVISOR.task in pc.tasks


# a task's file: that of the task itself says the same as Windows' own word for it
@windows
def test_who_made_a_task_is_read_from_its_file(tmp_path, monkeypatch):
    mine, system = tmp_path / "a task", Path(install._folder("System")) / "kernel32.dll"
    mine.write_text("x", encoding="ascii")
    monkeypatch.setattr(install, "task_runs", lambda name: "" if name == "none" else "x")
    assert install.our_task(str(mine)) and re.fullmatch(r"S-1-5-(32-544|21-[\d-]+)", install.maker())
    monkeypatch.setattr(install, "maker", lambda: STRANGER)
    ours = install.sddl_of(mine).startswith("O:BA")                 # it runs as administrator, as on GitHub
    assert install.our_task(str(mine)) is ours
    assert not install.our_task(str(system)) and not install.our_task(str(tmp_path / "gone"))
    monkeypatch.setattr(install, "task_runs", lambda name: "")
    assert not install.our_task(str(mine))
    out = powershell("-Command", f"$ErrorActionPreference = 'Stop'; . (& '{HELPERS / 'Import-Functions.ps1'}' "
                     f"-ScriptPath '{ROOT / 'setup.ps1'}' "
                     "-Names 'Test-OurTask', 'Remove-ForeignTask', 'Assert-OurTask'); "
                     "$sys32 = [Environment]::GetFolderPath('System'); $there = @{}; "
                     "function Say($what, $how) { $what }; "
                     "function Get-ScheduledTask($TaskName, $TaskPath) { if ($there[$TaskName]) { 'a task' } }; "
                     "function Unregister-ScheduledTask($TaskName, $TaskPath, [switch]$Confirm) { "
                     "if ($stuck) { throw 'refused' }; $there[$TaskName] = $false }; "
                     f"$mine = '{mine}'; $theirs = '{system}'; $there[$mine] = $there[$theirs] = $true; "
                     "\"$(Test-OurTask $mine) $(Test-OurTask $theirs) $(Test-OurTask 'none')\"; "
                     "Remove-ForeignTask 'none'; Remove-ForeignTask $mine; \"$($there[$mine])\"; Assert-OurTask $mine; "
                     "$stuck = $true; try { Remove-ForeignTask $theirs } catch { 'stopped' }; $stuck = $false; "
                     "Remove-ForeignTask $theirs; \"$($there[$theirs])\"; $there[$theirs] = $true; "
                     "try { Assert-OurTask $theirs } catch { 'stopped' }; \"$($there[$theirs])\"")
    assert out.splitlines() == ["True False False", "True", "stopped", f"removed a task {system} that another account "
                                "had made", "False", "stopped", "False"]


def test_setup_looks_at_who_made_each_task_before_and_after():
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    made = [found.start() for found in re.finditer(r"^ *Register-ScheduledTask ", setup, re.MULTILINE)]
    looks = [found.start() for found in re.finditer(r"^ *Assert-OurTask \$", setup, re.MULTILINE)]
    assert len(made) == len(looks) == 4 and setup.index("{ Remove-ForeignTask $t }") < made[0]
    assert all(one < after for one, after in zip(made, looks, strict=True)) and all(
        after < following for after, following in zip(looks, made[1:], strict=False))
    assert "$updating = Test-OurTask 'FirewallMate'\n" in setup and "$old = Test-OurTask 'ZeroTier Sentinel'\n" in setup


def test_a_task_that_windows_refuses_stops_the_install(pc):
    pc.with_old_program()
    pc.refuses.add("/Create")
    with pytest.raises(install.SetupError, match="could not register the task FirewallMate: refused"):
        install.install(pc.new)
    assert pc.ran[-1] == "/Run ZeroTier Sentinel" and pc.old.is_dir() and not (pc.new / "task.xml").exists()


def test_a_failure_half_way_leaves_only_the_old_programs_tasks(pc, monkeypatch):
    pc.with_old_program()
    real = install.register

    def second_fails(app, folder, sid):
        if app is install.APPS[1]:
            raise install.SetupError("no")
        real(app, folder, sid)
    monkeypatch.setattr(install, "register", second_fails)
    with pytest.raises(install.SetupError):
        install.install(pc.new)
    assert set(pc.tasks) == {"ZeroTier Sentinel", "Active Sessions Monitor"}
    assert pc.ran[-1] == "/Run ZeroTier Sentinel"


def test_a_failed_update_starts_firewallmate_again(pc, monkeypatch):
    install.install(pc.new)
    pc.refuses.add("/Create")
    with pytest.raises(install.SetupError):
        install.install(pc.new)
    assert pc.ran[-1] == "/Run FirewallMate" and len(pc.tasks) == 4


@pytest.mark.parametrize("old", [False, True])
def test_the_ai_helper_goes_only_when_the_owner_says_so(pc, capsys, old):
    if old:
        pc.with_old_program()
        pc.tasks[install.OLD_TASKS[2]] = "advisor.py"
    else:
        install.install(pc.new, advisor=True)
    install.install(pc.new)                                               # nobody was asked: an update keeps it
    assert install.ADVISOR.task in pc.tasks and pc.ran[-1] == "/Run FirewallMate Advisor"
    pc.ran.clear()
    capsys.readouterr()
    pc.refuses.add("/Create")                                             # an update that fails changes nothing of it
    with pytest.raises(install.SetupError):
        install.install(pc.new, advisor=False)
    assert install.ADVISOR.task in pc.tasks and pc.ran[-1] == "/Run FirewallMate Advisor"
    pc.refuses.clear()
    pc.ran.clear()
    install.install(pc.new, advisor=False)
    assert install.ADVISOR.task not in pc.tasks and len(pc.tasks) == 4 and pc.ran[-1] == "/Run FirewallMate"
    assert "removed the task FirewallMate Advisor" in capsys.readouterr().out
    install.install(pc.new)
    assert install.ADVISOR.task not in pc.tasks                           # nor does the next update bring it back


def test_the_helper_of_the_old_program_is_not_taken_over_if_the_owner_does_not_want_it(pc):
    pc.with_old_program()
    pc.tasks[install.OLD_TASKS[2]] = "advisor.py"
    install.install(pc.new, advisor=False)
    assert not {install.ADVISOR.task, *install.OLD_TASKS} & set(pc.tasks)


def test_an_ai_helper_that_cannot_be_removed_is_named(pc, capsys):
    install.install(pc.new, advisor=True)
    pc.refuses.add("/Delete")
    install.install(pc.new, advisor=False)
    said = capsys.readouterr().out
    assert "NOT removed: the task FirewallMate Advisor." in said and pc.ran[-1] == "/Run FirewallMate"


def test_a_failed_update_leaves_no_task_that_the_version_before_did_not_have(pc, monkeypatch):
    """The files are put back, so a new task would start a program that is not there, every five minutes."""
    install.install(pc.new, advisor=True)
    del pc.tasks[install.GUARD.task]
    real = install.register

    def last_fails(app, folder, sid):
        if app is install.ADVISOR:
            assert install.GUARD.task in pc.tasks
            raise install.SetupError("no")
        real(app, folder, sid)
    monkeypatch.setattr(install, "register", last_fails)
    with pytest.raises(install.SetupError):
        install.install(pc.new)
    assert install.GUARD.task not in pc.tasks and len(pc.tasks) == 4
    assert pc.ran[-2:] == ["/Run FirewallMate", "/Run FirewallMate Advisor"]


def test_a_failed_update_starts_the_ai_helper_again_too(pc):
    """The installer stops it with the rest. It stayed off until the next sign-in."""
    install.install(pc.new, advisor=True)
    pc.refuses.add("/Create")
    with pytest.raises(install.SetupError):
        install.install(pc.new)
    assert pc.ran[-2:] == ["/Run FirewallMate", "/Run FirewallMate Advisor"]
    pc.tasks.clear()                                                      # and that of the old program
    pc.with_old_program()
    pc.tasks["ZeroTier Sentinel Advisor"] = "advisor.py"
    install.remove_tree(pc.state)
    with pytest.raises(install.SetupError):
        install.install(pc.new)
    assert [what for what in pc.ran if what.startswith("/Run")][-2:] == [
        "/Run ZeroTier Sentinel", "/Run ZeroTier Sentinel Advisor"]


@pytest.mark.parametrize("fails", ["desktop_account", "old_in_use", "owner_of", "changeable", "stop"])
def test_whatever_stops_an_update_the_version_before_goes_on(pc, monkeypatch, fails):
    """The installer has stopped it by then. Some of these came before anything was started again."""
    install.install(pc.new)
    pc.ran.clear()

    def broken(*args):
        raise OSError(5, "no")
    monkeypatch.setattr(install, fails, broken)
    with pytest.raises(OSError):
        install.install(pc.new)
    assert pc.ran[-1] == "/Run FirewallMate" and not pc.off


@pytest.mark.parametrize("refuses", [False, True])
def test_a_program_others_can_change_is_switched_off_and_that_is_said(pc, capsys, refuses):
    """Its tasks stayed, and would have started it as administrator at the next sign-in, and nobody was told that
    until then nothing watched."""
    install.install(pc.new, advisor=True)
    pc.open_to_all.add(pc.new / "python")
    pc.ran.clear()
    capsys.readouterr()
    if refuses:
        pc.refuses.add("/Change")
    with pytest.raises(install.SetupError, match="must not run as administrator"):
        install.install(pc.new)
    said = capsys.readouterr().out
    assert "It does not watch this PC until it is installed again." in said and "started again" not in said
    assert not [what for what in pc.ran if what.startswith("/Run")]
    assert said.count("NOT switched off: the task ") == (5 if refuses else 0)
    assert pc.off == (set() if refuses else set(pc.tasks)) and len(pc.tasks) == 5
    # put right, the next installation switches all of them on again, the AI helper too
    pc.open_to_all.clear()
    pc.refuses.clear()
    install.install(pc.new)
    assert not pc.off and pc.ran[-2:] == ["/Run FirewallMate", "/Run FirewallMate Advisor"]


def test_the_old_program_goes_on_where_the_new_one_may_not_run(pc, capsys):
    pc.with_old_program()
    pc.open_to_all.add(pc.new)
    with pytest.raises(install.SetupError, match="must not run as administrator"):
        install.install(pc.new)
    assert pc.ran[-1] == "/Run ZeroTier Sentinel" and set(pc.tasks) == set(install.OLD_TASKS[:2]) and not pc.off
    assert "FirewallMate was switched off" not in capsys.readouterr().out


def test_an_old_folder_left_behind_never_brings_its_state_back(pc, monkeypatch, capsys):
    pc.with_old_program()

    def in_use(path):
        raise OSError(13, "in use")
    with monkeypatch.context() as busy:
        busy.setattr(install, "remove_tree", in_use)
        busy.setattr(install.time, "sleep", lambda seconds: None)
        install.install(pc.new)
    assert "NOT removed completely" in capsys.readouterr().out and "/Run FirewallMate" in pc.ran
    (pc.state / "allowlist.json").write_text("newer", encoding="ascii")
    install.install(pc.new)                                               # the next update
    assert (pc.state / "allowlist.json").read_text(encoding="ascii") == "newer"
    assert not list(pc.data.glob("*.set-aside-*")) and not pc.old.exists()


@pytest.mark.parametrize("left", ["nothing", "its folder", "a folder others can change", "a state others can write"])
def test_a_task_with_the_old_name_does_not_say_which_program_was_used(pc, monkeypatch, capsys, left):
    pc.with_old_program()
    with monkeypatch.context() as busy:
        if left != "nothing":
            busy.setattr(install, "remove_tree", lambda path: None)
        install.install(pc.new)
    (pc.state / "allowlist.json").write_text("newer", encoding="ascii")
    if left == "a folder others can change":
        pc.open_to_all.add(pc.old)
    if left == "a state others can write":
        pc.open_to_all.add(pc.old_state)
        os.utime(pc.old_state / install.KEY, (time.time() + 9999,) * 2)
    capsys.readouterr()
    for name in install.OLD_TASKS[:2]:                                    # any account can make these
        pc.tasks[name] = "sentinel_app.py"
    pc.refuses.add("/Create")
    with pytest.raises(install.SetupError):
        install.install(pc.new)
    assert pc.ran[-1] == "/Run FirewallMate"                              # what is started again after a failure
    pc.refuses.clear()
    install.install(pc.new)
    assert (pc.state / "allowlist.json").read_text(encoding="ascii") == "newer"
    assert not list(pc.data.glob("*.set-aside-*")) and install.MOVED not in capsys.readouterr().out
    assert not set(pc.tasks) & set(install.OLD_TASKS)


@pytest.mark.parametrize("since", ["used", "only installed", "its tasks were removed"])
def test_after_going_back_the_change_is_made_again_and_said(pc, capsys, since):
    install.install(pc.new)
    (pc.state / install.KEY).write_text("earlier", encoding="ascii")
    install.uninstall(pc.new, purge=False)
    time.sleep(0.05)                                                      # Windows' clock goes in steps of 16 ms
    pc.with_old_program()
    if since == "only installed":                                         # its state is from before the first change
        for file in pc.old_state.iterdir():
            os.utime(file, (1_700_000_000,) * 2)
    if since == "its tasks were removed":
        for name in install.OLD_TASKS[:2]:
            del pc.tasks[name]
    else:
        pc.refuses.add("/Create")
        with pytest.raises(install.SetupError):
            install.install(pc.new)
        assert pc.ran[-1] == "/Run ZeroTier Sentinel" and set(pc.tasks) == set(install.OLD_TASKS[:2])
        pc.refuses.clear()
    install.install(pc.new)
    assert (pc.state / install.KEY).read_text(encoding="ascii") == "old key"
    [aside] = pc.data.glob("FirewallMate.set-aside-*")
    assert (aside / install.KEY).read_text(encoding="ascii") == "earlier"
    [said] = [line for line in capsys.readouterr().out.splitlines() if line.startswith(install.MOVED)]
    assert f"kept in {pc.data} as {aside.name}" in said and "ZeroTier Sentinel was the one used last" in said


@windows
def test_setup_decides_by_the_same_things_which_program_was_used(tmp_path):
    script = tmp_path / "used.ps1"
    script.write_text(f"""$ErrorActionPreference = 'Stop'
. (& '{HELPERS / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' -Names 'Get-LastUse', 'Test-OldInUse')
function Test-AdminOnlyPath($path) {{ $open -notcontains $path }}
function Test-LockedDir($path) {{ [IO.Directory]::Exists($path) -and $open -notcontains $path }}
$root = '{tmp_path}'; $open = @()
$oldDest, $oldDataDir, $dataDir = 'pf', 'old', 'new' | ForEach-Object {{ Join-Path $root $_ }}
function Set-Times($program, $oldState, $state) {{
    [IO.Directory]::SetCreationTimeUtc($oldDest, [DateTime]"2026-01-$program")
    [IO.Directory]::SetCreationTimeUtc($dataDir, [DateTime]'2026-01-02')
    [IO.File]::SetLastWriteTimeUtc("$oldDataDir\\api.key", [DateTime]"2026-01-$oldState")
    [IO.File]::SetLastWriteTimeUtc("$dataDir\\api.key", [DateTime]"2026-01-$state")
}}
"no program: $(Test-OldInUse)"
foreach ($d in $oldDest, $oldDataDir) {{ [void][IO.Directory]::CreateDirectory($d) }}
[IO.File]::WriteAllText("$oldDataDir\\api.key", 'k')
"left empty: $(Test-OldInUse)"
[IO.File]::WriteAllText("$oldDest\\sentinel_app.py", 'x')
"first change: $(Test-OldInUse)"
[void][IO.Directory]::CreateDirectory($dataDir)
"cut short: $(Test-OldInUse)"
[IO.File]::WriteAllText("$dataDir\\api.key", 'k')
Set-Times '01' '01' '05'; "left behind: $(Test-OldInUse)"
Set-Times '01' '01' '01'; "left behind, nothing new: $(Test-OldInUse)"
Set-Times '06' '01' '05'; "back, only installed: $(Test-OldInUse)"
Set-Times '01' '07' '05'; "back, used: $(Test-OldInUse)"
$open = @($oldDataDir); "others wrote its state: $(Test-OldInUse)"
$open = @($oldDest); "others can change it: $(Test-OldInUse)"
$open = @($dataDir); "a planted new state: $(Test-OldInUse)"
""", encoding="utf-8-sig")
    said = dict(line.split(": ") for line in powershell("-File", str(script)).splitlines())
    assert said == {"no program": "False", "left empty": "False", "first change": "True", "cut short": "True",
                    "left behind": "False", "left behind, nothing new": "False", "back, only installed": "True",
                    "back, used": "True", "others wrote its state": "False", "others can change it": "False",
                    "a planted new state": "True"}
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    assert setup.count("$oldInUse = ") == 2 and "\n$oldInUse = Test-OldInUse\n" in setup


def test_an_old_task_that_cannot_be_removed_is_named(pc, capsys):
    pc.with_old_program()
    pc.refuses.add("/Delete")
    install.install(pc.new)
    assert "NOT removed: the task ZeroTier Sentinel" in capsys.readouterr().out
    with pytest.raises(install.SetupError, match="could not remove the task"):
        install.uninstall(pc.new, purge=False)


def test_uninstall_says_which_firewall_rules_stay_off(pc, capsys):
    pc.state.mkdir()
    (pc.data / "FirewallMate.set-aside-1").mkdir()
    rows = json.dumps({"disabled": [{"name": f"r{n}"} for n in range(16)]})
    (pc.state / "firewall-off.json").write_text('{"off": [{"displayName": "Demo\\u202e rule"}]}', encoding="ascii")
    (pc.state / "harden-log.json").write_text("\ufeff" + rows, encoding="utf-8")
    install.uninstall(pc.new, purge=True)
    said = capsys.readouterr().out
    assert "17 firewall rule(s) switched off" in said and "  Demo? rule\n" in said and "and 2 more" in said
    assert "NOT removed: the firewall rule ZTSentinel Block 203.0.113.8" in said and "set-aside-1" in said
    assert "NOT removed: the firewall rule FirewallMate Block 203.0.113.7. FirewallMate did not make every" in said
    (pc.state).mkdir()
    assert install.switched_off(pc.state) == []


@pytest.mark.parametrize("purge", [True, False])
def test_uninstall_names_a_block_that_was_given_another_name(pc, capsys, monkeypatch, purge):
    """netsh deletes by the name, and this one can be the name of other rules, or its word for every rule."""
    rules = [("FirewallMate-Block-1", written("203.0.113.1", "Kitchen\u202e")),
             ("FirewallMate-Block-2", "v2.31|Action=Block|Active=TRUE|Dir=In|RA4=203.0.113.2|Name=all|"),
             ("FirewallMate-Block-3", written("203.0.113.3")), ("mine", written("203.0.113.4", "Printer"))]
    monkeypatch.setattr(install, "_firewall_rules", lambda: rules)
    install.uninstall(pc.new, purge)
    said = capsys.readouterr().out
    begins = "NOT removed: the firewall rule" if purge else "The firewall rule"
    assert f"{begins} Kitchen? 203.0.113.1" in said and f"{begins} all" in said and "Printer" not in said
    assert [line for line in pc.ran if "netsh" in line] == (
        ["netsh.exe advfirewall firewall delete rule name=FirewallMate Block 203.0.113.3"] if purge else [])


@pytest.mark.parametrize("text", ["", "[broken", "[]", "5", "null", "{}", '{"off": null}', '{"off": [5]}',
                                  "[" * 100_000])
def test_a_record_that_cannot_be_read_is_not_taken_for_no_rules(pc, capsys, text):
    pc.state.mkdir()
    (pc.state / "firewall-off.json").write_text(text, encoding="ascii")
    (pc.state / "harden-log.json").write_text('{"disabled": [{"name": "r1"}]}', encoding="ascii")
    install.uninstall(pc.new, purge=True)
    said = capsys.readouterr().out
    assert "1 firewall rule(s) switched off" in said and "  r1\n" in said
    assert "The record of firewall rules switched off with FirewallMate (firewall-off.json) could not be read." in said
    assert "Some may still be off." in said


def test_no_switched_off_rules_is_not_a_record_that_cannot_be_read(pc):
    pc.state.mkdir()
    (pc.state / "firewall-off.json").write_text('{"off": []}', encoding="ascii")
    assert install.switched_off(pc.state) == []


def test_a_program_that_cannot_start_now_is_still_installed(pc, capsys):
    pc.refuses.add("/Run")
    install.install(pc.new)
    assert "starts when you next sign in" in capsys.readouterr().out


def test_a_state_folder_that_was_waiting_there_is_not_trusted(pc, capsys):
    alert = '{"ts": "2026-01-01", "kind": "note", "severity": "info"}'
    pc.state.mkdir()
    (pc.state / install.KEY).write_text("planted", encoding="ascii")
    (pc.state / "alerts.jsonl").write_text(alert, encoding="ascii")
    pc.open_to_all.add(pc.state)
    install.prepare_state(pc.state, pc.old_state, SID, False)
    assert [f.name for f in pc.state.iterdir()] == ["alerts.jsonl"]
    assert len(list(pc.data.glob("FirewallMate.set-aside-*"))) == 1
    said = capsys.readouterr().out
    assert said.startswith(install.MOVED) and "nothing in it can be trusted" in said


def test_only_the_history_comes_from_an_old_state_folder_others_can_write(pc):
    pc.with_old_program()
    (pc.old_state / "events.jsonl").write_text('{"ts": "1", "kind": "n", "severity": "info"}', encoding="ascii")
    pc.open_to_all.add(pc.old_state)
    install.prepare_state(pc.state, pc.old_state, SID, True)
    assert [f.name for f in pc.state.iterdir()] == ["events.jsonl"]


def test_after_going_back_the_old_programs_state_is_the_one_that_counts(pc):
    pc.with_old_program()
    (pc.state / "sub").mkdir(parents=True)
    (pc.state / install.KEY).write_text("earlier", encoding="ascii")
    install.prepare_state(pc.state, pc.old_state, SID, True)
    assert (pc.state / install.KEY).read_text(encoding="ascii") == "old key"
    aside = next(pc.data.glob("FirewallMate.set-aside-*"))
    assert (aside / install.KEY).read_text(encoding="ascii") == "earlier"
    # and without the old program it is left as it is
    (pc.state / "sub").mkdir()
    (pc.state / "sub" / "file").write_text("x", encoding="ascii")
    install.prepare_state(pc.state, pc.old_state, SID, False)
    assert pc.state / "sub" / "file" in pc.inherited


def test_a_new_state_folder_must_be_new_and_empty(pc, monkeypatch):
    def not_empty(path, sid):
        path.mkdir()
        (path / "planted").write_text("x", encoding="ascii")
    monkeypatch.setattr(install, "make_locked", not_empty)
    with pytest.raises(install.SetupError, match="could not be created as a new, empty"):
        install.prepare_state(pc.state, pc.old_state, SID, False)


def test_links_in_the_state_folder_are_not_followed(pc, monkeypatch, capsys):
    pc.state.mkdir()
    (pc.state / "elsewhere").mkdir()
    monkeypatch.setattr(install, "is_link", lambda path: path.name == "elsewhere")
    install.prepare_state(pc.state, pc.old_state, SID, False)
    assert "is a link; it was left alone" in capsys.readouterr().out and not pc.inherited


def held_a_while(path):
    """As hold(), but let go of after a time: code that waits without end lets a test fail then, not stand still."""
    release, once = hold(path), threading.Lock()
    end = threading.Timer(20, lambda: once.acquire(blocking=False) and release())
    end.daemon = True
    end.start()

    def let_go():
        end.cancel()
        if once.acquire(blocking=False):
            release()
    return let_go


@pytest.fixture
def over_for(monkeypatch):
    """over_for(*files): whoever waits for a step with one of them finds soon that the time is over. Every other step
    may take as long as it likes, as on a PC that stands still for a moment: with half a second for each of them, such a
    PC made the installer name another file than the one that is held."""
    at, files, first, real_next, real_join = {}, [], [], install._next, threading.Thread.join

    class Steps(install._Steps):
        def __init__(self, path):
            super().__init__(path)
            first.append(path)

    def _next(path):
        at[threading.current_thread()] = path
        real_next(path)

    def join(self, timeout=None):
        if self.name == install._WAITS and timeout == install.HELD_SECONDS:
            end, timeout = time.monotonic() + 120, 0.3
            while self.is_alive() and at.get(self, first[-1]) not in files and time.monotonic() < end:
                real_join(self, 0.01)
        real_join(self, timeout)
    monkeypatch.setattr(install, "HELD_SECONDS", 29.0)          # so that it is told from every other wait here
    monkeypatch.setattr(install, "_next", _next)
    monkeypatch.setattr(install, "_Steps", Steps)
    monkeypatch.setattr(threading.Thread, "join", join)
    return lambda *more: files.extend(more)


def alone(path):
    """Open a file so that nobody else can."""
    import _winapi
    handle = _winapi.CreateFile(str(path), 0x80000000, 0, 0, 3, 0, 0)
    return lambda: _winapi.CloseHandle(handle)


@windows
@pytest.mark.parametrize("how", ["waits", "refused"])
def test_a_state_file_that_another_program_holds_is_named_and_the_watch_goes_on(pc, over_for, how):
    """The installer stood still for as long as the other program liked, with FirewallMate stopped."""
    install.install(pc.new)
    for name in ("allowlist.json", "events.jsonl", "settings.json"):
        (pc.state / name).write_text("{}", encoding="ascii")
    held = pc.state / "events.jsonl"
    pc.ran.clear()
    over_for(held)
    release = held_a_while(held) if how == "waits" else alone(held)
    try:
        with pytest.raises((install.SetupError, PermissionError)) as said:
            install.install(pc.new)
    finally:
        release()
    assert "events.jsonl" in str(said.value) and (how == "refused") == isinstance(said.value, PermissionError)
    assert pc.ran[-1] == "/Run FirewallMate" and "/Create FirewallMate" not in pc.ran
    nobody_waits()
    install.install(pc.new)
    assert pc.ran.count("/Create FirewallMate") == 1


def nobody_waits():
    """What was held is let go of: the threads that were given up come to their end."""
    for thread in threading.enumerate():
        if thread.name == install._WAITS:
            thread.join(60)
            assert not thread.is_alive()


def test_many_files_have_the_time_of_one_each(pc, monkeypatch):
    """Only one that nothing happens to is given up, not a slow PC. Here the time is over six times, and each time there
    was one step more."""
    go, came, real = threading.Semaphore(0), threading.Semaphore(0), threading.Thread.join

    def slow(folder):
        for n in range(6):
            assert go.acquire(timeout=60)
            install._next(folder / str(n))
            came.release()
        return "done"

    def over(self, timeout=None):
        if self.name == install._WAITS:
            go.release()
            while not came.acquire(timeout=0.01) and self.is_alive():
                pass
        else:
            real(self, timeout)
    monkeypatch.setattr(threading.Thread, "join", over)
    assert install.in_time(slow, pc.state) == "done"


def test_work_that_was_given_up_does_nothing_more(tmp_path, over_for):
    """The program goes on without it, and starts the version before again: nothing may change under that."""
    over_for(tmp_path / "b")
    let_go, done = threading.Event(), []

    def work(path):
        for name in ("a", "b", "c"):
            install._next(path / name)
            done.append(name)
            if name == "b":
                assert let_go.wait(60)
    with pytest.raises(install.Held, match=r"another program holds .*b, so it could not be opened") as said:
        install.in_time(work, tmp_path)
    assert said.value.path == tmp_path / "b"
    let_go.set()
    nobody_waits()
    assert done == ["a", "b"]


def test_not_more_than_a_few_wait_for_files_that_are_held(tmp_path, monkeypatch):
    monkeypatch.setattr(install, "HELD_SECONDS", 0.01)
    let_go, asked = threading.Event(), []
    try:
        for n in range(12):
            with pytest.raises(install.Held):
                install.in_time(lambda path: asked.append(path) or let_go.wait(60), tmp_path / str(n))
        until(lambda: len(asked) >= 8, what="the eighth one")          # a thread can begin after it was given up
        assert len(asked) == 8
    finally:
        let_go.set()
    nobody_waits()
    assert install.in_time(lambda path: path.name, tmp_path / "x") == "x"


REAL = {name: getattr(install, name) for name in ("sddl_of", "locked", "admin_only", "inherit", "set_locked")}


@windows
@pytest.mark.parametrize("what", ["rights", "copy", "history", "delete", "empty", "inherit", "read"])
def test_every_step_with_a_file_that_is_held_ends(tmp_path, monkeypatch, over_for, what):
    """With read access to it alone another program can let each of these wait. The first to wait is named."""
    folder, target = tmp_path / "folder", tmp_path / "target"
    held = folder / "events.jsonl"
    over_for(held)
    folder.mkdir()
    target.mkdir()
    held.write_text('{"ts": "1", "kind": "n", "severity": "info"}\n', encoding="ascii")
    if what in ("copy", "read"):
        monkeypatch.setattr(install, "locked", lambda path: True)
        monkeypatch.setattr(install, "inherit", lambda path: None)
    if what == "rights":
        monkeypatch.setattr(install, "can_be_changed", lambda sddl: False)
    work = {"rights": install.changeable, "copy": lambda path: install.copy_old_state(path, target),
            "history": lambda path: install.copy_history(path, target), "delete": install.remove_tree,
            "empty": lambda path: install._next(held) or (path / held.name).unlink(),
            "inherit": install._same_as_its_folder, "read": install._same_as_its_folder}[what]
    release = held_a_while(held)
    try:
        with pytest.raises(install.Held) as said:
            install.in_time(work, folder)
    finally:
        release()
    nobody_waits()
    assert said.value.path == held and not [f for f in target.iterdir() if f.suffix != ".copying"]


@windows
def test_a_program_file_that_is_held_stops_an_update_and_the_version_before_goes_on(pc, monkeypatch, over_for, capsys):
    """Not known is not the same as open to others: that would switch FirewallMate off."""
    install.install(pc.new)
    pc.ran.clear()
    over_for(pc.new / "python" / "pythonw.exe")
    good, real = install.sddl_of(pc.new), REAL["sddl_of"]
    monkeypatch.setattr(install, "sddl_of", lambda path: (path.suffix == ".exe" and real(path) and good) or good)
    release = held_a_while(pc.new / "python" / "pythonw.exe")
    try:
        with pytest.raises(install.Held, match=r"pythonw\.exe"):
            install.install(pc.new)
    finally:
        release()
    nobody_waits()
    assert pc.ran[-1] == "/Run FirewallMate" and not pc.off and "stop" not in pc.ran
    assert "FirewallMate was started again" in capsys.readouterr().out


@windows
def test_what_is_held_after_the_new_version_is_in_place_is_only_named(pc, monkeypatch, over_for, capsys):
    pc.with_old_program()
    (pc.new / "setup.ps1").write_text("old", encoding="ascii")
    (pc.new / ".venv").mkdir()
    (pc.new / ".venv" / "python.exe").write_text("x", encoding="ascii")
    monkeypatch.setattr(install, "changeable", lambda folder: None)
    held = [pc.old / "sentinel_app.py", pc.new / "setup.ps1", pc.new / ".venv" / "python.exe"]
    over_for(*held)
    release = [held_a_while(path) for path in held]
    try:
        install.install(pc.new)
    finally:
        for let_go in release:
            let_go()
    said = capsys.readouterr().out
    nobody_waits()
    assert f"NOT removed completely: {pc.old} (another program holds {held[0]}). Delete it yourself." in said
    assert f"NOT removed: {held[1]}. Delete it yourself." in said and f"holds {held[2]})" in said
    assert "/Run FirewallMate" in pc.ran and said.endswith("installed\n")


@windows
def test_uninstall_goes_on_beside_files_that_are_held(pc, monkeypatch, over_for, capsys):
    import advisor
    install.install(pc.new)
    for name in ("firewall-off.json", "events.jsonl"):
        (pc.state / name).write_text('{"off": []}', encoding="ascii")
    works = [pc.data / f"{advisor.WORKPLACE}{digit * 16}" for digit in "0123"]
    for work in works:
        work.mkdir()
    over_for(pc.state / "firewall-off.json", pc.state / "events.jsonl", works[1])
    tried, real, let_go = [], os.rmdir, threading.Event()
    monkeypatch.setattr(install.os, "rmdir", lambda path: tried.append(path) or (
        let_go.wait(120) if path == works[1] else real(path)))
    pc.ran.clear()
    release = [held_a_while(pc.state / "firewall-off.json"), held_a_while(pc.state / "events.jsonl")]
    try:
        install.uninstall(pc.new, purge=True)
    finally:
        let_go.set()
        for one in release:
            one()
    nobody_waits()
    said = capsys.readouterr().out
    # not known is told as not known, never as if no rule were off
    assert "(firewall-off.json) could not be read" in said and "Some may still be off" in said
    assert f"NOT removed completely: {pc.state} (another program holds " in said
    assert any(line.startswith("advfirewall") or "delete rule" in line for line in pc.ran)     # and the blocks go
    # of many folders only one is waited for
    assert tried == works[:2] and not works[0].exists()
    assert all(f"NOT removed: {work}, " in said for work in works[1:])


@pytest.mark.parametrize("purge", [True, False])
def test_uninstall_takes_away_what_the_ai_helper_left_or_names_it(pc, capsys, purge):
    import advisor
    empty, used, other = (pc.data / f"{advisor.WORKPLACE}{end}" for end in ("0" * 16, "12345678deadbeef", "of-mine"))
    for folder in (empty, used, other):
        folder.mkdir()
    (used / "notes.txt").write_text("x", encoding="ascii")
    install.uninstall(pc.new, purge)
    said = capsys.readouterr().out
    assert not empty.exists() and (used / "notes.txt").is_file() and other.is_dir()
    assert f"NOT removed: {used}, " in said and str(empty) not in said and str(other) not in said
    assert r"browser profile, if there is one, stays in %LOCALAPPDATA%\FirewallMate " in said


def test_uninstall_keeps_the_state_unless_asked(pc):
    install.install(pc.new)
    (pc.state / install.KEY).write_text("k", encoding="ascii")
    pc.ran.clear()
    install.uninstall(pc.new, purge=False)
    assert not pc.tasks and (pc.state / install.KEY).is_file()
    assert not any("netsh" in line for line in pc.ran)


def test_purge_removes_both_states_and_only_our_rules(pc, capsys):
    pc.old_state.mkdir()
    pc.state.mkdir()
    pc.open_to_all.add(pc.state)
    install.uninstall(pc.new, purge=True)
    assert not pc.old_state.exists() and pc.state.is_dir()
    assert "is not locked down" in capsys.readouterr().out
    assert [line for line in pc.ran if "netsh" in line] == [
        "netsh.exe advfirewall firewall delete rule name=ZTSentinel Block 203.0.113.8"]


@windows
def test_a_state_file_that_is_in_use_is_named_and_the_rest_is_still_removed(pc, monkeypatch, capsys):
    """One open file was enough: the tasks were gone, the blocks stayed, and it said only that it was not removed."""
    pc.state.mkdir()
    pc.old_state.mkdir()
    held = pc.state / "events.jsonl"
    held.write_text("x", encoding="ascii")
    pc.tasks["FirewallMate"] = "sentinel_app.py"
    waited = []
    monkeypatch.setattr(install.time, "sleep", waited.append)
    with held.open("rb"):
        install.uninstall(pc.new, purge=True)
    said = capsys.readouterr().out
    assert f"NOT removed completely: {pc.state} (" in said and str(held) in said and "Delete it yourself." in said
    assert 5 <= sum(waited) <= 15 and not pc.tasks and not pc.old_state.exists()
    assert [line for line in pc.ran if "netsh" in line] == [
        "netsh.exe advfirewall firewall delete rule name=ZTSentinel Block 203.0.113.8"]


def test_purge_leaves_the_state_of_an_old_program_that_is_still_installed(pc):
    pc.with_old_program()
    install.uninstall(pc.new, purge=True)
    assert (pc.old_state / install.KEY).is_file() and "ZeroTier Sentinel" in pc.tasks


# ------------------------------------------------------- against real Windows
@windows
def test_a_junction_is_removed_and_what_it_points_to_is_not(tmp_path):
    import _winapi
    outside, tree = tmp_path / "outside", tmp_path / "tree"
    outside.mkdir()
    (outside / "keep.txt").write_text("x", encoding="ascii")
    (tree / "sub").mkdir(parents=True)
    _winapi.CreateJunction(str(outside), str(tree / "sub" / "link"))
    assert install.is_link(tree / "sub" / "link") and not install.is_link(tree)
    install.remove_tree(tree)
    install.remove_tree(tree)                                             # gone already: nothing to do
    assert not tree.exists() and (outside / "keep.txt").is_file()


@windows
def test_an_old_folder_that_a_program_still_holds_for_a_moment_is_removed(tmp_path, monkeypatch, capsys):
    """What the old dashboard had started outlives it, and the folder it was started in stays until then."""
    old = tmp_path / "ZeroTierSentinel"
    old.mkdir()
    monkeypatch.setattr(install, "old_tasks", list)
    monkeypatch.setattr(install, "admin_only", lambda path: True)
    helper = subprocess.Popen([sys.executable, "-c", "print('here', flush=True); input()"], cwd=old,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert helper.stdout and helper.stdout.readline().strip() == b"here"      # now it holds the folder
        tried = []

        def sleep(seconds):                               # it ends by itself after a few looks, however slow this PC is
            tried.append(seconds)
            if len(tried) == 3:
                helper.communicate(b"\n", timeout=60)
        monkeypatch.setattr(install.time, "sleep", sleep)
        install.remove_old_program(old)
        assert capsys.readouterr().out == f"removed {old}\n" and not old.exists() and len(tried) >= 3
    finally:
        helper.kill()
        helper.wait()


@windows
def test_an_old_folder_that_stays_in_use_is_named_and_stops_nothing(tmp_path, monkeypatch, capsys):
    old = tmp_path / "ZeroTierSentinel"
    (old / "ztmon").mkdir(parents=True)
    held = old / "ztmon" / "collect.ps1"
    held.write_text("x", encoding="ascii")
    monkeypatch.setattr(install, "old_tasks", list)
    monkeypatch.setattr(install, "admin_only", lambda path: True)
    waited = []
    monkeypatch.setattr(install.time, "sleep", waited.append)
    with held.open("rb"):
        install.remove_old_program(old)
    said = capsys.readouterr().out
    assert said.startswith(f"NOT removed completely: {old} (") and str(held) in said and "Delete it yourself." in said
    assert 5 <= sum(waited) <= 15


@windows
def test_permissions_are_set_as_written(tmp_path, monkeypatch):
    _, sid = install.desktop_account()
    # only an administrator can give a folder to the administrators
    monkeypatch.setattr(install, "locked_sddl", lambda s: f"O:{s}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{s})")
    folder = tmp_path / "state"
    install.make_locked(folder, sid)
    _owner, protected, aces = install.parse_sddl(install.sddl_of(folder))
    assert protected and len(aces) == 2 and not install.locked(folder)
    with pytest.raises(install.SetupError, match="could not create"):
        install.make_locked(folder, sid)
    plain = tmp_path / "plain"
    plain.mkdir()
    install.set_locked(plain, sid)
    assert install.parse_sddl(install.sddl_of(plain))[1]
    with pytest.raises(install.SetupError, match="could not lock down"):
        install.set_locked(tmp_path / "missing", sid)
    monkeypatch.setattr(install, "locked_sddl", lambda s: "nonsense")
    with pytest.raises(install.SetupError, match="could not prepare the permissions"):
        install.set_locked(plain, sid)


@windows
def test_a_files_own_permissions_are_dropped(tmp_path):
    file = tmp_path / "file"
    file.write_text("x", encoding="ascii")
    if install.ctypes.windll.shell32.IsUserAnAdmin():
        install.inherit(file)
        assert not install.parse_sddl(install.sddl_of(file))[1]
    with pytest.raises(install.SetupError, match="could not reset the permissions"):
        install.inherit(tmp_path / "missing")


@windows
def test_a_running_copy_is_ended_and_one_that_stays_is_an_error(monkeypatch, tmp_path):
    ran = []
    monkeypatch.setattr(install, "_tool", lambda *a: ran.append(a) or subprocess.CompletedProcess(a, 1, "", ""))
    monkeypatch.setattr(install.time, "sleep", lambda s, real=install.time.sleep: real(0.05))
    ours = tmp_path / "python" / "pythonw.exe"
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        # the first is gone when its task ends; what it started stays behind
        started = [install.Program(999999, 1, ours, 1), install.Program(child.pid, 999999, Path("powershell.exe"), 2)]
        monkeypatch.setattr(install, "_programs", lambda: [] if ran else started)
        monkeypatch.setattr(install, "is_ours", lambda path, folders: path == ours)
        install.stop(tmp_path, tmp_path / "old")
        assert child.wait(60) == 1
    finally:
        child.kill()
    assert ("logman.exe", "stop", "FirewallMate-connections-5055", "-ets") in ran
    assert ("logman.exe", "stop", "ZeroTierSentinel-connections-5055", "-ets") in ran
    monkeypatch.setattr(install, "_programs", lambda: [install.Program(0, 0, ours, 1)])   # one that cannot be ended
    with pytest.raises(install.SetupError, match="could not be stopped"):
        install.stop(tmp_path, tmp_path / "old")


@windows
def test_a_copy_that_allows_nobody_to_end_it_is_ended_or_named(monkeypatch, tmp_path):
    """The update and the uninstall stopped there, and did not say what was in the way."""
    monkeypatch.setattr(install, "_tool", lambda *a: subprocess.CompletedProcess(a, 1, "", ""))
    monkeypatch.setattr(install.time, "sleep", lambda s, real=install.time.sleep: real(0.05))
    monkeypatch.setattr(install, "is_ours", lambda path, folders: True)
    monkeypatch.setattr(window, "Desktop", lambda: SimpleNamespace(
        program=lambda process: {os.getpid(): r"C:\its parent.exe"}[process]))
    child = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    try:
        # everybody may ask about it, and no more
        assert install._dll("advapi32").SetKernelObjectSecurity(
            install.ctypes.c_void_p(int(child._handle)), 4, install._descriptor("D:(A;;0x1000;;;WD)"))
        [it] = [p for p in install._programs() if p.pid == child.pid]
        monkeypatch.setattr(install, "_programs", lambda: [it])
        if install._privilege("SeDebugPrivilege", True):          # as an administrator, on the build machines
            install._privilege("SeDebugPrivilege", False)
            install.stop(tmp_path, tmp_path / "old")
            assert child.wait(60) == 1
        else:
            with pytest.raises(install.SetupError, match="could not be stopped") as said:
                install.stop(tmp_path, tmp_path / "old")
            assert str(said.value).endswith(f"Still running: {it.path} (process {it.pid}), "
                                            f"started by C:\\its parent.exe (process {os.getpid()})")
    finally:
        child.kill()
        child.communicate()


@windows
def test_what_still_runs_is_named_without_letters_that_nobody_sees_and_without_a_parent_that_is_gone():
    P, path = install.Program, Path("C:/x\u202egnp.exe")
    assert install._still_there(P(7, 0, path, 5)) == f"{path} (process 7)".replace("\u202e", "?")
    # the number of the parent belongs to one that is younger, so it is not the parent
    assert "started by" not in install._still_there(P(7, os.getpid(), path, 5))


@windows
def test_a_parent_that_windows_does_not_name_is_told_by_its_number(monkeypatch):
    monkeypatch.setattr(window, "Desktop", lambda: SimpleNamespace(program=lambda process: ""))
    program = install.Program(7, os.getpid(), Path("C:/x.exe"), 2**62)
    assert install._still_there(program) == (
        f"{program.path} (process 7), started by a program that Windows does not name (process {os.getpid()})")


@windows
def test_a_right_that_windows_leaves_off_is_on_only_while_the_running_copy_is_stopped(monkeypatch, tmp_path):
    api, right = install._dll("advapi32"), "SeIncreaseWorkingSetPrivilege"            # every account has this one
    ctypes, DWORD = install.ctypes, install.wintypes.DWORD

    def on():
        token, answer = install.wintypes.HANDLE(), install.wintypes.BOOL()
        assert api.OpenProcessToken(ctypes.c_void_p(-1), 0x8, ctypes.byref(token))
        asked = (DWORD * 5)(1, 1, 0, 0, 0)
        assert api.LookupPrivilegeValueW(None, right, ctypes.byref(asked, 8))
        assert api.PrivilegeCheck(token, asked, ctypes.byref(answer))
        install._dll("kernel32").CloseHandle(token)
        return bool(answer)
    assert install._privilege(right, True) and on()
    assert install._privilege(right, False) and not on()
    assert install._privilege("no such right", True) is False
    order = []
    monkeypatch.setattr(install, "_privilege", lambda name, on: order.append((name, on)))
    monkeypatch.setattr(install, "_programs", lambda: order.append("looked") or [])
    monkeypatch.setattr(install, "_tool", lambda *a: subprocess.CompletedProcess(a, 1, "", ""))
    install.stop(tmp_path, tmp_path / "old")
    assert order == [("SeDebugPrivilege", True), "looked", "looked", ("SeDebugPrivilege", False)]


# ------------------------------------------------- the open windows of the dashboards
@pytest.fixture
def opened(pc, screen, monkeypatch):
    """Two old windows and three that are none of ours. What happens to them is in `pc.ran` with the rest."""
    chrome = r"C:\Users\sam\AppData\Local\Google\Chrome"
    ours = screen.browser(r"C:\Users\sam\AppData\Local\FirewallMate\browser", chrome + r"\Application\chrome.exe")
    everyday = screen.browser(chrome + r"\User Data", chrome + r"\Application\chrome.exe")
    for title in ("Signed out - FirewallMate", "Active Sessions"):
        screen.open(ours, title)
    screen.others = [screen.open(ours, "New Tab - Google Chrome"), screen.open(everyday, "FirewallMate"),
                      screen.open(screen.browser(None, r"C:\Temp\strange.exe"), "FirewallMate")]
    close = screen.close

    def closed(handle):
        pc.ran.append(f"closed {screen.shown[handle][1]}")
        close(handle)
    monkeypatch.setattr(screen, "close", closed)
    monkeypatch.setattr(install, "stop", REAL_STOP)
    monkeypatch.setattr(install, "_programs", list)
    return screen


@windows
def test_an_update_closes_the_windows_before_anything_is_stopped_or_replaced(pc, opened, monkeypatch, capsys):
    pc.tasks["FirewallMate"] = "sentinel_app.py"
    monkeypatch.setattr(install.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 1)
    monkeypatch.setattr(sys, "argv", ["install", "--stop"])         # what the installer runs before it copies files
    assert install.main() == 0
    assert pc.ran[0] == "stopped for setup"         # or the guard would start it again meanwhile
    assert sorted(pc.ran[1:3]) == ["closed Active Sessions", "closed Signed out - FirewallMate"]
    assert "/End FirewallMate" in pc.ran[3:] and list(opened.shown) == opened.others
    script = (ROOT / "installer" / "FirewallMate.iss").read_text(encoding="ascii")
    before_files = script[script.index("function PrepareToInstall("):script.index("procedure CurStepChanged(")]
    assert "Steps('--stop')" in before_files
    assert capsys.readouterr() == ("", "")


@windows
def test_the_windows_of_a_version_that_did_not_do_that_go_before_the_new_one_starts(pc, opened):
    install.install(pc.new)
    assert list(opened.shown) == opened.others
    assert max(i for i, what in enumerate(pc.ran) if what.startswith("closed")) < pc.ran.index("/Run FirewallMate")


@windows
def test_removing_the_program_closes_them_too_and_says_nothing_of_it(pc, opened, capsys):
    install.install(pc.new)
    opened.open(next(iter(opened.programs)), "FirewallMate")
    capsys.readouterr()
    install.uninstall(pc.new, False)
    assert list(opened.shown) == opened.others and "window" not in capsys.readouterr().out


@windows
@pytest.mark.parametrize("trouble", ["stays", "fails"])
def test_a_window_that_cannot_be_closed_does_not_stop_an_update(pc, opened, monkeypatch, capsys, trouble):
    monkeypatch.setattr(window, "CLOSE_SECONDS", 0.05)
    if trouble == "stays":
        opened.stubborn.update(opened.shown)
    else:
        monkeypatch.setattr(opened, "windows", lambda: 1 / 0)
    install.install(pc.new)
    said = capsys.readouterr()
    assert said.out.endswith("installed\n") and "window" not in said.out          # its last page shows `out`
    assert said.err.startswith("the windows of the dashboards: ") and pc.ran[-1] == "/Run FirewallMate"


@windows
@pytest.mark.parametrize("safe", [True, False])
def test_setup_asks_the_same_of_the_installed_python_if_only_administrators_can_change_it(tmp_path, safe):
    for name in ("ztmon/window.py", ".venv/Scripts/python.exe"):
        (tmp_path / name).parent.mkdir(parents=True)
        (tmp_path / name).write_text("x", encoding="ascii")
    (tmp_path / ".venv" / "pyvenv.cfg").write_text("home = C:\\of the owner\n", encoding="ascii")
    out = powershell("-Command", f". (& '{HELPERS / 'Import-Functions.ps1'}' -ScriptPath '{ROOT / 'setup.ps1'}' "
                     "-Names 'Close-Windows', 'Get-VenvHome'); function Clear-PythonEnvironment { 'cleared' }; "
                     "function Set-OnPurpose { 'on purpose' }; "
                     f"$dest = '{tmp_path}'; $ErrorActionPreference = 'Stop'; $here = (Get-Location).Path; "
                     f"function Test-AdminOnlyPath($path) {{ $path -eq $dest -or ${str(safe).lower()} }}; "
                     # the file is no program, so to start it fails, and that must not stop setup
                     "Close-Windows; if ((Get-Location).Path -eq $here) { 'went on' }")
    assert out.split("\n") == ["on purpose", *(["cleared"] if safe else []), "went on"]
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    assert "& $python -E -s -m ztmon.install --close" in setup
    steps = [found.start() for found in re.finditer(r"^ *Close-Windows\b", setup, re.MULTILINE)]
    assert len(steps) == 3 and steps[1] < setup.index("    Install-Parts $src $dest (") < steps[2]
    assert steps[2] < setup.index("Register-ScheduledTask @params")


@windows
def test_setup_says_itself_that_it_stops_firewallmate_on_purpose():
    """With a Python of the user's own it did not, and each update was told as if a program had ended FirewallMate."""
    import winreg
    board = alive.Board(winreg.HKEY_CURRENT_USER, rf"SOFTWARE\FirewallMate test {uuid.uuid4()}",
                        "D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;OW)")
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    says = setup[setup.index("function Set-OnPurpose("):setup.index("function Close-Windows {")]
    # in a key of this account that no FirewallMate looks at
    for real, own in ("::LocalMachine.", "::CurrentUser."), (alive.KEY, board.path):
        assert says.count(real) == 1
        says = says.replace(real, own)
    run = "$ErrorActionPreference = 'Stop'\n" + says + "\nSet-OnPurpose; 'went on'"
    assert powershell("-Command", run) == "went on" and board.read() == {}      # none is made
    board.make()
    try:
        signed_in = str(alive.signed_in())
        board.write(pid="1", started="1", signedIn=signed_in, seen="1", tried="1", told="1")
        now = time.time()
        assert alive.needed(board.read(), now, 0) == "start" and alive.Sign(board)._gap(board.read())
        assert powershell("-Command", run) == "went on"
        said = board.read()
        assert said == {"pid": "1", "started": "1", "signedIn": signed_in, "seen": "1", "why": alive.SETUP,
                        "stopped": said["stopped"]} and now - 1 <= float(said["stopped"]) <= time.time()
        assert not alive.needed(said, time.time(), 0) and not alive.Sign(board)._gap(said)
        # and when it starts FirewallMate again it says that this is over
        assert powershell("-Command", run.replace("Set-OnPurpose;", "Set-OnPurpose 'started';")) == "went on"
        assert board.read()["why"] == alive.STARTED and not alive.needed(board.read(), time.time(), 0)
        assert alive.needed(board.read(), time.time() + alive.SIGN_IN, 0) == "start"
    finally:
        board.remove()


def test_whoever_starts_it_again_says_first_that_the_stop_is_over(pc):
    """Else what ends the first start after an update would pass for a part of the update."""
    over = [f"stopped for {alive.STARTED}", "/Run FirewallMate"]
    install.install(pc.new)
    assert pc.ran[-2:] == over and pc.ran.count(over[0]) == 1
    del pc.ran[:]
    pc.refuses.add("/Create")                                       # the next update fails, and what was there goes on
    with pytest.raises(install.SetupError):
        install.install(pc.new)
    assert pc.ran[-2:] == over and pc.ran.count(over[0]) == 1
    setup, restart = ((ROOT / name).read_text(encoding="ascii") for name in ("setup.ps1", "restart.ps1"))
    for start in ("Start-ScheduledTask -TaskName $again[0]", "Start-ScheduledTask -TaskName 'FirewallMate' "):
        assert setup.count(start) == 1 and setup[:setup.index(start)].endswith("Set-OnPurpose 'started'\n" + " " * (
            12 if "again" in start else 4))
    again = restart.index("Start-ScheduledTask -TaskName 'FirewallMate'\n")
    assert restart.index("$key.SetValue('why', 'started')") < again
    assert restart.index("  return\n}") < restart.index("$key.SetValue('why', 'started')")      # not with -StopOnly


@windows
@pytest.mark.parametrize("flags, called", [
    (["--install", "--advisor"], ["install True"]), (["--install", "--no-advisor"], ["install False"]),
    (["--install"], ["install None"]), (["--stop"], ["stop"]),
    (["--uninstall", "--purge"], ["uninstall True"]),
    (["--close"], ["on purpose", "close"])])            # or the guard would start it again in the middle of setup.ps1
def test_the_installers_commands(monkeypatch, capsys, flags, called):
    done = []
    monkeypatch.setattr(install.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 1)
    monkeypatch.setattr(install, "install", lambda folder, advisor: done.append(f"install {advisor}"))
    monkeypatch.setattr(install, "stop", lambda folder, old: done.append("stop"))
    monkeypatch.setattr(install, "uninstall", lambda folder, purge: done.append(f"uninstall {purge}"))
    monkeypatch.setattr(install, "said_on_purpose", lambda: done.append("on purpose"))
    monkeypatch.setattr(install, "close_windows", lambda: done.append("close"))
    monkeypatch.setattr(sys, "argv", ["install", *flags])
    assert install.main() == 0 and done == called
    monkeypatch.setattr(install.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 0)
    assert install.main() == 1 and done == called
    assert "needs administrator rights" in capsys.readouterr().out
