"""What the one-file installer does after copying the files (ztmon/install.py)."""
import io
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from xml.etree import ElementTree

import pytest
from test_install_hardening import HELPERS, powershell

from ztmon import install, window

ROOT = Path(__file__).resolve().parent.parent
SID = "S-1-5-21-1-2-3-1001"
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
    assert task.findtext(f".//{at}RunLevel") == ("HighestAvailable" if app in install.APPS else "LeastPrivilege")
    assert task.findtext(f".//{at}LogonType") == "InteractiveToken"
    assert (task.find(f".//{at}LogonTrigger") is None) == (app.delay is None)
    assert {e.text for e in task.iter(f"{at}UserId")} == {SID}
    # the download ends by itself, or is ended, and is not begun again; the others are kept running
    ends = app is install.LISTS
    assert task.findtext(f".//{at}ExecutionTimeLimit") == ("PT15M" if ends else "PT0S")
    assert (task.find(f".//{at}RestartOnFailure") is None) == ends


def test_the_zip_and_the_installer_register_the_same_tasks():
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    for app in install.APPS:
        assert f"Task = '{app.task}'" in setup and app.script in setup and app.about in setup
    assert f"$advisorTask = '{install.ADVISOR.task}'" in setup
    lists = setup[setup.index("Join-Path $dest 'fetch_lists.py'"):].split("# ---", 1)[0]
    assert f"$listsTask  = '{install.LISTS.task}'" in setup and f"'{install.LISTS.about}'" in lists
    assert "-RunLevel Limited" in lists and "Highest" not in lists and "New-ScheduledTaskTrigger" not in lists
    assert "-ExecutionTimeLimit (New-TimeSpan -Minutes 15)" in lists and "RestartCount" not in lists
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
    assert re.findall(ours, code, re.MULTILINE) == ["from ztmon import clean_start", "from . import plain, window"]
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
            "sddl_of": lambda path: f"O:BAD:P{GOOD}(A;OICI;0x1200a9;;;{self.reader.get(path, SID)})",
            "make_locked": self.make, "set_locked": self.reader.__setitem__, "inherit": self.inherited.append,
            "_firewall_rules": lambda: [(NUMBER, written("203.0.113.8", "ZTSentinel Block")),
                                        ("mine", written("203.0.113.7")), (NUMBER, "v2.31|Name=Other|")],
        }.items():
            monkeypatch.setattr(install, name, stand_in)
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
        elif good and what == "/Delete":
            del self.tasks[name]
        elif good and what == "/Change":
            assert args[-1] == "/DISABLE" and name in self.tasks
            self.off.add(name)
        elif good and what == "/Run":
            good = name in self.tasks and name not in self.off
        if good and what == "/Create":
            self.off.discard(name)
        return subprocess.CompletedProcess(args, 0 if good else 1, self.tasks.get(name, ""), "refused")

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
                 ".venv/python.exe"):
        (pc.new / name).parent.mkdir(parents=True, exist_ok=True)
        (pc.new / name).write_text("x", encoding="ascii")
    good, loose = install.sddl_of(pc.new), pc.new / where
    # what is left of an install from the zip is not used any more
    rights = {pc.new / ".venv": f"O:BAD:{GOOD}(A;;FA;;;WD)"}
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


@windows
def test_what_windows_says_of_a_file_of_its_own_and_of_one_of_ours(tmp_path):
    (tmp_path / "x.py").write_text("x", encoding="ascii")
    assert install.changeable(tmp_path) == tmp_path / "x.py"            # an account's own file
    windows_own = install._folder("System") / "WindowsPowerShell" / "v1.0" / "Modules" / "NetSecurity"
    assert windows_own.is_dir() and install.changeable(windows_own) is None


def test_a_first_install(pc, capsys):
    (pc.new / ".venv").mkdir()                                            # from an install from the zip
    install.install(pc.new)
    assert set(pc.tasks) == {"FirewallMate", "FirewallMate Active Sessions", "FirewallMate Lists"}
    assert "/Run FirewallMate Lists" not in pc.ran                       # only the dashboard starts it
    assert pc.state.is_dir() and not list(pc.state.iterdir()) and not (pc.new / ".venv").exists()
    assert pc.ran[-1] == "/Run FirewallMate" and not (pc.new / "task.xml").exists()
    assert capsys.readouterr().out.endswith("installed\n")


def test_zerotier_sentinel_is_replaced_and_its_state_kept(pc, capsys):
    pc.with_old_program()
    pc.tasks["ZeroTier Sentinel Advisor"] = "advisor.py"
    install.install(pc.new)
    assert (pc.state / install.KEY).read_text(encoding="ascii") == "old key"
    assert (pc.old_state / install.KEY).is_file()                         # the way back
    assert set(pc.tasks) == {"FirewallMate", "FirewallMate Active Sessions", "FirewallMate Lists",
                             "FirewallMate Advisor"}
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
    assert pc.ran[-1] == "/Run FirewallMate" and len(pc.tasks) == 3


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
    assert said.count("NOT switched off: the task ") == (4 if refuses else 0)
    assert pc.off == (set() if refuses else set(pc.tasks)) and len(pc.tasks) == 4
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
        assert child.wait(5) == 1
    finally:
        child.kill()
    assert ("logman.exe", "stop", "FirewallMate-connections-5055", "-ets") in ran
    assert ("logman.exe", "stop", "ZeroTierSentinel-connections-5055", "-ets") in ran
    monkeypatch.setattr(install, "_programs", lambda: [install.Program(0, 0, ours, 1)])   # one that cannot be ended
    with pytest.raises(install.SetupError, match="could not be stopped"):
        install.stop(tmp_path, tmp_path / "old")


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
    assert sorted(pc.ran[:2]) == ["closed Active Sessions", "closed Signed out - FirewallMate"]
    assert "/End FirewallMate" in pc.ran[2:] and list(opened.shown) == opened.others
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
                     f"$dest = '{tmp_path}'; $ErrorActionPreference = 'Stop'; $here = (Get-Location).Path; "
                     f"function Test-AdminOnlyPath($path) {{ $path -eq $dest -or ${str(safe).lower()} }}; "
                     # the file is no program, so to start it fails, and that must not stop setup
                     "Close-Windows; if ((Get-Location).Path -eq $here) { 'went on' }")
    assert out.split("\n") == (["cleared", "went on"] if safe else ["went on"])
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    assert "& $python -E -s -m ztmon.install --close" in setup
    steps = [found.start() for found in re.finditer(r"^ *Close-Windows\b", setup, re.MULTILINE)]
    assert len(steps) == 3 and steps[1] < setup.index("    Install-Parts $src $dest (") < steps[2]
    assert steps[2] < setup.index("Register-ScheduledTask @params")


@windows
@pytest.mark.parametrize("flags, called", [
    (["--install", "--advisor"], "install True"), (["--stop"], "stop"), (["--uninstall", "--purge"], "uninstall True"),
    (["--close"], "close")])
def test_the_installers_commands(monkeypatch, capsys, flags, called):
    done = []
    monkeypatch.setattr(install.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 1)
    monkeypatch.setattr(install, "install", lambda folder, advisor: done.append(f"install {advisor}"))
    monkeypatch.setattr(install, "stop", lambda folder, old: done.append("stop"))
    monkeypatch.setattr(install, "uninstall", lambda folder, purge: done.append(f"uninstall {purge}"))
    monkeypatch.setattr(install, "close_windows", lambda: done.append("close"))
    monkeypatch.setattr(sys, "argv", ["install", *flags])
    assert install.main() == 0 and done == [called]
    monkeypatch.setattr(install.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 0)
    assert install.main() == 1 and len(done) == 1
    assert "needs administrator rights" in capsys.readouterr().out
