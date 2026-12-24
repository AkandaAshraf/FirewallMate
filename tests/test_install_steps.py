"""What the one-file installer does after copying the files (ztmon/install.py)."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from xml.etree import ElementTree

import pytest

from ztmon import install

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


@pytest.mark.parametrize("app", [*install.APPS, install.ADVISOR])
def test_tasks_start_the_installed_python_and_only_that(app):
    task = ElementTree.fromstring(install.task_xml(app, FOLDER, SID).split("\n", 1)[1])      # noqa: S314 - our own text
    at = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
    assert task.findtext(f".//{at}Command") == str(FOLDER / "python" / "pythonw.exe")
    assert task.findtext(f".//{at}Arguments").startswith(f'-E -s "{FOLDER / app.script}"')
    assert task.findtext(f".//{at}RunLevel") == ("LeastPrivilege" if app is install.ADVISOR else "HighestAvailable")
    assert task.findtext(f".//{at}LogonType") == "InteractiveToken"
    assert (task.find(f".//{at}LogonTrigger") is None) == (app.delay is None)
    assert {e.text for e in task.iter(f"{at}UserId")} == {SID}


def test_the_zip_and_the_installer_register_the_same_tasks():
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    for app in install.APPS:
        assert f"Task = '{app.task}'" in setup and app.script in setup and app.about in setup
    assert f"$advisorTask = '{install.ADVISOR.task}'" in setup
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
    assert (new / "events.jsonl").read_text(encoding="utf-8") == alert + "\n"
    assert [f.name for f in new.iterdir()] == ["events.jsonl"]
    assert install.copy_history(old, new) is False


def test_only_our_own_block_rules_are_removed():
    rules = ["v2.31|Action=Block|Active=TRUE|Dir=In|RA4=203.0.113.9|Name=FirewallMate Block 203.0.113.9|Desc=x|",
             "v2.31|Action=Block|Name=ZTSentinel Block 203.0.113.8|",
             "v2.31|Action=Allow|Name=Something else|Desc=Name=FirewallMate Block 1|",
             "v2.31|Action=Allow|Name=My FirewallMate Block rule|"]
    assert install.block_rules(rules) == ["FirewallMate Block 203.0.113.9", "ZTSentinel Block 203.0.113.8"]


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
    assert started == ["ZeroTier Sentinel"]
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
    assert not re.search(r"^\s*(from \.|from ztmon|import ztmon)", code, re.MULTILINE)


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
    assert all("|" in rule for rule in install._firewall_rules()[:5])


@windows
def test_it_does_nothing_without_administrator_rights():
    if install.ctypes.windll.shell32.IsUserAnAdmin():
        pytest.skip("running as administrator")
    proc = subprocess.run([sys.executable, "-m", "ztmon.install", "--install"], cwd=ROOT, capture_output=True,
                          text=True, timeout=60)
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
        self.tasks, self.refuses = {}, set()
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
            "make_locked": self.make, "set_locked": lambda path, sid: None, "inherit": self.inherited.append,
            "_firewall_rules": lambda: ["v2.31|Name=ZTSentinel Block 203.0.113.8|", "v2.31|Name=Other|"],
        }.items():
            monkeypatch.setattr(install, name, stand_in)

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
        return subprocess.CompletedProcess(args, 0 if good else 1, self.tasks.get(name, ""), "refused")

    def with_old_program(self):
        (self.old / "ztmon").mkdir(parents=True)
        (self.old / "ztmon" / "core.py").write_text("x", encoding="ascii")
        os.chmod(self.old / "ztmon" / "core.py", 0o444)
        self.old_state.mkdir()
        (self.old_state / install.KEY).write_text("old key", encoding="ascii")
        (self.old_state / "allowlist.json").write_text("{}", encoding="ascii")
        self.tasks.update({"ZeroTier Sentinel": "sentinel_app.py", "Active Sessions Monitor": "sessions_app.py"})


@pytest.fixture
def pc(tmp_path, monkeypatch):
    return PretendPC(tmp_path, monkeypatch)


def test_a_first_install(pc, capsys):
    (pc.new / ".venv").mkdir()                                            # from an install from the zip
    install.install(pc.new)
    assert set(pc.tasks) == {"FirewallMate", "FirewallMate Active Sessions"}
    assert pc.state.is_dir() and not list(pc.state.iterdir()) and not (pc.new / ".venv").exists()
    assert pc.ran[-1] == "/Run FirewallMate" and not (pc.new / "task.xml").exists()
    assert capsys.readouterr().out.endswith("installed\n")


def test_zerotier_sentinel_is_replaced_and_its_state_kept(pc, capsys):
    pc.with_old_program()
    pc.tasks["ZeroTier Sentinel Advisor"] = "advisor.py"
    install.install(pc.new)
    assert (pc.state / install.KEY).read_text(encoding="ascii") == "old key"
    assert (pc.old_state / install.KEY).is_file()                         # the way back
    assert set(pc.tasks) == {"FirewallMate", "FirewallMate Active Sessions", "FirewallMate Advisor"}
    assert not pc.old.exists()
    assert pc.ran.index("stop") < pc.ran.index("/Create FirewallMate") < pc.ran.index("/Delete ZeroTier Sentinel")
    assert "/Run FirewallMate Advisor" in pc.ran and pc.state / install.KEY in pc.inherited
    assert "carried over 2 file(s)" in capsys.readouterr().out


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
    assert pc.ran[-1] == "/Run FirewallMate" and len(pc.tasks) == 2


def test_an_old_folder_left_behind_never_brings_its_state_back(pc, monkeypatch, capsys):
    pc.with_old_program()

    def in_use(path):
        raise OSError(13, "in use")
    with monkeypatch.context() as busy:
        busy.setattr(install, "remove_tree", in_use)
        install.install(pc.new)
    assert "NOT removed completely" in capsys.readouterr().out and "/Run FirewallMate" in pc.ran
    (pc.state / "allowlist.json").write_text("newer", encoding="ascii")
    install.install(pc.new)                                               # the next update
    assert (pc.state / "allowlist.json").read_text(encoding="ascii") == "newer"
    assert not list(pc.data.glob("*.set-aside-*")) and not pc.old.exists()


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
    assert "nothing in it can be trusted" in capsys.readouterr().out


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


@windows
@pytest.mark.parametrize("flags, called", [
    (["--install", "--advisor"], "install True"), (["--stop"], "stop"), (["--uninstall", "--purge"], "uninstall True")])
def test_the_installers_three_commands(monkeypatch, capsys, flags, called):
    done = []
    monkeypatch.setattr(install.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 1)
    monkeypatch.setattr(install, "install", lambda folder, advisor: done.append(f"install {advisor}"))
    monkeypatch.setattr(install, "stop", lambda folder, old: done.append("stop"))
    monkeypatch.setattr(install, "uninstall", lambda folder, purge: done.append(f"uninstall {purge}"))
    monkeypatch.setattr(sys, "argv", ["install", *flags])
    assert install.main() == 0 and done == [called]
    monkeypatch.setattr(install.ctypes.windll.shell32, "IsUserAnAdmin", lambda: 0)
    assert install.main() == 1 and len(done) == 1
    assert "needs administrator rights" in capsys.readouterr().out
