"""Remaining edges of the state files."""
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from ztmon import core
from ztmon.threat import Detector


def test_a_checkout_outside_program_files_keeps_state_beside_the_code(monkeypatch, tmp_path):
    monkeypatch.delenv("ZTSENTINEL_DATA", raising=False)
    folders = {"ProgramFiles": tmp_path / "Program Files", "ProgramFilesX64": tmp_path / "Program Files"}
    monkeypatch.setattr(core, "_known_folder", folders.get)
    monkeypatch.setattr(core, "ROOT", tmp_path / "Projects" / "FirewallMate")
    assert core._default_data_dir() == tmp_path / "Projects" / "FirewallMate" / "data"


def test_history_is_still_written_when_the_old_log_cannot_be_rotated(monkeypatch):
    core.append_event({"n": 1, "pad": "x" * 200})
    size = core.EVENTS_LOG.stat().st_size
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", size - 1)

    def locked(src, dst):
        raise PermissionError(13, "the old log is open in another program")

    with monkeypatch.context() as held:
        held.setattr(core.os, "replace", locked)
        core.append_event({"n": 2})                       # must not raise
        assert [e["n"] for e in core.read_events()] == [2, 1]
        assert "cannot begin a new events.jsonl" in core.storage_error()        # but it is said
    core.append_event({"n": 3})
    assert core.storage_error() is None
    assert core.EVENTS_LOG.with_name("events.jsonl.1").exists() and core.EVENTS_LOG.stat().st_size < size


@pytest.mark.parametrize("severity, log, most", [("info", "EVENTS_LOG", 2), ("warning", "ALERTS_LOG", 2),
                                                 ("critical", "ALERTS_LOG", 4)])
def test_a_history_held_open_does_not_grow_without_end(monkeypatch, severity, log, most):
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 1000)
    monkeypatch.setattr(core.os, "replace", _refused)
    assert _fill(severity) < 200
    with pytest.raises(OSError, match="the history is full"):
        core.append_event({"n": 1, "severity": severity})
    assert most * 1000 < getattr(core, log).stat().st_size < most * 1000 + 200
    assert "cannot begin a new" in core.storage_error()


@pytest.mark.parametrize("log", ["EVENTS_LOG", "ALERTS_LOG"])
def test_a_history_that_takes_no_more_lines_is_not_open(monkeypatch, log):
    path = getattr(core, log)
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 1000)
    with monkeypatch.context() as held:
        held.setattr(core.os, "replace", _refused)
        path.write_bytes(b"x\n" * 750)
        assert core.history_open()                              # it goes on growing for a while
        path.write_bytes(b"x\n" * 1001)
        assert not core.history_open() and "cannot begin a new" in core.storage_error()
    assert core.history_open() and core.storage_error() is None
    assert path.stat().st_size == 0 and path.with_name(path.name + ".1").stat().st_size == 2002


def test_what_a_full_history_does_not_take_waits_for_a_new_file(monkeypatch):
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 1000)
    with monkeypatch.context() as held:
        held.setattr(core.os, "replace", _refused)
        written = _fill("warning")
        size = core.ALERTS_LOG.stat().st_size
        core.write_waiting()
        assert not core.history_open() and core.ALERTS_LOG.stat().st_size == size
    assert core.history_open()
    assert core.read_events()[0]["n"] == written       # the one that was refused
    assert core.ALERTS_LOG.stat().st_size < 200


def test_a_history_on_a_full_disk_is_not_open_before_the_first_line_is_lost(monkeypatch):
    """Such a file opens, and only then takes nothing."""
    assert core.history_open()
    monkeypatch.setattr(core.shutil, "disk_usage", lambda path: SimpleNamespace(free=4096))
    assert not core.history_open()


def _refused(src, dst):
    raise PermissionError(13, "held open")


def _fill(severity):
    """Write until no more is taken. How many were."""
    for n in range(200):
        try:
            core.append_event({"n": n, "severity": severity, "pad": "x" * 50})
        except OSError:
            return n
    return 200


def test_a_critical_alert_is_still_kept_when_warnings_are_not(monkeypatch):
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 1000)
    monkeypatch.setattr(core.os, "replace", _refused)
    assert _fill("warning") < 200
    core.append_event({"n": "critical", "severity": "critical"})
    assert core.read_events(limit=1)[0]["n"] == "critical"


@pytest.fixture
def held(monkeypatch):
    """The file with the alerts, held by another program for as many tries as said; and the pauses that were made."""
    left, pauses, opened = [0], [], Path.open

    def busy(path, *args, **more):
        if path == core.ALERTS_LOG and left[0] > 0:
            left[0] -= 1
            raise PermissionError(13, "held by another program")
        return opened(path, *args, **more)
    monkeypatch.setattr(Path, "open", busy)
    monkeypatch.setattr(core, "time", SimpleNamespace(sleep=pauses.append, time=time.time))
    return left, pauses


def test_an_alert_waits_for_a_history_that_is_held_for_a_moment(held):
    held[0][0] = 2
    core.append_event({"n": 1, "severity": "critical"})
    assert [e["n"] for e in core.read_events()] == [1] and len(held[1]) == 2 and core.storage_error() is None


def test_alerts_that_could_not_be_written_are_written_later_and_in_order(held):
    left, pauses = held
    left[0] = 1000
    for n in range(3):
        with pytest.raises(OSError):
            core.append_event({"n": n, "severity": "warning"})
    assert 0 < len(pauses) < 5                                  # it is not waited for with every line
    core.append_event({"n": "note", "severity": "info"})        # the other file is free
    assert "cannot write the alert history" in core.storage_error()
    left[0] = 0
    core.append_event({"n": 3, "severity": "critical"})
    core.append_event({"n": 4, "severity": "warning"})
    assert [e["n"] for e in core.read_events(severities=["critical", "warning"])] == [4, 3, 2, 1, 0]
    assert core.storage_error() is None


def test_no_more_than_so_many_wait(held, monkeypatch):
    monkeypatch.setattr(core, "MAX_WAITING", 5)
    held[0][0] = 1000
    for n in range(9):
        with pytest.raises(OSError):
            core.append_event({"n": n, "severity": "warning"})
    held[0][0] = 0
    core.write_waiting()
    *rows, gap = core.read_events()
    assert [e["n"] for e in rows] == [8, 7, 6, 5, 4]
    assert gap["title"] == "4 lines are missing in the history" and gap["severity"] == "warning"
    assert core.event_epoch(gap["ts"]) and gap["kind"] == "no-history"
    core.append_event({"n": 9, "severity": "warning"})              # said once
    assert [e.get("n") for e in core.read_events()] == [9, 8, 7, 6, 5, 4, None]


def test_of_too_many_that_wait_the_critical_ones_stay(held, monkeypatch):
    monkeypatch.setattr(core, "MAX_WAITING", 3)
    held[0][0] = 1000
    said = '"severity": "critical"'                                 # whoever chooses a name cannot pass for one
    for n, severity in enumerate(["critical", "warning", "critical", "warning", "warning", "critical", "critical"]):
        with pytest.raises(OSError):
            core.append_event({"n": n, "severity": severity, "source": said if severity == "warning" else ""})
    held[0][0] = 0
    core.write_waiting()
    *rows, gap = core.read_events()
    assert [e["n"] for e in rows] == [6, 5, 2] and gap["title"].startswith("4 lines")
    core._lost[core.EVENTS_LOG] = 1
    core.append_event({"n": "note", "severity": "info"})
    note, gap = core.read_events(severities=["info"])
    assert note["n"] == "note" and gap["title"] == "1 line is missing in the history"


def test_the_next_check_writes_what_waits_also_when_nothing_is_new(held, snap):
    detector = Detector(notify=False)
    snap["firewall"][0]["enabled"] = False
    held[0][0] = 1000
    detector.analyse(snap)
    held[0][0] = 0
    assert core.read_events() == []
    detector.analyse(snap)
    assert [e["kind"] for e in core.read_events()] == ["firewall"]


def test_reading_the_tail_of_a_large_history_skips_the_cut_first_line():
    line = json.dumps({"n": 0, "pad": "x" * 1000}) + "\n"
    with core.EVENTS_LOG.open("w", encoding="utf-8") as fh:
        for n in range(400):                          # about 400 KB, more than one read window
            fh.write(line.replace('"n": 0', f'"n": {n}'))
    assert os.path.getsize(core.EVENTS_LOG) > 256 * 1024
    rows = core.read_events(limit=5)
    assert [r["n"] for r in rows] == [399, 398, 397, 396, 395]
    assert all(len(r["pad"]) == 1000 for r in rows)   # every row is whole


def test_trusted_list_that_is_valid_json_but_not_an_object_is_ignored():
    core.ALLOWLIST.write_text('["10.10.10.5"]', encoding="utf-8")
    assert core.load_allowlist()["ips"] == [] and core.storage_error() is None


def test_powershell_children_do_not_inherit_a_module_path(monkeypatch):
    # PowerShell 7 hands down module folders that Windows PowerShell cannot load from
    monkeypatch.setenv("PSModulePath", "/somewhere/PowerShell/7/Modules")
    # ... and PowerShell is a .NET program: these make the runtime load a DLL of the caller's choosing
    for name in ("COR_ENABLE_PROFILING", "COR_PROFILER_PATH", "COMPlus_Version", "DOTNET_STARTUP_HOOKS",
                 "CORECLR_PROFILER"):
        monkeypatch.setenv(name, "planted")
    env = core.powershell_env({"ZTS_VALUE": "a\x00b\tc\x1b"})
    assert [name for name in env if name.upper() == "PSMODULEPATH"] == []
    # the one that is there says no: without it .NET may ask elsewhere, where the account can write
    assert {name: value for name, value in env.items() if name.upper().startswith(
        ("COR_", "CORECLR_", "COMPLUS_", "DOTNET_"))} == {"COR_ENABLE_PROFILING": "0"}
    assert env["ZTS_VALUE"] == "ab\tc"                    # control characters dropped, tab kept


@pytest.mark.skipif(os.name != "nt", reason="needs Windows")
def test_an_elevated_powershell_gets_an_environment_of_its_own(monkeypatch):
    """Built from a list, with the folders Windows names: nothing an ordinary program set comes along."""
    planted = "D:\\planted"
    for name in ("SystemRoot", "windir", "SystemDrive", "ComSpec", "ProgramFiles", "ProgramData", "USERPROFILE",
                 "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "PATH", "PATHEXT", "NEW_VARIABLE", "OPENSSL_CONF",
                 "__COMPAT_LAYER"):
        monkeypatch.setenv(name, planted)
    env = core.powershell_env()
    assert planted not in ";".join(env.values()) and not {"NEW_VARIABLE", "OPENSSL_CONF", "__COMPAT_LAYER"} & set(env)
    system = core._system_directory()
    assert env["SystemRoot"].lower() == str(system.parent).lower() and env["Path"].startswith(str(system))
    assert os.path.isdir(env["TEMP"]) and os.path.isdir(env["USERPROFILE"])
    assert core.run_powershell("$env:COR_ENABLE_PROFILING").stdout.strip() == "0"
    assert core.run_powershell("(Get-Item env:SystemRoot).Value").stdout.strip().lower() == str(system.parent).lower()


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
@pytest.mark.parametrize("there, admin", [(True, True), (True, False), (False, True)])
def test_what_powershell_writes_for_a_moment_is_where_only_administrators_can_write(monkeypatch, there, admin):
    monkeypatch.setattr(core, "installed", lambda: there)
    monkeypatch.setattr(core.ctypes.windll.shell32, "IsUserAnAdmin", lambda: admin)
    env = core.powershell_env()
    own = str(core.DATA / "temp")
    assert (env["TEMP"] == own, env["TMP"] == own) == ((True, True) if there and admin else (False, False))
    assert os.path.isdir(env["TEMP"])
    assert core.run_powershell("$env:TEMP").stdout.strip() == env["TEMP"]

    def refused(*_, **__):
        raise PermissionError(13, "no")
    monkeypatch.setattr(core.Path, "mkdir", refused)            # that keeps nothing from running
    assert core.powershell_env()["TEMP"] != own
