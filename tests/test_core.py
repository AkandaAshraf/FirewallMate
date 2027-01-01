"""State files and collector-output handling."""
import contextlib
import json
import os
import subprocess
import sys
import time
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace

import pytest

from ztmon import core


def test_norm_ip_unifies_the_forms_windows_logs():
    assert core.norm_ip("::ffff:10.10.10.5") == "10.10.10.5"
    assert core.norm_ip(" fe80::1%12 ") == "fe80::1"
    assert core.norm_ip("010.010.010.005") == "010.010.010.005"   # not an address: unchanged
    assert core.norm_ip(None) == "" and core.norm_ip("-") == "-"


def test_the_same_address_is_worked_out_once_and_what_is_kept_has_a_limit(monkeypatch):
    asked = []

    def counted(text):
        asked.append(text)
        return ip_address(text)
    monkeypatch.setattr(core, "ipaddress", SimpleNamespace(ip_address=counted))
    for _ in range(100):
        assert core.norm_ip("::ffff:192.0.2.201") == "192.0.2.201" and core.norm_ip("FE80::C9%7") == "fe80::c9"
    assert len(asked) == 2
    for n in range(9000):                                   # a flood of addresses from outside
        assert core.norm_ip(f"2001:DB8:0:0::{n:x}") == str(ip_address(f"2001:db8::{n:x}"))
    assert core._canonical.cache_info().currsize <= 8192
    assert core.norm_ip("::ffff:192.0.2.201") == "192.0.2.201"


def test_event_log_round_trip_newest_first():
    for i in range(30):
        core.append_event({"key": f"k{i}", "n": i})
    events = core.read_events(limit=5)
    assert [e["n"] for e in events] == [29, 28, 27, 26, 25]


def test_event_log_survives_garbage_lines():
    core.append_event({"n": 1})
    with core.EVENTS_LOG.open("a", encoding="utf-8") as fh:
        fh.write("not json\n[1,2]\n\n")
    core.append_event({"n": 2})
    assert [e["n"] for e in core.read_events()] == [2, 1]


def test_a_line_separator_in_a_file_name_does_not_hide_the_finding():
    for n, ch in enumerate("\u2028\u2029\x85\x1c\r"):
        core.append_event({"key": f"remote:Example Desk:c:\\users\\public\\a{ch}b\\desk.exe",
                           "severity": "critical", "n": n})
    events = core.read_events()
    assert [e["n"] for e in events] == [4, 3, 2, 1, 0]
    assert events[4]["key"].endswith("a\u2028b\\desk.exe")
    assert [e["n"] for e in core.read_events(limit=2)] == [4, 3]


def test_event_log_is_capped(monkeypatch):
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 2000)
    for i in range(200):
        core.append_event({"n": i, "pad": "x" * 50})
    assert core.EVENTS_LOG.stat().st_size < 4000
    assert core.EVENTS_LOG.with_name(core.EVENTS_LOG.name + ".1").exists()
    assert core.read_events(limit=1)[0]["n"] == 199


def test_allowlist_drops_anything_malformed():
    core.ALLOWLIST.write_text(json.dumps(
        {"ips": ["::ffff:10.10.10.5", 7, None, "  "], "users": "alice", "nodes": ["x"]}),
        encoding="utf-8")
    assert core.load_allowlist()["ips"] == ["10.10.10.5"]
    assert core.load_allowlist()["users"] == []
    core.ALLOWLIST.write_text("{broken", encoding="utf-8")
    assert core.load_allowlist()["ips"] == []


def test_unusable_state_files_are_reported_not_hidden(tmp_path, monkeypatch):
    import pytest
    # A folder where a file should be: opening it fails the way a
    # permissions problem does.
    blocked = tmp_path / "events.jsonl"
    blocked.mkdir()
    monkeypatch.setattr(core, "EVENTS_LOG", blocked)
    monkeypatch.setattr(core, "_storage_problems", {})
    assert core.storage_error() is None
    with pytest.raises(OSError):
        core.append_event({"n": 1})
    assert core.read_events() == []
    problem = core.storage_error()
    assert "cannot write the alert history" in problem and "cannot read the alert history" in problem

    # Once the file is usable again the warning clears by itself.
    blocked.rmdir()
    assert core.read_events() == []            # no file yet is normal, not a fault
    assert "cannot read" not in core.storage_error()
    core.append_event({"n": 2})
    assert [e["n"] for e in core.read_events()] == [2, 1]
    assert core.storage_error() is None


def test_settings_that_cannot_be_read_are_the_usual_ones_and_that_is_said(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "SETTINGS", tmp_path / "settings.json")
    usual = {"notify": True, "checkAfter": 20, "hidden": {}, "lists": None, "patternsDaily": True}
    assert core.load_settings() == usual and core.storage_error() is None       # nothing was chosen yet
    core.change_settings(lambda data: data.update(notify=False, checkAfter=60))
    read = Path.read_text

    def held(self, *args, **kwargs):
        raise PermissionError(13, "held")
    monkeypatch.setattr(Path, "read_text", held)
    assert core.load_settings() == usual and "cannot read the settings: held" in core.storage_error()
    monkeypatch.setattr(Path, "read_text", read)
    assert core.load_settings()["checkAfter"] == 60 and core.storage_error() is None
    for text in ("", '{"notify": fal', "[]", "[" * 100_000):
        core.SETTINGS.write_text(text, encoding="utf-8")
        core._storage_notes.clear()
        assert core.load_settings() == usual and "The file with the settings is damaged" in core.storage_error()
    core.change_settings(lambda data: data.update(checkAfter=5))
    assert core.load_settings()["checkAfter"] == 5 and "begun again" in core.storage_error()
    core._storage_notes.clear()


@pytest.mark.parametrize("before_it_is_held", [0, 1])
def test_a_choice_never_puts_the_usual_settings_in_the_place_of_the_owners(tmp_path, monkeypatch, before_it_is_held):
    """Another program can begin to hold the file at any moment, also just after it was read."""
    monkeypatch.setattr(core, "SETTINGS", tmp_path / "settings.json")
    chosen = {"checkAfter": 5, "lists": {"on": True, "at": "12:00"}, "patternsDaily": False}
    core.change_settings(lambda data: data.update(chosen))
    read, left, seen = Path.read_text, [before_it_is_held], []

    def held(self, *args, **kwargs):
        if self == core.SETTINGS:
            left[0] -= 1
            if left[0] < 0:
                raise PermissionError(13, "held")
        return read(self, *args, **kwargs)

    def change(data):
        seen.append(dict(data))
        data["notify"] = False
    with monkeypatch.context() as other:
        other.setattr(Path, "read_text", held)
        with contextlib.nullcontext() if before_it_is_held else pytest.raises(OSError, match="held by another"):
            core.change_settings(change)
    assert all(before.items() >= chosen.items() for before in seen) and len(seen) == before_it_is_held
    now = core.load_settings()
    assert now.items() >= chosen.items() and now["notify"] == (not before_it_is_held)
    assert core.storage_error() is None


def test_unreadable_trusted_list_is_reported(tmp_path, monkeypatch):
    blocked = tmp_path / "allowlist.json"
    blocked.mkdir()
    monkeypatch.setattr(core, "ALLOWLIST", blocked)
    monkeypatch.setattr(core, "_storage_problems", {})
    assert core.load_allowlist()["ips"] == []
    assert "cannot read the trusted list" in core.storage_error()
    monkeypatch.setattr(core, "ALLOWLIST", tmp_path / "missing.json")
    core.load_allowlist()
    assert core.storage_error() is None


def test_snapshot_normalisation_handles_powershell_quirks():
    snap = core.normalise_snapshot({
        "ok": True,
        "tcp": {},                                   # empty array arrives as {}
        "failedLogons": {"srcIp": "10.10.10.5"},     # one-element array arrives bare
        "ztInterfaces": {"nwid": "1234567890abcdef", "ips": "10.10.10.201",
                         "nets": "10.10.10.201/24"},
        "zt": {"networks": {"assignedAddresses": "10.10.10.201/24"}, "peers": {}},
        "errors": [],
    })
    assert snap["tcp"] == []
    assert snap["failedLogons"] == [{"srcIp": "10.10.10.5"}]
    assert snap["ztInterfaces"][0]["ips"] == ["10.10.10.201"]
    assert snap["zt"]["networks"][0]["assignedAddresses"] == ["10.10.10.201/24"]
    assert snap["zt"]["peers"] == [] and snap["errors"] == {}


# ------------------------------------------------------------ where state lives
def test_state_folder_follows_the_install_location(monkeypatch, tmp_path):
    monkeypatch.delenv("ZTSENTINEL_DATA", raising=False)
    program_files = tmp_path / "Program Files"
    installed = program_files / "FirewallMate"
    installed.mkdir(parents=True)
    # what Windows itself says its folders are; the 64-bit one is not there for a 32-bit Python
    folders = {"ProgramFiles": tmp_path / "elsewhere", "ProgramFilesX86": program_files,
               "ProgramFilesX64": None, "ProgramData": tmp_path / "ProgramData"}
    monkeypatch.setattr(core, "_known_folder", folders.get)

    # a checkout keeps state beside the code
    monkeypatch.setattr(core, "ROOT", tmp_path / "checkout")
    assert core._default_data_dir() == tmp_path / "checkout" / "data"
    # ... unless told otherwise, which is how the tests get a throwaway folder
    monkeypatch.setenv("ZTSENTINEL_DATA", str(tmp_path / "custom"))
    assert core._default_data_dir() == tmp_path / "custom"
    monkeypatch.delenv("ZTSENTINEL_DATA")

    # an installed copy keeps it in ProgramData, whichever Program Files it is under
    monkeypatch.setattr(core, "ROOT", installed.resolve())
    assert core._default_data_dir() == tmp_path / "ProgramData" / "FirewallMate"
    folders["ProgramData"] = None                     # Windows would not say: the usual place
    assert str(core._default_data_dir()) == str(core.Path(r"C:\ProgramData") / "FirewallMate")
    folders["ProgramData"] = tmp_path / "ProgramData"

    # and nothing in the environment moves it: the installed dashboards run with
    # administrator rights, and any program running as the user can set these
    monkeypatch.setenv("ZTSENTINEL_DATA", str(tmp_path / "planted"))
    for name in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        monkeypatch.setenv(name, str(tmp_path / "planted"))
    assert core._default_data_dir() == tmp_path / "ProgramData" / "FirewallMate"


def test_a_checkout_cannot_pass_for_an_installed_copy_through_the_environment(monkeypatch, tmp_path):
    # the other way round: pointing %ProgramFiles% at a checkout changes nothing either
    monkeypatch.delenv("ZTSENTINEL_DATA", raising=False)
    checkout = tmp_path / "checkout"
    for name in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setattr(core, "ROOT", checkout)
    assert core._default_data_dir() == checkout / "data"


# ------------------------------------------------------- the PowerShell bridge
class _Proc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


def test_powershell_gets_values_through_the_environment_only(monkeypatch):
    seen = {}

    def fake_run(cmd, timeout, env):
        seen.update(cmd=cmd, timeout=timeout, env=env)
        return _Proc("ok")

    monkeypatch.setattr(core, "_run", fake_run)
    hostile = '$(calc); `whoami`\x00\x07 "x"\ttab'
    core.run_powershell("'constant script'", {"ZTS_VALUE": hostile, "ZTS_NUM": 7}, timeout=5)
    # the script is untouched; in front of it go two constants
    assert seen["cmd"][-2:] == ["-Command",
                                core.PS_MODULE_PATH + "; " + core.UTF8_OUTPUT + "; 'constant script'"]
    assert core.PS_MODULE_PATH.startswith("$env:PSModulePath = ") and "$env:" not in core.PS_MODULE_PATH[5:]
    assert hostile not in " ".join(seen["cmd"])
    assert seen["env"]["ZTS_VALUE"] == '$(calc); `whoami` "x"\ttab'   # NUL and BEL dropped
    assert seen["env"]["ZTS_NUM"] == "7" and seen["timeout"] == 5
    assert "-NonInteractive" in seen["cmd"]


def test_a_run_gives_back_what_was_said_as_utf8():
    code = ("import sys; sys.stdout.buffer.write('Zo\u00eb\\r\\nx'.encode() + b'\\xff'); "
            "sys.stderr.write('e' * 200000); sys.exit(3)")
    done = core._run([sys.executable, "-c", code], 30, dict(os.environ))
    assert (done.stdout, len(done.stderr), done.returncode) == ("Zo\u00eb\nx\ufffd", 200000, 3)


# A child that starts one of its own, which keeps the output open and outlives it
_LEAVES_ONE = ("import subprocess, sys, time; "
               "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(40)']); "
               "print('said', flush=True); time.sleep(float(sys.argv[1]))")


def test_a_time_limit_holds_although_something_keeps_the_output_open():
    began = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired) as cut_off:
        core._run([sys.executable, "-c", _LEAVES_ONE, "40"], 5, dict(os.environ))
    assert time.monotonic() - began < 20
    assert cut_off.value.output.strip() == b"said"          # what it had said by then is still of use


def test_a_program_that_leaves_one_behind_is_not_waited_for(monkeypatch):
    monkeypatch.setattr(core, "OUTPUT_CLOSES_WITHIN", 0.5)
    began = time.monotonic()
    done = core._run([sys.executable, "-c", _LEAVES_ONE, "0"], 30, dict(os.environ))
    assert done.stdout.strip() == "said" and time.monotonic() - began < 20


def test_collector_command_line_is_built_from_numbers_only(monkeypatch):
    seen = {}

    def fake_run(cmd, timeout, env):
        seen["cmd"], seen["timeout"] = cmd, timeout
        return _Proc('{"ok": true, "tcp": {}}')

    monkeypatch.setattr(core, "_run", fake_run)
    snap = core.run_collector(lookback_minutes=30, max_events=50)
    assert snap["ok"] is True and snap["tcp"] == []                      # normalised
    assert seen["cmd"][seen["cmd"].index("-File") + 1] == str(core.COLLECT_PS1)
    assert seen["cmd"][-4:] == ["-LogonLookbackMinutes", "30", "-MaxEvents", "50"]
    assert seen["timeout"] == 90
    core.run_collector(include_firewall_rules=True)
    assert seen["cmd"][-1] == "-IncludeFirewallRules" and seen["timeout"] == 240   # the audit gets longer
    core.run_collector(timeout=7)
    assert seen["timeout"] == 7


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
def test_where_remote_desktop_waits_is_read_from_windows_and_nothing_is_changed(monkeypatch):
    places = {"Console": None, "RDP-Tcp": 3390, "Second": 33890, "Odd": "3391", "Zero": 0}

    def opened(_, path):
        assert path in places or path.endswith("WinStations")
        return contextlib.nullcontext(path)

    def value(name, what):
        assert what == "PortNumber"
        if places[name] is None:
            raise FileNotFoundError(2, "not there")
        return places[name], 4
    # only these may be used: none of them writes
    monkeypatch.setitem(sys.modules, "winreg", SimpleNamespace(
        HKEY_LOCAL_MACHINE=0, OpenKey=opened, QueryInfoKey=lambda key: (len(places), 0, 0),
        EnumKey=lambda key, n: list(places)[n], QueryValueEx=value))
    monkeypatch.setattr(core, "_run", lambda *_: _Proc('{"ok": true}'))
    assert core.run_collector()["remoteDesktopPorts"] == [3390, 33890]
    places.clear()
    assert core.remote_desktop_ports() is None

    def refused(*_):
        raise PermissionError(5, "Access is denied")
    monkeypatch.setattr(sys.modules["winreg"], "OpenKey", refused)
    assert core.remote_desktop_ports() is None


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
@pytest.mark.parametrize("place", ["Environment", "Volatile Environment", "Volatile Environment\\7", ""])
def test_a_variable_of_the_account_is_found_in_each_place_that_windows_has(monkeypatch, place):
    places = {"Environment": ["Path"], "Volatile Environment": ["USERNAME"], "Volatile Environment\\1": ["SESSIONNAME"],
              "Volatile Environment\\7": []}
    if place:
        places[place].append("Fm_Example")

    def opened(_, path):
        if path not in places:
            raise FileNotFoundError(2, "not there")
        return contextlib.nullcontext(path)

    def below(path):
        return [name.rpartition("\\")[2] for name in places if name.startswith(path + "\\")]
    # only these may be used: none of them writes
    monkeypatch.setitem(sys.modules, "winreg", SimpleNamespace(
        HKEY_CURRENT_USER=0, OpenKey=opened, QueryInfoKey=lambda path: (len(below(path)), len(places[path]), 0),
        EnumKey=lambda path, n: below(path)[n], EnumValue=lambda path, n: (places[path][n], "x", 1)))
    assert core.account_sets("fm_EXAMPLE") is bool(place)
    del places["Volatile Environment"]
    assert core.account_sets("FM_EXAMPLE") is (place == "Environment")


def test_a_variable_that_nobody_set_is_not_found_in_the_real_places():
    assert not core.account_sets("FIREWALLMATE_TEST_THAT_NOBODY_SETS")


def test_every_way_the_collector_can_fail_is_reported(monkeypatch):
    def collector(result):
        def fake_run(cmd, timeout, env):
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(core, "_run", fake_run)
        return core.run_collector()

    cases = [
        (subprocess.TimeoutExpired("powershell", 90), "did not finish in 90 seconds"),
        (FileNotFoundError("no powershell here"), "could not start the collector"),
        (_Proc(stdout="   ", stderr="Access is denied"), "Access is denied"),
        (_Proc(stdout=""), "collector produced no output"),
        (_Proc(stdout="Warning: not json"), "bad JSON from collector"),
        (_Proc(stdout="[1, 2]"), "something other than an object"),
    ]
    for result, expected in cases:
        snap = collector(result)
        assert snap["ok"] is False and expected in snap["fatal"] and snap["errors"] == {}


def test_a_pc_without_memory_is_named_as_the_reason(monkeypatch):
    def memory(free, commit_free):
        def answer(pointer):
            now = pointer._obj
            assert now.size == 64
            now.total, now.free, now.commit, now.commit_free = 16 * 2**30, free, 32 * 2**30, commit_free
            return 1
        kernel = type("kernel", (), {"GlobalMemoryStatusEx": staticmethod(answer)})
        monkeypatch.setattr(core.ctypes, "windll", type("w", (), {"kernel32": kernel}), raising=False)
        return core.short_of_memory()

    assert memory(4 * 2**30, 8 * 2**30) == ""
    assert "0.5 of 16 GB free" in memory(2**29, 8 * 2**30)
    assert "short of memory" in memory(4 * 2**30, 2**30)             # nothing left to hand out, whatever is free
    monkeypatch.setattr(core.ctypes, "windll", None, raising=False)
    assert core.short_of_memory() == ""


def test_a_check_that_ran_out_of_time_says_why(monkeypatch):
    def fake_run(cmd, timeout, env):
        raise subprocess.TimeoutExpired("powershell", timeout)
    monkeypatch.setattr(core, "_run", fake_run)
    monkeypatch.setattr(core, "short_of_memory", lambda: "this PC is short of memory")
    assert core.run_collector() == {"ok": False, "slow": True, "errors": {}, "fatal":
                                    "the check did not finish in 90 seconds: this PC is short of memory"}


def test_snapshot_normalisation_drops_rows_that_are_not_objects():
    snap = core.normalise_snapshot({
        "tcp": [{"lport": 1}, "junk", 7, None],
        "zt": "not an object",
        "firewallWideAllows": {"rule": "r", "profiles": "Public", "remoteAddresses": {}},
        "localIps": "10.10.10.201",
        "errors": "nope",
    })
    assert snap["tcp"] == [{"lport": 1}]
    assert snap["zt"] == {"networks": [], "peers": []}
    assert snap["firewallWideAllows"] == [{"rule": "r", "profiles": ["Public"], "remoteAddresses": []}]
    assert snap["localIps"] == ["10.10.10.201"] and snap["errors"] == {}


def test_saving_the_trusted_list_keeps_only_known_fields():
    core.save_allowlist({"ips": ["10.10.10.5", 7], "users": None, "nodes": ["x"], "note": "mine"})
    saved = json.loads(core.ALLOWLIST.read_text(encoding="utf-8"))
    assert saved["ips"] == ["10.10.10.5"] and saved["users"] == [] and "nodes" not in saved
    assert not core.ALLOWLIST.with_name(core.ALLOWLIST.name + ".tmp").exists()   # written in one step


def test_event_read_limit_is_clamped_and_a_cut_first_line_is_skipped(monkeypatch):
    for i in range(40):
        core.append_event({"n": i, "pad": "x" * 3000})       # lines longer than the 2 KB estimate
    assert len(core.read_events(limit=0)) == 1               # at least one
    rows = core.read_events(limit=10)
    assert rows and rows[0]["n"] == 39 and all(isinstance(r["n"], int) for r in rows)
    assert len(core.read_events(limit=10 ** 9)) == 40        # huge limits are capped, not crashed


# ------------------------------------------------- what an earlier version got wrong
def old_line(**more):
    return {"kind": "unusual", "severity": "warning", "source": "8.8.4.4", "key": "unusual:slow-scan:8.8.4.4",
            "ts": "2026-12-24T07:54:26+00:00", "title": "x", "meta": {"problem": "slow-scan"}, **more}


def test_only_the_known_false_alarm_of_an_earlier_version_is_called_one():
    assert "false alarm" in core.mistaken(old_line())
    for other in (old_line(version="2.1.0"), old_line(source="192.168.50.77"), old_line(source=None),
                  old_line(meta=None), old_line(meta={"problem": "new-peer"}), old_line(kind="inbound"), {}):
        assert core.mistaken(other) == "", other


def test_a_line_of_the_history_says_which_version_wrote_it():
    from ztmon import __version__
    core.append_event(old_line())
    row, = core.read_events()
    assert row["version"] == __version__ and core.mistaken(row) == ""


def test_an_ai_is_told_that_an_old_alarm_was_most_likely_false():
    from ztmon import redact
    red = redact.Redactor()
    rows = redact._history([{**old_line(), "mistaken": "x"}, old_line(version="2.1.0")], red)
    assert sorted("most_likely_a_false_alarm_of_an_older_version" in r for r in rows) == [False, True]
    assert "8.8.4.4" not in str(rows)


def test_an_ai_is_told_which_lines_others_may_have_written():
    from ztmon import redact
    red = redact.Redactor()
    rows = redact._history([old_line(version="2.1.0"), old_line(version="2.1.0", unverified=True)], red)
    assert [(r["alerts"], "unverified_from_a_folder_that_others_could_change" in r) for r in rows] in (
        [(1, False), (1, True)], [(1, True), (1, False)])


def test_a_program_that_never_stops_talking_does_not_fill_the_memory(monkeypatch):
    monkeypatch.setattr(core, "MAX_OUTPUT", 200_000)
    done = core._run([sys.executable, "-c", "import sys\nfor _ in range(100): sys.stdout.write('x' * 65536)"], 60, None)
    assert done.returncode == 0 and 200_000 <= len(done.stdout) < 200_000 + 65536 + 1
