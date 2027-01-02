"""Programs with a borrowed name (ztmon/names.py), and one name in two places (ztmon/novelty.py)."""
import json
import sys
import time

import pytest

from conftest import ZT_IP
from ztmon import core, etw, flows, names, novelty, redact
from ztmon.names import IMITATED, OF_WINDOWS, false_name, has_the_name
from ztmon.threat import Detector

DOWNLOADS = "C:\\Users\\sam\\Downloads\\"
SYSTEM = "C:\\Windows\\System32\\"


@pytest.fixture(autouse=True)
def windows_is_on_c(monkeypatch):
    monkeypatch.setattr(etw, "_folders", lambda: (
        "C:\\Windows", ("C:\\Program Files", "C:\\Program Files (x86)"), "C:\\ProgramData"))
    monkeypatch.setattr("ztmon.names._folders", etw._folders)


@pytest.mark.parametrize("program, path, real", [
    ("svchost", SYSTEM + "svchost.exe", ""), ("svchost", "c:/windows/syswow64/svchost.exe", ""),
    ("SvcHost", "C:\\WINDOWS\\system32\\SvcHost.exe", ""), ("explorer", "C:\\Windows\\explorer.exe", ""),
    ("wmiprvse", SYSTEM + "wbem\\WmiPrvSE.exe", ""), ("System", "System", ""),
    ("powershell", SYSTEM + "WindowsPowerShell\\v1.0\\powershell.exe", ""),
    ("svchost", DOWNLOADS + "svchost.exe", "svchost"), ("svchost.exe", "D:\\x\\svchost.exe", "svchost"),
    ("svchost", "C:\\Windows\\svchost.exe", "svchost"), ("svchost", "C:\\Windows\\Fonts\\svchost.exe", "svchost"),
    ("svchost", "C:\\Windows\\Temp\\svchost.exe", "svchost"), ("svchost", SYSTEM + "Tasks\\svchost.exe", "svchost"),
    ("svchost", "D:\\Windows\\System32\\svchost.exe", "svchost"),
    ("svchost", "\\\\server\\share\\Windows\\System32\\svchost.exe", "svchost"),
    ("svchost", "C:\\Windows\\System32x\\svchost.exe", "svchost"),
    ("explorer", SYSTEM + "drivers\\..\\..\\..\\x\\explorer.exe", "explorer"),
    ("system", "C:\\x\\System.exe", "system"), ("lsass", "C:\\Program Files\\Demo\\lsass.exe", "lsass"),
    ("svchost", None, ""), ("demo", DOWNLOADS + "demo.exe", "")])
def test_a_name_of_windows_belongs_to_the_file_where_windows_keeps_it(program, path, real):
    assert false_name(program, etw.describe(path or "")[1], path) == real


@pytest.mark.parametrize("folder, real", [
    ("windows", ""), ("unknown", ""), ("program files", "svchost"), ("another folder", "svchost"),
    ("user-writable folder", "svchost")])
def test_the_connection_events_only_know_the_sort_of_folder(folder, real):
    assert false_name("svchost", folder) == real


@pytest.mark.parametrize("name, real", [
    ("scvhost", "svchost"), ("svhost", "svchost"), ("svchosts", "svchost"), ("svch0st", "svchost"),
    ("svchost32", ""), ("Isass", "lsass"), ("lsas", "lsass"), ("lsasss", "lsass"), ("expl0rer", "explorer"),
    ("explore", "explorer"), ("winlogin", "winlogon"), ("rundl132", "rundll32"), ("xsvchost", "svchost"),
    ("service", ""), ("services", ""), ("iexplore", ""), ("explorer++", ""), ("class", ""), ("host", ""), ("", ""),
    ("chrome", ""), ("node", ""), ("openvpn", ""), ("zerotier-one_x64", "")])
def test_almost_the_name_of_windows(name, real):
    assert false_name(name, "windows", SYSTEM + name + ".exe") == real
    assert false_name(name + ".EXE", "windows") == real


@pytest.mark.parametrize("name", ["svchost.scr", "SvcHost.COM", "svchost.tmp", "svchost.exe.exe", "svchost.pdf.exe",
                                  "svchost (1)", "svchost_"])
def test_another_ending_hides_no_name(name):
    # Windows runs a file whatever its ending is, and its own programs all end in .exe
    for folder in ("windows", "user-writable folder"):
        assert false_name(name, folder) == "svchost" and has_the_name(name, "svchost")
    assert false_name(name, "windows", SYSTEM + name) == "svchost"


@pytest.mark.parametrize("name, real", [
    ("svch\u043est", "svchost"), ("\u0455v\u0441h\u043est", "svchost"),              # Cyrillic
    ("\u0455\u0475\u0441\u04bb\u043e\u0455\u0442", "svchost"), ("\u0421SR\u0405\u0405", "csrss"),
    ("\u03b5xpl\u03bfr\u03b5r", "explorer"), ("l\u0585\u0578\u0585ui", ""),              # Greek, Armenian
    ("\uff53\uff56\uff43\uff48\uff4f\uff53\uff54", "svchost"),                         # full width
    ("sv\u00e7h\u00f8st", "svchost"), ("\u1d04srss", "csrss"),                         # Latin with more to it
    ("5vch0st", "svchost"), ("1sass", "lsass"), ("Iogonui", "logonui"), ("rund1132", "rundll32"),
    ("syst3m", "system"), ("vvinlogon", "winlogon"), ("srnss", "smss"), ("scvh0st", "svchost"),
    ("\u0441md", "cmd"), ("ism", ""), ("cmder", ""), ("\u0441\u0438\u0441\u0442\u0435\u043c\u0430", ""),
    ("system32", ""), ("services.host", ""), ("dllhst3g", ""), ("consent", "")])
def test_letters_that_look_like_others(name, real):
    for folder in ("windows", "another folder"):
        assert false_name(name, folder) == real
    assert not real or not has_the_name(name, real)


def test_no_program_of_windows_imitates_another():
    assert set(IMITATED) <= OF_WINDOWS
    assert not [name for name in OF_WINDOWS if false_name(name, "windows")]


def test_what_is_told_of_a_borrowed_name(snap):
    snap["tcp"] = [{"state": "Listen", "local": "0.0.0.0", "lport": 50200, "proc": "svchost",
                    "path": DOWNLOADS + "svchost.exe"}]
    snap["programs"] = [("svchost", "user-writable folder"), ("svchost", "windows"), ("scvhost", "program files")]
    found = [e for e in Detector(notify=False).analyse(snap) if e["meta"].get("problem") == "false-name"]
    assert [(e["severity"], e["source"], e["title"]) for e in found] == [
        ("warning", None, "svchost has the name of a program of Windows and is not that one"),
        ("warning", None, "scvhost has almost the name of a program of Windows and is not that one")]
    assert "Downloads or Temp" in found[0]["detail"] and "Windows has a svchost of its own" in found[0]["detail"]
    assert "Program Files folder" in found[1]["detail"] and "is called svchost" in found[1]["detail"]
    assert ["an honest program" in e["detail"] for e in found] == [False, True]     # not of svchost in Downloads
    assert "sam" not in json.dumps(found)                           # the folder's name can be a person's
    rows = [redact._finding(e, redact.Redactor(snap)) for e in found]
    assert [r["what"] for r in rows] == ["false-name"] * 2
    assert [r["has_or_resembles_the_name_of_this_program_of_windows"] for r in rows] == ["svchost"] * 2
    assert [r["its_own_file_is_in"] for r in rows] == ["user-writable folder", "program files"]


def test_it_notifies_once_and_stays_while_the_program_runs(snap, monkeypatch):
    told = []
    monkeypatch.setattr("ztmon.threat._toast_async", lambda title, body: told.append(title))
    snap["programs"] = [("svchost", "another folder")]
    detector = Detector(notify=True)
    for _ in range(3):
        assert [e for e in detector.analyse(snap) if e["meta"].get("problem") == "false-name"]
    assert len([t for t in told if "svchost has the name" in t]) == 1


# ------------------------------------------------- one name in two places
def listen(proc, path, port=50100, local="0.0.0.0"):
    return {"state": "Listen", "local": local, "lport": port, "proc": proc, "path": path}


class Pc:
    def __init__(self, monkeypatch):
        self.now = 1_800_000_000.0
        monkeypatch.setattr(novelty.time, "time", lambda: self.now)
        self.base = novelty.Baseline()

    def look(self, *rows):
        self.now += novelty.SHOWN_SECONDS + 1
        return self.base.look([], novelty.listener_rows({"tcp": list(rows)}), set(), set(), frozenset({22}), 49152)

    def learned(self, *rows):
        self.look(*rows)
        self.now += novelty.LEARN_SECONDS
        assert self.look(*rows) == []
        return self


@pytest.fixture
def pc(monkeypatch):
    return Pc(monkeypatch)


INSTALLED = listen("node", "C:\\Program Files\\nodejs\\node.exe")


def test_a_known_name_does_not_vouch_for_a_file_in_another_folder(pc):
    pc.learned(INSTALLED)
    assert pc.look({**INSTALLED, "lport": 50111}) == []             # the same program at another temporary port
    (event,) = pc.look(INSTALLED, listen("node", DOWNLOADS + "node.exe"))       # and at the same port, beside it
    assert event["severity"] == "warning" and "not from this folder" in event["detail"]
    assert pc.look(INSTALLED, listen("node", DOWNLOADS + "node.exe", 50123)) == []         # told once
    (event,) = pc.look(listen("node", "D:\\tools\\node.exe"))
    assert event["severity"] == "warning" and "not from this folder" in event["detail"]
    (event,) = pc.look(listen("other", "D:\\tools\\other.exe"))
    assert event["severity"] == "info" and "not from this folder" not in event["detail"]
    (event,) = pc.look(listen("other", "D:\\tools\\other.exe", 4444))           # the same file at a fixed port
    assert event["severity"] == "info" and "not from this folder" not in event["detail"]


def test_a_new_version_in_a_folder_of_its_own_is_the_same_program(pc):
    def chat(version):
        return listen("chat", f"C:\\Users\\sam\\AppData\\Local\\Chat\\app-{version}\\chat.exe")
    pc.learned(chat("1.0.9001"))
    assert pc.look(chat("1.0.9002")) == [] and pc.look(chat("1.1")) == [] and pc.look(chat("12.0.1.7")) == []
    assert len(pc.look(listen("chat", "C:\\Users\\sam\\AppData\\Local\\Chatter\\app-1.0.9001\\chat.exe"))) == 1


TEMP = "C:\\Users\\sam\\AppData\\Local\\Temp\\"


def test_a_new_folder_in_temp_at_each_start_is_told_once_a_day(pc):
    pc.learned(INSTALLED)
    told = []
    for n in range(48):                                 # every hour, for two days
        found = pc.look(INSTALLED, listen("devsrv", f"{TEMP}tmp{chr(97 + n % 26)}q_zw{chr(103 + n % 7)}x\\devsrv.exe"))
        assert found and {e["severity"] for e in found} == {"warning"}          # the card is there all the time
        told += [e["key"] for e in found]
    assert "new folder in Temp at each start" in found[0]["detail"]
    assert len(set(told)) == 3 and told == sorted(told)                         # it began in the morning
    held = [name for name in pc.base.listeners if name.startswith("devsrv|")]
    assert len(held) == novelty.MAX_PASSING             # and they do not use up the places of the others
    # another name, another port, or a folder that is not directly in Temp: told at once
    assert len(pc.look(INSTALLED, listen("other", TEMP + "tmpaq\\other.exe"))) == len(found) + 1
    assert len(pc.look(INSTALLED, listen("devsrv", TEMP + "tmpaq\\devsrv.exe", 4444))) == len(found) + 2
    assert len(pc.look(INSTALLED, listen("devsrv", DOWNLOADS + "devsrv.exe"))) == len(found) + 3


@pytest.mark.parametrize("path, one", [
    (TEMP + "abc\\x.exe", True), ("C:\\Windows\\Temp\\abc\\d\\x.exe", True), ("D:\\tmp\\abc\\x.exe", True),
    (TEMP + "x.exe", False), ("C:\\Users\\temp\\Downloads\\x.exe", False), ("C:\\Program Files\\Temp\\a\\x.exe", False),
    ("", False), (None, False)])
def test_which_folders_come_and_go(path, one):
    assert bool(novelty.passing(path)) is one
    if one:
        assert novelty.passing(path) == novelty.passing(path.replace("abc", "xyz_k"))
        assert novelty.place(path) != novelty.place(path.replace("abc", "xyz_k"))
        assert novelty.passing(path) != novelty.passing(path.replace("x.exe", "y.exe"))


def test_many_that_begin_at_once_share_a_card_that_names_each(pc, snap):
    pc.learned(INSTALLED)
    rows = [listen(f"tool{chr(97 + n)}", f"{DOWNLOADS}tool{chr(97 + n)}.exe", 5000 + n) for n in range(15)]
    assert len(pc.look(*rows[:3])) == 3                                         # a few are told one by one
    found = pc.look(INSTALLED, *rows, listen("sshd", DOWNLOADS + "sshd.exe", 22),
                    listen("plain", INSTALLED["path"].replace("node.exe", "plain.exe"), 6000))
    assert sorted((e["severity"], e["title"]) for e in found) == [
        ("info", "plain has started accepting connections"),
        ("warning", "12 programs have started accepting connections"),
        ("warning", "sshd has started accepting connections")]
    (card,) = (e for e in found if e["meta"].get("programs"))
    assert all(f"tool{chr(97 + n)} (port {5000 + n})" in card["detail"] for n in range(3, 15))
    assert redact._finding(card, redact.Redactor(snap))["processes"][:2] == ["toold", "toole"]
    assert pc.look(INSTALLED, *rows) == []                                      # told once
    many = [listen(f"more{chr(97 + n)}", f"D:\\x\\more{chr(97 + n)}.exe", 7000 + n) for n in range(5)]
    assert {e["severity"] for e in pc.look(*many)} == {"info"}                  # notes are not put together


@pytest.mark.parametrize("path", [None, "", "System", "node.exe", "C:\\Windows\\System32\\a.exe",
                                  "C:\\Program Files\\Demo\\a.exe"])
def test_no_place_where_only_administrators_put_programs_or_where_it_is_not_known(path):
    assert novelty.place(path) == ""


def test_the_folder_is_not_written_down_in_words(pc):
    pc.learned(listen("chat", DOWNLOADS + "chat.exe"))
    kept = (core.DATA / "baseline.json").read_text(encoding="utf-8")
    assert "chat|dynamic|" in kept and "sam" not in kept and "ownloads" not in kept


def test_after_the_update_what_runs_under_a_known_name_is_not_told_all_at_once(pc):
    chat, tool = listen("chat", DOWNLOADS + "chat.exe"), listen("tool", "D:\\tools\\tool.exe", 4444)
    pc.learned(INSTALLED, chat, tool)
    kept = json.loads((core.DATA / "baseline.json").read_text(encoding="utf-8"))
    assert kept.pop("placed") is True
    kept["listeners"] = {"|".join(name.split("|")[:2]): day for name, day in kept["listeners"].items()}
    (core.DATA / "baseline.json").write_text(json.dumps(kept), encoding="utf-8")
    pc.base = novelty.Baseline()
    assert pc.look() == []                                          # nothing could be read: that settles nothing
    new = listen("fresh", DOWNLOADS + "fresh.exe")
    assert [e["meta"]["proc"] for e in pc.look(INSTALLED, chat, new)] == ["fresh"]          # but a new name is told
    assert [e["meta"]["proc"] for e in pc.look(tool)] == ["tool"]           # and what was not running then
    assert [e["meta"]["proc"] for e in pc.look(listen("chat", "E:\\chat.exe"))] == ["chat"]
    pc.base = novelty.Baseline()
    assert pc.look(INSTALLED, chat, new, tool) == []


def test_the_dashboard_hands_over_what_uses_the_network(snap):
    import sentinel_app
    before = sentinel_app.connections.programs()
    sentinel_app.connections._programs, kept = (lambda pid: ("svchost", "another folder")), \
        sentinel_app.connections._programs
    try:
        sentinel_app.connections.add("tcp", "out", 4711, ZT_IP, 50500, "203.0.113.9", 443)
        assert ("svchost", "another folder") in sentinel_app._with_news(snap)["programs"]
    finally:
        sentinel_app.connections._programs = kept
        for ident in [i for i, g in sentinel_app.connections._groups.items() if g["folder"] == "another folder"]:
            del sentinel_app.connections._groups[ident]
        sentinel_app.connections._recount()
        sentinel_app.connections._borrowed.clear()
    assert sentinel_app.connections.programs() == before


@pytest.mark.parametrize("path, told", [
    ("C:\\Windows\\svchost.exe", True), ("C:\\Windows\\Fonts\\svchost.exe", True), (SYSTEM + "svchost.exe", False),
    ("C:\\Windows\\SysWOW64\\svchost.exe", False), ("", False)])
def test_a_name_of_windows_in_the_wrong_place_there_is_told_when_it_only_calls_out(snap, path, told):
    class Known:
        path = staticmethod(lambda pid: path)

        def __call__(self, pid):
            return "svchost", "windows"
    seen = flows.Flows(Known(), lambda: 1_800_000_000.0)
    seen.add("tcp", "out", 4711, ZT_IP, 50500, "203.0.113.9", 443)
    snap["programs"] = seen.programs()
    detector = Detector(notify=False)
    found = [e for e in detector.analyse(snap) if e["meta"].get("problem") == "false-name"]
    assert [e["key"] for e in found] == ["unusual:false-name:svchost|windows"] * told
    if told:                                                        # and one card when it listens as well
        assert "its file is in the Windows folder" in found[0]["detail"]
        assert redact._finding(found[0], redact.Redactor(snap))["its_own_file_is_in"] == "windows"
        snap["tcp"] = [listen("svchost", path, 50200)]
        assert len([e for e in detector.analyse(snap) if e["meta"].get("problem") == "false-name"]) == 1


def test_the_list_of_connections_calls_no_name_of_windows_in_the_wrong_place_there_safe():
    paths = {1: SYSTEM + "svchost.exe", 2: "C:\\Windows\\svchost.exe"}

    class Known:
        path = staticmethod(paths.get)

        def __call__(self, pid):
            return "svchost", "windows"
    seen = flows.Flows(Known(), lambda: 1_800_000_000.0)
    for pid in paths:
        seen.add("udp", "out", pid, ZT_IP, 50500 + pid, "203.0.113.9", 53)
    said = {g["folder"]: (g["verdict"]["verdict"], g["verdict"]["by"]) for g in seen.view()["groups"]}
    assert said == {"windows": ("safe", "rules"), names.MISPLACED: ("waiting", "")}
    batch = seen.next_batch()
    assert [g["program_folder"] for g in batch["groups"]] == [names.MISPLACED]
    seen.answered(batch["id"], [{"n": 1, "verdict": "safe", "why": "x"}], "claude")
    (verdict,) = [g["verdict"] for g in seen.view()["groups"] if g["folder"] == names.MISPLACED]
    assert verdict["verdict"] == "unusual" and "not where Windows keeps that program" in verdict["why"]


def test_a_crowd_of_others_does_not_hide_a_borrowed_name():
    now, names = [1_800_000_000.0], {}
    seen = flows.Flows(lambda pid: names[pid], lambda: now[0])

    def call(pid, name, folder):
        names[pid] = (name, folder)
        seen.add("tcp", "out", pid, ZT_IP, 50500, "203.0.113.9", 443)
    for n in range(flows.MAX_GROUPS):
        call(n, f"part{n}", "program files")
    before = seen.unlisted
    call(9000, "plain", "user-writable folder")
    call(9001, "svchost", "user-writable folder")
    assert seen.unlisted == before + 2                              # neither found a place
    assert ("svchost", "user-writable folder") in seen.programs()
    for n in range(flows.MAX_BORROWED):                             # and many borrowed names do not grow without end
        call(10_000 + n, f"svchost ({n})", "another folder")
    held = seen.programs()
    assert len(held) == flows.MAX_GROUPS - flows.KEPT_FREE + flows.MAX_BORROWED
    assert ("svchost (0)", "another folder") in held and ("svchost", "user-writable folder") not in held
    now[0] += 86401
    assert seen.programs() == []


def test_what_windows_says_of_a_file_counts_more_than_what_the_program_says(snap, monkeypatch):
    # The collector's path comes out of the memory of the program itself.
    import sentinel_app
    row = {**listen("svchost", SYSTEM + "svchost.exe", 50200), "pid": 4712}
    snap["tcp"] = [row, listen("svchost", SYSTEM + "svchost.exe", 50201)]
    for image, told in ((DOWNLOADS + "svchost.exe", True), ("", False), (SYSTEM + "svchost.exe", False)):
        monkeypatch.setattr(sentinel_app.programs, "path", lambda pid, image=image: image)
        snap_now = sentinel_app._with_news(snap)
        assert row == snap["tcp"][0]                                # the snapshot itself stays as it was read
        found = [e for e in Detector(notify=False).analyse(snap_now) if e["meta"].get("problem") == "false-name"]
        assert bool(found) is told
        assert [bool(r.get("loose")) for r in novelty.listener_rows(snap_now)] == [told, False]


def told_of(snap, row):
    snap["tcp"] = [{**listen("svchost", None, 50200), **row}]
    return [(e["meta"]["proc"], e["meta"]["place"]) for e in Detector(notify=False).analyse(snap)
            if e["meta"].get("problem") == "false-name"]


@pytest.mark.parametrize("path, image, folder", [
    (DOWNLOADS + "svchost.exe", SYSTEM + "svchost.exe", "user-writable folder"),
    (DOWNLOADS + "svchost.exe", "C:\\Program Files\\Demo\\demo.exe", "user-writable folder"),
    (SYSTEM + "svchost.exe", DOWNLOADS + "renamed.exe", "user-writable folder"),
    (SYSTEM + "svchost.exe", "D:\\x\\svchost.exe", "another folder"),
    ("D:\\x\\svchost.exe", "C:\\Program Files\\Demo\\demo.exe", "another folder")])
def test_when_the_number_belongs_to_another_program_by_now_the_worse_file_counts(snap, path, image, folder):
    row = {**listen("svchost", path, 50200), "image": image}
    assert ("svchost", folder) in told_of(snap, row)
    assert bool(novelty.loose(novelty.file_of(row))) is (folder == "user-writable folder")
    (kept,) = novelty.listener_rows({"tcp": [row]})
    assert kept["place"] == novelty.place(image if path.startswith(SYSTEM) else path)


def test_a_file_that_agrees_with_the_name_is_the_one_to_go_by():
    # the collector's path can be another way to the same file
    row = {**listen("node", "D:\\current\\node.exe"), "image": "C:\\Program Files\\nodejs\\node.exe"}
    assert novelty.files_of(row) == [row["image"]]
    assert novelty.files_of({**row, "image": ""}) == [row["path"]] and novelty.files_of({"image": 5}) == []


def test_a_listener_whose_name_was_not_read_is_known_by_its_file(snap):
    assert told_of(snap, {"proc": "", "path": DOWNLOADS + "svchost.exe"}) == [("svchost", "user-writable folder")]
    assert told_of(snap, {"proc": None, "path": SYSTEM + "svchost.exe"}) == []
    assert told_of(snap, {"proc": "scvhost", "path": None}) == [("scvhost", "unknown")]             # or its folder
    assert told_of(snap, {"proc": "svchost", "path": None}) == [] == told_of(snap, {"proc": "", "path": None})
    (row,) = novelty.listener_rows({"tcp": [listen("", DOWNLOADS + "helper.exe")]})
    assert row["proc"] == "helper" and row["loose"] is True


def test_a_very_long_path_takes_no_time():
    began = time.process_time()                     # the work in it: a PC that stands still meanwhile is no fault
    assert novelty.place("D:\\" + "abcdef" * 10_000 + "\\x.exe")
    assert time.process_time() - began < 5          # with a run looked at again from each letter: a minute
    one, same, other = (novelty.place(f"D:\\{part}-ef\\x.exe") for part in ("ab1cd", "7", "abcd"))
    assert one == same != other


@pytest.mark.parametrize("path, folder", [
    ("C:\\Windows\\..\\Users\\Public\\tool.exe", "user-writable folder"), ("C:/Windows/./x.exe", "windows"),
    ("C:\\Program Files\\..\\tools\\tool.exe", "another folder"), ("C:\\x\\..\\Windows\\x.exe", "windows")])
def test_a_path_that_leads_out_of_the_folder_again_is_not_in_it(path, folder):
    assert etw.describe(path) == (path.replace("/", "\\").rsplit("\\", 1)[-1][:-4], folder)


@pytest.mark.parametrize("path", [
    "C:\\Windows\\Tasks:tool.exe", "c:/windows/tracing:tool.exe", "C:\\Windows\\System32\\Tasks:tool.exe",
    "C:\\Windows\\Temp\\x.log:tool.exe", "C:\\Program Files\\Demo\\x.txt:tool.exe", "C:\\ProgramData:tool.exe"])
def test_a_program_kept_on_a_folder_or_on_another_file_is_not_one_of_windows(path):
    assert etw.describe(path)[1] == "user-writable folder"
    assert novelty.loose(path) and novelty.place(path)


@pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
def test_a_shortened_path_is_written_out():
    import ctypes
    for path in ("C:\\nowhere~1\\x.exe", "C:\\a b\\x.exe", ""):
        assert etw._long(path) == path
    text = ctypes.create_unicode_buffer(1024)
    if ctypes.windll.kernel32.GetShortPathNameW("C:\\Program Files", text, 1024) and "~" in text.value:
        assert etw._long(text.value) == "C:\\Program Files"


# ------------------------------------------------------------------ a name made to take long
@pytest.mark.parametrize("name, written", [
    ("svchost.exe", "svchost"), ("svchost.pdf.exe", "svchost"), ("svchost (1).exe", "svchost"),
    ("svchost(12)", "svchost"),
    ("svchost.exe (3) .scr", "svchost"), ("svchost._- .exe", "svchost"), ("svchost ()", "svchost ()"),
    ("svchost (a)", "svchost (a)"), ("svchost 1)", "svchost 1)"), ("a.exe.b", "a.exe.b"),
    ("svchost.exes", "svchost.exes"),
    ("svchost\u00a0\u2003.EXE", "svchost"), ("svchost(\u0661)", "svchost"), ("svchost(\u00b2)", "svchost(\u00b2)"),
    ("(1).exe", ""), ("", ""), (".exe", "")])
def test_what_stands_behind_a_name_is_taken_off(name, written):
    assert names._as_written(name) == written


@pytest.mark.parametrize("filler", ["_", ".", "-", " ", "\t", "(", ")", "(1)", ".exe", "_(1).", "\u00a0"])
def test_no_name_makes_this_take_long(filler):
    """Whoever writes a program chooses its name. The time went up twice with each letter more."""
    for name in ("a" + filler * 60 + "x.exe", "a" + filler * 60, filler * 2000 + "x"):
        assert names.false_name(name, "user") == "" and not names.has_the_name(name, "svchost")
