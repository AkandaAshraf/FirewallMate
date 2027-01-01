"""Faults that readers from outside found in the published version.

Each test here failed on the code before the repair, unless it says otherwise.
"""
import json
import sys

import pytest
from test_etw import FRIEND, MINE, event
from test_install_hardening import HELPERS, ROOT, powershell
from test_respond import finding, rig  # noqa: F401 - a fixture
from test_tunnels import OPENVPN_EXE

import advisor
from ztmon import block, claude_api, core, etw, install, respond, threat, vpn

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")


# ---------------------------------------------------------------- scripts
@windows_only
def test_harden_leaves_confined_and_unread_rules_alone():
    out = powershell("-File", str(HELPERS / "harden_choice.ps1"), "-Repo", str(ROOT))
    assert json.loads(out.splitlines()[-1]) == {
        "targets": "open,openFromUnknown,everyService", "from": "192.0.2.1, 192.0.2.2;not known;192.0.2.1, 192.0.2.2",
        "confined": 3, "unread": "noProgramRead,noPortRead,noServiceRead,serviceNotSaid",
        "withPing": "open,openFromUnknown,ping,everyService"}


@pytest.mark.parametrize("name", ["setup.ps1", "restart.ps1"])
def test_a_32_bit_powershell_is_stopped_before_it_looks_for_folders(name):
    text = (ROOT / name).read_text(encoding="ascii")
    stop = text.index("-not [Environment]::Is64BitProcess")
    assert stop < text.index("GetFolderPath('System')") and stop < text.index("-Verb RunAs")


def test_setup_wants_a_64_bit_python():
    assert "sys.maxsize > 2**32" in (ROOT / "setup.ps1").read_text(encoding="ascii")


# ------------------------------------------------------- connection events
@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows")
def test_a_32_bit_python_says_that_it_hears_nothing(monkeypatch):
    monkeypatch.setattr(etw.ctypes, "sizeof", lambda kind: 4)
    with pytest.raises(OSError, match="64-bit Python"):
        etw._library()


def test_udp_that_arrives_before_this_pc_knows_its_addresses_is_not_turned_round():
    seen, mine = [], set()
    listener = etw.Listener(lambda *flow: seen.append(flow), lambda: mine)
    packet = event(MINE, 53, FRIEND, 50003)
    listener.take(43, packet)
    assert seen == []
    mine.add(MINE)                              # known now, and said at once
    listener.take(43, packet)
    assert seen == [("udp", "in", 77, MINE, 53, FRIEND, 50003)]


# ------------------------------------------------------------- the AI firewall
def test_notes_leave_questions_for_the_alerts(rig):  # noqa: F811
    def ask(n, severity):
        rig.r.consider([dict(finding(f"192.168.50.{n}"), severity=severity, kind="unusual", key=f"unusual:{n}")],
                       lambda ip: "")
        case = rig.r.next_case()
        if case:
            rig.r.taken(case["id"])
            rig.r.decide(case["id"], "nothing", "", "", lambda ip: "", "")
        return bool(case)
    assert [ask(n, "info") for n in range(100, 106)] == [True] * 3 + [False] * 3
    assert ask(110, "warning") and ask(111, "critical")
    rig.now += 3601                             # an hour later there are new ones, for the notes that waited too
    assert rig.r.next_case() is not None


def test_an_answer_that_says_it_is_unsure_blocks_nobody(monkeypatch):
    said = []
    monkeypatch.setattr(advisor, "_api", lambda port, path, body: said.append(body))
    monkeypatch.setattr(advisor, "build_question", lambda *a: ("?", type("Red", (), {"restore": lambda s, t: t})()))
    loop = advisor.Loop({"port": 1, "enabled": True})
    for unsure, choice in (("yes", "notify"), ("no", "block_day")):
        monkeypatch.setattr(advisor, "answer", lambda *a, u=unsure, **k: (
            f"CHOICE: block_day\nUNSURE: {u}\nWHY: because", "claude"))
        loop._decide({"id": "a", "key": "k"})
        assert said[-1]["state"] == "decided" and said[-1]["choice"] == choice
    monkeypatch.setattr(advisor, "answer", lambda *a, **k: ("CHOICE: nothing\nUNSURE: yes\nWHY: x", "claude"))
    loop._decide({"id": "a", "key": "k"})
    assert said[-1]["choice"] == "nothing"      # not made louder either (held before the repair too)


# ---------------------------------------------------------- what is open here
SHORT, LONG = r"C:\PROGRA~1\Example\server.exe", r"C:\Program Files\Example\server.exe"


@pytest.mark.parametrize("rule, owner, answer", [
    (LONG, LONG, True), (SHORT, LONG, None), (LONG, SHORT, None),
    (r"C:\Other\EXAMPL~1.EXE", r"C:\Other\example server.exe", None),
    (r"\\?\C:\Program Files\Example\server.exe", LONG, None), (r"C:\Program Files\Example\other.exe", LONG, False),
    (r"C:\PROGRA~1\Example\other.exe", LONG, False), (r"C:\Else\server.exe", LONG, False), ("System", LONG, False),
    ("System", "System", True)])
def test_a_short_path_is_not_simply_another_program(rule, owner, answer):
    assert threat._same_program(threat._program(rule), threat._program(owner)) is answer


@pytest.mark.parametrize("where", ["firewallAllowPorts", "firewallAllowPrograms"])
def test_a_rule_in_the_short_form_never_gives_a_false_blocked(snap, where):
    snap[where] = [{"rule": "Example", "port": "8080", "ports": ["8080"], "profile": "Public", "profiles": ["Public"],
                    "program": SHORT, "service": "", "remoteAddresses": ["Any"]}]
    hit, doubts = threat._profile_verdict(8080, "Public", snap, {"path": LONG})
    assert hit is None and len(doubts) == 1 and "Example" in doubts[0]


def test_a_rule_for_everybody_counts_more_than_a_narrow_one_before_it(snap):
    def rule(name, remote):
        return {"rule": name, "port": "8080", "ports": ["8080"], "profile": "Public", "profiles": ["Public"],
                "program": "Any", "remoteAddresses": remote}
    snap["firewallAllowPorts"] = [rule("Narrow", ["198.51.100.7"]), rule("Wide", ["Any"])]
    hit, _ = threat._profile_verdict(8080, "Public", snap, None)
    assert hit == 'Public: allowed by "Wide"'
    snap["firewallAllowPorts"].pop()
    assert "Narrow" in threat._profile_verdict(8080, "Public", snap, None)[0]


# ---------------------------------------------------------------- blocking, trust
@pytest.mark.parametrize("ip", ["255.255.255.255", "240.0.0.1"])
def test_an_address_no_device_can_have_is_not_blocked(monkeypatch, ip):
    ran = []
    monkeypatch.setattr(block, "_apply", lambda script, values: ran.append(values) or "ok")
    with pytest.raises(block.BlockError, match="not the address of a device"):
        block.block(ip)
    assert ran == []
    block.unblock(ip)                           # one made by an earlier version can still go
    block.block("64:ff9b::c000:201")            # reserved on paper, used by many mobile networks
    assert len(ran) == 2


@pytest.mark.parametrize("value, gone", [
    ("10.0.0.1", ["conn:10.0.0.1:22", "fail:net:10.0.0.1", "logon:10.0.0.1:bob:3", "smb:10.0.0.1:bob"]),
    ("fd00::1", ["conn:fd00::1:22", "fail:net:fd00::1", "logon:fd00::1:bob:10"]),
    ("BOB", ["logon:10.0.0.1:bob:3", "logon:fd00::1:bob:10", "smb:10.0.0.1:bob", r"smb:10.0.0.10:pc\bob"]),
])
def test_forgetting_an_address_or_account_leaves_its_neighbours(value, gone):
    keys = ["conn:10.0.0.1:22", "conn:10.0.0.10:22", "conn:110.0.0.1:22", "fail:net:10.0.0.1", "logon:10.0.0.1:bob:3",
            "smb:10.0.0.1:bob", r"smb:10.0.0.10:pc\bob", "conn:fd00::1:22", "conn:fd00::1:5:22", "conn:fd00::12:22",
            "conn:2001:fd00::1a:22", "fail:net:fd00::1", "logon:fd00::1:bob:10", "logon:10.0.0.3:bobby:3"]
    detector = threat.Detector()
    detector.seen = dict.fromkeys(keys, 1.0)
    detector.forget(value)
    assert set(keys) - set(detector.seen) == set(gone)


@pytest.mark.parametrize("value, gone", [("logon", ["smb:10.0.0.1:logon"]), ("smb", []), ("fail:net", []),
                                         ("fw", ["logon:10.0.0.1:fw:3"])])
def test_an_account_with_the_name_of_a_kind_of_finding_is_only_that_account(value, gone):
    keys = ["logon:10.0.0.1:bob:3", "logon:10.0.0.1:fw:3", "smb:10.0.0.1:logon", "smb:10.0.0.1:bob",
            "fail:net:10.0.0.1", "fw:open:3389"]
    detector = threat.Detector()
    detector.seen = dict.fromkeys(keys, 1.0)
    detector.forget(value)
    assert set(keys) - set(detector.seen) == set(gone)


def test_a_carriers_shared_range_is_not_the_home_network():
    assert threat._beyond_lan("100.64.0.9", {MINE}) is True
    assert threat._beyond_lan("192.168.50.9", {MINE}) is False


# ------------------------------------------------------------------- history
def row(n, **more):
    return dict({"ts": f"2026-01-01T00:00:{n:02d}+00:00", "kind": "x", "severity": "critical", "key": str(n)}, **more)


def test_the_history_goes_on_in_the_file_before_the_newest():
    older = core.ALERTS_LOG.with_name(core.ALERTS_LOG.name + ".1")
    older.write_text("".join(json.dumps(row(n)) + "\n" for n in range(5)), encoding="utf-8")
    core.append_event(row(5))
    assert [e["key"] for e in core.read_events()] == ["5", "4", "3", "2", "1", "0"]
    assert [e["key"] for e in core.read_events(3)] == ["5", "4", "3"]


DEEP = '{"ts": "1", "kind": "x", "severity": "info", "a": ' + "[" * 200_000 + "]" * 200_000 + "}"


def test_a_line_of_brackets_inside_brackets_hides_no_other(tmp_path):
    core.ALERTS_LOG.write_text(json.dumps(row(1)) + "\n" + DEEP + "\n" + json.dumps(row(2)) + "\n", encoding="utf-8")
    assert [e["key"] for e in core.read_events()] == ["2", "1"]
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "alerts.jsonl").write_text(core.ALERTS_LOG.read_text(encoding="utf-8"), encoding="utf-8")
    assert install.copy_history(old, new) and "[[" not in (new / "alerts.jsonl").read_text(encoding="utf-8")


def test_no_history_is_copied_out_of_a_linked_folder(tmp_path, monkeypatch):
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    (old / "alerts.jsonl").write_text(json.dumps(row(1)) + "\n", encoding="utf-8")
    monkeypatch.setattr(install, "is_link", lambda path: path == old)
    monkeypatch.setattr(install, "locked", lambda path: True)
    assert not install.copy_history(old, new) and install.copy_old_state(old, new) == 0
    assert list(new.iterdir()) == []


# ------------------------------------------------------------------- the rest
def test_a_config_given_without_its_switch_is_found():
    def config(line):
        return vpn._processes({"openvpnProcesses": [{"pid": 5, "commandLine": f'"{OPENVPN_EXE}" {line}'}]})[0]["config"]
    assert config(r'"D:\vpn\Home.ovpn"') == r"d:\vpn\home.ovpn"
    assert config("--version") == ""


def test_a_limit_below_the_price_of_one_question_is_refused(monkeypatch, capsys):
    monkeypatch.setattr(claude_api.Ledger, "set_limits", lambda *a: pytest.fail("was set"))
    monkeypatch.setattr("sys.argv", ["advisor.py", "--limits", "0.05", "5"])
    assert advisor.main() == 1
    assert "never be asked" in "".join(capsys.readouterr())
    assert claude_api.one_question() < claude_api.DAY_LIMIT and respond.ASKS_PER_HOUR > respond.KEPT_PER_HOUR
