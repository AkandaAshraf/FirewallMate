"""A text whose form is made to break its reader: brackets inside brackets, and lines no page can show."""
import ast
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

import advisor
import sentinel_app
from ztmon import block, claude_api, core, firewall, install, measure, plain, threat

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = sorted([*ROOT.glob("*.py"), *(ROOT / "ztmon").glob("*.py")])
GOOD = {"ts": "2030-01-01T00:00:00+00:00", "key": "good", "kind": "unusual", "severity": "critical", "title": "T"}


def lists_in(depth: int) -> str:
    return "[" * depth + "]" * depth


def objects_in(depth: int) -> str:
    return '{"a":' * depth + "1" + "}" * depth


# ------------------------------------------------------------- the reader
def test_what_is_usual_is_read_as_always():
    for value in ({"a": [1, 2.5, None, True, {"b": "ü"}]}, [], "x", 7, None, [[[]]], {"a": {}}):
        assert plain.loads(json.dumps(value)) == value
    assert plain.loads('{"a": 1.5, "a": NaN}', object_pairs_hook=list, parse_float=str, parse_constant=repr) == [
        ("a", "1.5"), ("a", "'NaN'")]


@pytest.mark.parametrize("nest", [lists_in, objects_in])
def test_the_same_depth_is_too_much_on_every_python(nest):
    # 100_000: some Pythons read that and some give up in a way of their own. Nobody sees a difference here
    assert plain.loads(nest(plain.DEEPEST))
    for depth in (plain.DEEPEST + 1, 1000, 9000, 100_000):
        with pytest.raises(json.JSONDecodeError, match="Too many brackets inside brackets"):
            plain.loads(nest(depth))


def test_a_python_that_gives_up_is_the_same_as_a_damaged_text(monkeypatch):
    def gives_up(_text, **_stricter):
        raise RecursionError("Stack overflow while decoding a JSON array")
    monkeypatch.setattr(plain.json, "loads", gives_up)
    with pytest.raises(json.JSONDecodeError, match="Too many brackets inside brackets"):
        plain.loads("[[")
    assert plain.row("[[") is None


def test_no_part_of_the_program_reads_json_in_another_way():
    """So that no new reader forgets what the others know. What a page sends is read by Flask, in one place."""
    direct, flask = [], []
    for path in PROGRAM:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if ((isinstance(node, ast.ImportFrom) and node.module == "json")
                    or (isinstance(node, ast.Import) and any(a.name == "json" and a.asname for a in node.names))):
                direct.append(f"{path.name}:{node.lineno}")
            if isinstance(node, ast.Attribute) and node.attr in ("load", "loads", "JSONDecoder") and (
                    isinstance(node.value, ast.Name) and node.value.id == "json"):
                direct.append(f"{path.name}:{node.lineno}")
            if isinstance(node, ast.Attribute) and node.attr in ("get_json", "json") and (
                    isinstance(node.value, ast.Name) and node.value.id == "request"):
                flask.append(path.name)
    assert [where.split(":")[0] for where in direct] == ["plain.py"], direct
    assert flask == ["sentinel_app.py"]


# ------------------------------------------------------ who reads with it
def refused(error: type[Exception], work, *given) -> bool:
    with pytest.raises(error):
        work(*given)
    return True


# Where each file is (a module, what in it says so, the file's name), and what is then said of a damaged one
FILES = {
    "helper settings": (advisor, "CONFIG_PATH", "advisor.json", lambda: advisor.load_config() == advisor.DEFAULTS),
    "helper tests": (advisor, "CONFIG_PATH", "advisor-tests.json", lambda: advisor.past_tests() == {}),
    "trusted list": (core, "ALLOWLIST", "allow.json",
                     lambda: refused(sentinel_app.TrustUnknown, sentinel_app._trusted)),
    "settings": (core, "SETTINGS", "settings.json", lambda: core.load_settings()["notify"] is True),
    "who watches": (core, "DATA", "watching-5055.json", lambda: sentinel_app._is_copy(5055) is False),
    "rules switched off": (core, "DATA", "firewall-off.json",
                           lambda: refused(firewall.RecordDamaged, firewall.load_record)),
    "trial": (core, "DATA", "trial.json", lambda: measure.Trial().data["counts"] == {}),
    "known addresses": (core, "DATA", "trusted_sources.json", lambda: threat.KnownSources().readable is False),
    "spending record": (claude_api, "FOLDER", "claude-spend.json",
                        lambda: refused(claude_api.ApiError, claude_api.Ledger()._read)),
}
# The same for what Windows PowerShell answers: who asks, through what, and what is then said
ANSWERS = {
    "rules of Windows": (firewall, "run_powershell",
                         lambda: refused(firewall.FirewallError, firewall._read_rules, ["a"])),
    "blocked addresses": (block, "run_powershell", lambda: refused(block.BlockError, block.list_blocks)),
    "a look at this PC": (core, "_run", lambda: core.run_collector()["fatal"].startswith("bad JSON")),
}


@pytest.mark.parametrize(("module", "name", "file", "right"), FILES.values(), ids=FILES.keys())
def test_a_file_of_brackets_is_a_damaged_file(tmp_path, monkeypatch, module, name, file, right):
    (tmp_path / file).write_text(lists_in(100_000), encoding="utf-8")
    monkeypatch.setattr(module, name, tmp_path if name in ("DATA", "FOLDER") else tmp_path / file)
    assert right()


@pytest.mark.parametrize(("module", "name", "right"), ANSWERS.values(), ids=ANSWERS.keys())
def test_an_answer_of_brackets_is_no_answer(monkeypatch, module, name, right):
    monkeypatch.setattr(module, name, lambda *_a, **_k: SimpleNamespace(
        returncode=0, stdout=lists_in(100_000), stderr=""))
    assert right()


# ------------------------------------------------- one line in the history
ODD = {"NaN": "NaN", "Infinity": "Infinity", "-Infinity": "-Infinity", "a number too big": "1e999",
       "NaN inside": '{"a": [1, {"b": NaN}]}', "lists": lists_in(9000), "objects": objects_in(9000),
       "more than Python reads": lists_in(100_000), "a list": '["critical"]', "an object": '{"a": 1}'}
FIELDS = ("ts", "key", "kind", "severity", "title", "source", "meta", "version", "anything")


def line_with(field: str, text: str, severity: str) -> str:
    row = {**GOOD, "key": "odd", "severity": severity}
    row.pop(field, None)
    return json.dumps(row)[:-1] + f', "{field}": {text}' + "}"


def no_constant(name: str):
    raise AssertionError(f"no browser reads {name}")


@pytest.mark.parametrize("text", ODD.values(), ids=ODD.keys())
def test_no_line_hides_the_others_from_the_page(sentinel, text):
    client, headers = sentinel
    good = json.dumps(GOOD) + "\n"
    for field in FIELDS:
        core.ALERTS_LOG.write_text(good + line_with(field, text, "critical") + "\n" + good, encoding="utf-8")
        core.EVENTS_LOG.write_text(line_with(field, text, "info") + "\n", encoding="utf-8")
        for asked in ("", "?severity=critical,warning", "?severity=info,critical"):
            answer = client.get("/api/events" + asked, headers=headers)
            assert answer.status_code == 200, (field, asked)
            rows = json.loads(answer.get_data(as_text=True), parse_constant=no_constant)["events"]
            assert [row["key"] for row in rows].count("good") == 2, (field, asked)


@pytest.mark.parametrize("text", ODD.values(), ids=ODD.keys())
def test_no_old_line_keeps_a_new_finding_out_of_the_history(snap, text):
    """With many new notes at once, the last line about notes is looked up before anything is written."""
    for field in ("severity", "meta", "key"):
        core.ALERTS_LOG.unlink(missing_ok=True)
        core.EVENTS_LOG.write_text(line_with(field, text, "info").replace('"odd"', '"notes"') + "\n", encoding="utf-8")
        many = threat.Detector.MAX_NOTES_PER_PASS + 1
        notes = [{**GOOD, "key": f"n{n}", "severity": "info"} for n in range(many)]
        threat.Detector()._record([*notes, dict(GOOD)])
        assert [row["key"] for row in core.read_events(5, {"critical"})] == ["good"], field


def test_an_update_leaves_such_lines_behind(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    old.mkdir()
    new.mkdir()
    unshowable = [text for name, text in ODD.items() if name not in ("a list", "an object")]
    (old / "alerts.jsonl").write_text("\n".join(
        [json.dumps(GOOD), *(line_with("anything", text, "critical") for text in unshowable), json.dumps(GOOD)]),
        encoding="utf-8")
    assert install.copy_history(old, new)
    kept = (new / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in kept] == [{**GOOD, "unverified": True}] * 2
