"""The tests in parts on GitHub (tools/in_parts.py): whatever is missing afterwards is said. On a small program."""
import ast
import configparser
import importlib.util
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")


@pytest.fixture
def tool(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location("in_parts", ROOT / "tools" / "in_parts.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("of", [1, 2, 3, 5])
def test_every_test_file_is_in_one_part_and_the_parts_take_about_as_long(tool, of):
    files = tool.test_files()
    assert "tests/test_in_parts.py" in files and len(files) == len(list((ROOT / "tests").glob("test_*.py")))
    assert set(tool.SLOW) <= set(files)
    parts = tool.split(files, of)
    assert len(parts) == of and sorted(file for part in parts for file in part) == files
    assert parts == tool.split(files[::-1], of)             # another computer may list the folder in another order
    seconds = [sum(tool.SLOW.get(file, tool.OTHERS) for file in part) for part in parts]
    assert max(seconds) - min(seconds) <= max(tool.SLOW.values()) / 4


@pytest.fixture
def small(tool, tmp_path, monkeypatch):
    """A program of two functions, whose tests are in three files."""
    here = tmp_path / "small"
    (here / "tests").mkdir(parents=True)
    (here / "prog.py").write_text("def one():\n    return 1\n\n\ndef two():\n    return 2\n", encoding="utf-8")
    settings = configparser.ConfigParser()
    settings.read(ROOT / ".coveragerc", encoding="utf-8")
    settings["run"]["source"], settings["report"]["fail_under"] = "prog", "100"
    with open(here / ".coveragerc", "w", encoding="utf-8") as file:
        settings.write(file)
    (here / "pytest.ini").write_text("[pytest]\ntestpaths = tests\n", encoding="utf-8")
    for name, line in {"a": "assert prog.one() == 1", "b": "assert prog.two() == 2", "c": "pass"}.items():
        text = f"import prog\n\n\ndef test_it():\n    {line}\n"
        (here / "tests" / f"test_{name}.py").write_text(text, encoding="utf-8")
    monkeypatch.setattr(tool, "ROOT", here)
    for name in ("PYTEST_ADDOPTS", "COVERAGE_FILE"):
        monkeypatch.delenv(name, raising=False)
    out = tmp_path / "out"
    assert tool.split(tool.test_files(), 2) == [["tests/test_a.py", "tests/test_c.py"], ["tests/test_b.py"]]
    assert [tool.run(part, 2, out / f"part-{part}") for part in (1, 2)] == [0, 0]
    return here, out


def test_all_parts_together_are_everything(tool, small, monkeypatch, capfd, tmp_path):
    here, out = small
    monkeypatch.setattr(sys, "argv", ["in_parts.py", "together", "2", str(out)])
    assert tool.main() == 0
    said = capfd.readouterr().out
    assert "part-1: 2 tests in 2 files" in said and "100%" in said and "every test file was run" in said
    # it changes nothing, so it can be asked again, and on a computer that keeps the program in another folder
    monkeypatch.setattr(tool, "ROOT", here.rename(tmp_path / "elsewhere"))
    assert tool.together(2, out) == []


def test_a_missing_part_ends_with_an_error(tool, small, monkeypatch, capfd):
    _, out = small
    shutil.rmtree(out / "part-1")
    monkeypatch.setattr(sys, "argv", ["in_parts.py", "together", "2", str(out)])
    assert tool.main() == 1
    said = capfd.readouterr().out
    assert "tests/test_a.py was not run" in said and "every test file was run" not in said


def test_what_is_missing_or_wrong_is_said(tool, small, tmp_path):
    here, out = small

    def without(change):
        copy = tmp_path / "copy"
        shutil.rmtree(copy, ignore_errors=True)
        shutil.copytree(out, copy)
        change(copy)
        return tool.together(2, copy)
    lost = without(lambda folder: shutil.rmtree(folder / "part-2"))
    assert lost[0].startswith("1 of 2 parts are in ") and "tests/test_b.py was not run" in lost
    assert "tests/test_b.py was not run" in without(lambda folder: (folder / "part-2" / "report.xml").unlink())
    assert without(lambda folder: (folder / "part-2" / ".coverage").unlink()) == ["1 of 2 parts say what they covered"]
    cut = without(lambda folder: (folder / "part-1" / "report.xml").write_text("<testsuites><testsu", encoding="utf-8"))
    assert cut == ["tests/test_a.py was not run", "tests/test_c.py was not run"]
    assert "3 of 2 parts" in without(lambda folder: shutil.copytree(folder / "part-1", folder / "part-3"))[0]
    failed = without(lambda folder: (folder / "part-2" / "report.xml").write_text(re.sub(
        r"(<testcase [^>]*?) ?/>", r"\1><failure/></testcase>",
        (folder / "part-2" / "report.xml").read_text(encoding="utf-8")), encoding="utf-8"))
    assert failed == ["tests/test_b.py::test_it failed in part-2"]
    unseen = without(lambda folder: (folder / "part-2" / "report.xml").write_text(re.sub(
        r"(<testcase [^>]*?) ?/>", rf'\1><skipped message="{tool.local_ci.NO_BROWSER}"/></testcase>',
        (folder / "part-2" / "report.xml").read_text(encoding="utf-8")), encoding="utf-8"))
    assert unseen == [f"1 tests of the pages were left out in part-2: {tool.local_ci.NO_BROWSER}"]
    # each part ran, but one file is new, or a line is not tested any more
    (here / "tests" / "test_d.py").write_text("def test_it():\n    pass\n", encoding="utf-8")
    assert tool.together(2, out) == ["tests/test_d.py was not run"]
    (here / "tests" / "test_d.py").unlink()
    (here / "prog.py").write_text((here / "prog.py").read_text(encoding="utf-8") + "\n\ndef three():\n    return 3\n",
                                  encoding="utf-8")
    assert tool.together(2, out) == ["the coverage is not as it has to be (exit code 2)"]


def test_a_part_that_fails_or_does_not_exist_ends_with_an_error(tool, small, monkeypatch, tmp_path):
    here, _ = small
    (here / "tests" / "test_b.py").write_text("def test_it():\n    assert False\n", encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["in_parts.py", "run", "2", "2", str(tmp_path / "again")])
    assert tool.main() == 1
    for part in ("0", "3"):
        monkeypatch.setattr(sys, "argv", ["in_parts.py", "run", part, "2", str(tmp_path / "none")])
        with pytest.raises(SystemExit) as end:
            tool.main()
        assert end.value.code == 2
    assert not (tmp_path / "none").exists()


def test_the_workflow_starts_each_part_and_puts_all_of_them_together():
    """A Windows, a Python or a part that is named in one place only would be left out without a word."""
    parts, whole = WORKFLOW.split("\n  windows-whole:\n")
    parts, whole = parts.split("\n  windows:\n")[1], re.split(r"\n\n  # ", whole)[0]
    [systems] = re.findall(r"^        os: \[(.+)\]$", parts, re.MULTILINE)
    [numbers] = re.findall(r"^        part: \[(.+)\]$", parts, re.MULTILINE)
    of = len(numbers.split(", "))
    assert numbers == ", ".join(str(n) for n in range(1, of + 1))
    out = "${{ runner.temp }}/out"                          # not among the files that some tests look through
    assert f'python tools/in_parts.py run ${{{{ matrix.part }}}} {of} "{out}"\n' in parts
    assert "needs: windows\n" in whole
    pythons = r"^        python-version: \[(.+)\]$"
    assert re.findall(pythons, parts, re.MULTILINE) == re.findall(pythons, whole, re.MULTILINE) != []
    name = "tests-${{ matrix.os }}-${{ matrix.python-version }}-"
    assert f"          name: {name}${{{{ matrix.part }}}}\n          path: {out}\n" in parts
    assert re.findall(r"^          pattern: (.+)\n          path: (.+)$", whole, re.MULTILINE) == [
        (f"{name.replace('${{ matrix.os }}', system)}*", system) for system in systems.split(", ")]
    assert re.findall(r"in_parts\.py together (.+)", whole) == [f"{of} {system}" for system in systems.split(", ")]


def test_every_file_can_be_loaded_where_there_is_no_windows():
    """GitHub runs the tests on Linux too, and one file that does not load there ends that before the first test."""
    only_there = {"winreg", "msvcrt", "_winapi", "winsound", "WinDLL", "windll", "WinError", "WINFUNCTYPE"}
    files = [file for folder in (ROOT, ROOT / "ztmon", ROOT / "tests", ROOT / "tools") for file in folder.glob("*.py")]
    taken = [(file.name, name.name) for file in files for node in ast.parse(file.read_text(encoding="utf-8")).body
             if isinstance(node, ast.Import | ast.ImportFrom) for name in node.names]
    assert ("alive.py", "ctypes") in taken and ("test_alive.py", "alive") in taken
    assert not [f"{file}: {name}" for file, name in taken if name in only_there]


def asks_windows(text: str) -> list[str]:
    """The tests in this text that ask Windows itself, also by way of something else in the file, and are not skipped
    where there is none. What they ask by way of the program is not seen here: only a run without Windows shows it."""
    tree = ast.parse(text)
    kept = re.compile(r"win32|os\.name|'windll'|except \(AttributeError|@windows|pytestmark = .*windows")
    if any(isinstance(node, ast.Assign) and "pytestmark" in (said := ast.unparse(node)) and kept.search(said)
           for node in tree.body):
        return []
    parts = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef | ast.ClassDef)}
    uses = {name: {n.id if isinstance(n, ast.Name) else n.arg if isinstance(n, ast.arg) else ast.unparse(n)
                   for n in ast.walk(node) if isinstance(n, ast.Name | ast.arg | ast.Attribute)}
            for name, node in parts.items() if not kept.search(ast.unparse(node))}
    found = {name for name, used in uses.items() if any(re.search(r"ctypes\.(WinDLL|windll)$", one) for one in used)}
    while more := {name for name, used in uses.items() if used & found} - found:
        found |= more
    return sorted(name for name in found if name.startswith("test_"))


def test_what_asks_windows_is_skipped_where_there_is_none():
    helper = "def one():\n    ctypes.WinDLL('x')\n\n\n"
    assert asks_windows(helper + "def test_a(one):\n    pass\n\n\ndef test_b():\n    with one():\n        pass\n") == [
        "test_a", "test_b"]
    assert not asks_windows(helper + "@pytest.mark.skipif(os.name != 'nt', reason='')\ndef test_a(one):\n    pass\n")
    found = {file.name: asks_windows(file.read_text(encoding="utf-8")) for file in (ROOT / "tests").glob("test_*.py")}
    assert not {name: tests for name, tests in found.items() if tests}
