"""The tests in parts on GitHub (tools/in_parts.py): whatever is missing afterwards is said. On a small program."""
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
