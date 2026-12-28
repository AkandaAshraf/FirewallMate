"""A folder, an account or a rule can have any letter in its name, and a Windows program writes in the code page
of its country. Whoever does not say how a text is written reads and writes it wrongly on such a PC, or stops."""
import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from ztmon import install

ROOT = Path(__file__).resolve().parent.parent
FILES = sorted([*ROOT.glob("*.py"), *(p for part in ("ztmon", "tools", "tests") for p in (ROOT / part).glob("*.py"))])
NO_TEXT = ("os", "webbrowser", "gzip", "zipfile", "tarfile")    # their open() is about something else, or bytes


def unsaid(tree: ast.AST) -> list[int]:
    """The lines where a text is read or written and nothing says in which code."""
    found = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        given = {word.arg: word.value for word in call.keywords}
        owner = call.func.value if isinstance(call.func, ast.Attribute) else None
        name = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(call.func, "id", "")
        if "encoding" in given or (isinstance(owner, ast.Name) and owner.id in NO_TEXT):
            continue
        place = {"open": 0 if owner else 1, "fdopen": 1, "NamedTemporaryFile": 0, "TemporaryFile": 0}.get(name)
        if name in ("read_text", "write_text"):
            text = len(call.args) < (1 if name == "read_text" else 2)
        elif place is not None:
            mode = given.get("mode") or (call.args[place] if len(call.args) > place else None)
            usual = "r" if name in ("open", "fdopen") else "w+b"
            how = usual if mode is None else str(getattr(mode, "value", ""))
            # opener.open(address) opens no file: what it is given is no mode
            text = "b" not in how and not (name == "open" and owner and not re.fullmatch("[rwaxt+]+", how))
        else:
            text = any(getattr(given.get(word), "value", None) is True for word in ("text", "universal_newlines"))
        if text:
            found.append(call.lineno)
    return sorted(found)


@pytest.mark.parametrize("call", [
    "path.read_text()", "path.write_text('x')", "open(path)", "open(path, 'w')", "open(path, mode)", "path.open()",
    "path.open('a')", "path.open(mode='w')", "subprocess.run(['x'], text=True)", "fdopen(fd, 'w')",
    "subprocess.Popen(['x'], universal_newlines=True)", "tempfile.NamedTemporaryFile('w')"])
def test_the_look_below_sees_each_way(call):
    assert unsaid(ast.parse(call)) == [1]


@pytest.mark.parametrize("call", [
    "path.read_text(encoding='utf-8')", "path.write_text('x', 'utf-8')", "open(path, 'rb')", "path.open('rb')",
    "path.open(mode='wb')", "subprocess.run(['x'])", "subprocess.run(['x'], text=False)", "webbrowser.open(url)",
    "opener.open(request, timeout=5)", "client.open('/api/state')", "reply(text='x')",
    "subprocess.run(['x'], text=True, encoding='utf-8')", "tempfile.NamedTemporaryFile()"])
def test_and_nothing_where_it_is_said_or_is_no_text(call):
    assert unsaid(ast.parse(call)) == []


def test_every_text_says_in_which_code_it_is_read_and_written():
    assert len(FILES) > 120
    assert {p.relative_to(ROOT).as_posix(): lines for p in FILES
            if (lines := unsaid(ast.parse(p.read_text(encoding="utf-8"))))} == {}


def tells(tree: ast.AST) -> bool:
    """Whether it prints more than words that are written there."""
    return any(isinstance(call, ast.Call) and getattr(call.func, "id", "") == "print"
               and not any(word.arg == "file" for word in call.keywords)        # sys.stderr has a way for every letter
               and not all(isinstance(said, ast.Constant) for said in call.args) for call in ast.walk(tree))


def test_whatever_is_started_and_prints_can_print_every_letter():
    """Else a print ends it: print() stops at a letter that the code page of the output does not have."""
    started = {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in FILES if p.parent.name != "tests"}
    started = {name: text for name, text in started.items() if '\nif __name__ == "__main__":' in text
               and tells(ast.parse(text))}
    assert {"sentinel_app.py", "advisor.py", "tools/check_private.py"} <= set(started)
    assert [name for name, text in started.items() if name != "ztmon/install.py" and "faults.begin(" not in text
            and 'sys.stdout.reconfigure(errors="backslashreplace")' not in text] == []


def test_a_letter_the_output_does_not_have_ends_nothing(tmp_path):
    code = ("import sys; from pathlib import Path; from ztmon import faults\n"
            "faults.begin('test', lambda: Path(sys.argv[1]))\n"
            "print('\\u0141ukasz \\U0001f50e', flush=True)\nprint('and on')")
    done = subprocess.run([sys.executable, "-c", code, str(tmp_path / "faults.log")], cwd=ROOT, capture_output=True,
                          encoding="ascii", timeout=60, env={**os.environ, "PYTHONIOENCODING": "ascii"}, check=False)
    assert done.stdout.splitlines() == ["\\u0141ukasz \\U0001f50e", "and on"], done.stderr
    assert done.returncode == 0 and not (tmp_path / "faults.log").exists()


@pytest.mark.skipif(os.name != "nt", reason="the installer is for Windows")
@pytest.mark.parametrize("output", ["stdout", "stderr"])
def test_the_installer_gets_utf_8_as_inno_setup_reads_it(output):
    """An account's name is on its last page. Started as the installer starts it; it ends before its first step."""
    name = "Zo\u00eb \u041e\u043b\u044f"
    code = ("import argparse, runpy, sys\n"
            f"argparse.ArgumentParser.parse_args = lambda _: print({name!a}, file=sys.{output}) or sys.exit(3)\n"
            "runpy.run_module('ztmon.install', run_name='__main__')")
    done = subprocess.run([sys.executable, "-E", "-s", "-c", code], cwd=ROOT, capture_output=True, timeout=60,
                          check=False)
    assert done.returncode == 3 and getattr(done, output).strip() == name.encode("utf-8"), done


@pytest.mark.skipif(os.name != "nt", reason="Windows' own programs")
def test_what_windows_programs_say_is_read_in_the_code_page_they_write_in():
    """schtasks.exe repeats a word it does not know: here a letter that the code page of this PC has."""
    letter = next(sign for sign in "\u00fc\u0142\u0448\u03c9\u05d0\u0639\u0e01\u3042\uac00\u4e2d?"
                  if sign.encode("oem", "ignore"))
    said = install._tool("schtasks.exe", "/Query", "/" + letter)
    assert letter != "?" and f"'/{letter}'" in said.stderr, ascii(said)
