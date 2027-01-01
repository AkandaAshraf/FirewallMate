"""Nothing that the program or its installer starts by itself may flash up a window.

What stands in the files is checked here, every start there is. Nobody looks at a screen: ci_installer.ps1 runs the
installer, and does not watch for windows either.
"""
import ast
import re
from pathlib import Path

import pytest

from ztmon import core

ROOT = Path(__file__).resolve().parent.parent
PROGRAM = sorted([*ROOT.glob("*.py"), *(ROOT / "ztmon").glob("*.py")])
SCRIPT = (ROOT / "installer" / "FirewallMate.iss").read_text(encoding="ascii")
HIDDEN = {"creationflags=_NO_WINDOW", "creationflags=134217728",
          "creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0)"}
MEANT = {"open.py: show"}               # the browser window that somebody just asked for
STARTS = {"subprocess": {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
          "os": {"system", "popen", "startfile"}}


def shown(text: str, name: str) -> list[str]:
    """Where this file starts something without saying that no window may open."""
    found = []
    tree = ast.parse(text)
    inside = {id(node): part.name for part in ast.walk(tree) if isinstance(part, ast.FunctionDef)
              for node in ast.walk(part)}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in STARTS and {a.name for a in node.names} & {
                *STARTS[node.module], "*"}:
            found.append(f"{name}: from {node.module} import")          # then the calls would not be seen here
        if isinstance(node, ast.Import) and any(a.name in STARTS and a.asname for a in node.names):
            found.append(f"{name}: import as")
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and (
                node.value.id == "os" and node.attr.startswith(("spawn", "exec"))):
            found.append(f"{name}: os.{node.attr}")
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name) and node.func.attr in STARTS.get(node.func.value.id, ())
                and not HIDDEN & {ast.unparse(k) for k in node.keywords}):
            found.append(f"{name}: {inside.get(id(node), 'the file itself')}")
    return found


def test_every_start_of_the_program_opens_no_window():
    found = [where for path in PROGRAM for where in shown(path.read_text(encoding="utf-8"), path.name)]
    assert set(found) == MEANT and len(found) == 1
    assert core._NO_WINDOW in (0, 0x08000000) and (core._NO_WINDOW or core.os.name != "nt")


@pytest.mark.parametrize("text, count", [
    ("def a():\n    subprocess.run(['x'])", 1), ("subprocess.Popen(['x'], creationflags=0)", 1),
    ("subprocess.check_output(['x'], creationflags=OTHER)", 1), ("os.system('x')", 1), ("os.startfile('x')", 1),
    ("from subprocess import run", 1), ("from subprocess import TimeoutExpired", 0), ("import subprocess as s", 1),
    ("os.spawnv(0, 'x', [])", 1), ("os.execv('x', [])", 1),
    ("subprocess.run(['x'], creationflags=_NO_WINDOW)", 0), ("subprocess.run(['x'], creationflags=0x08000000)", 0)])
def test_that_look_sees_each_way_to_start_something(text, count):
    assert len(shown(text, "x.py")) == count


def test_every_start_of_the_installer_is_hidden():
    code = re.sub(r"(?m)^\s*//.*$", "", SCRIPT)
    starts = re.findall(r"\b((?:Shell)?Exec\w*)\s*\(((?:[^;']|'[^']*')*);", code)
    assert len(starts) == len(re.findall(r"\b(?:Shell)?Exec\w*\s*\(", code)) >= 3
    assert all(re.search(r"\bSW_HIDE\b", what) for _, what in starts), starts
    assert set(re.findall(r"\bSW_\w+", code)) == {"SW_HIDE"}
    # what Windows starts from a shortcut, and what the last page offers: the Python that has no console
    assert "[UninstallRun]" not in code
    programs = [name for name in re.findall(r'Filename: "([^"]+)"', code) if name.endswith(".exe")]
    assert len(programs) >= 5 and set(programs) == {r"{app}\python\pythonw.exe"}


def test_what_windows_starts_for_us_has_no_console():
    """The tasks at sign-in, of the installer and of setup.ps1."""
    steps = (ROOT / "ztmon" / "install.py").read_text(encoding="utf-8")
    assert re.findall(r"<Command>.*</Command>", steps) == [
        '<Command>{escape(str(folder / "python" / "pythonw.exe"))}</Command>']
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    assert re.findall(r"New-ScheduledTaskAction -Execute (\S+)", setup) == ["$pythonw"] * 4
    assert r"$pythonw = Join-Path $dest '.venv\Scripts\pythonw.exe'" in setup


def test_every_start_of_the_collector_is_hidden():
    for path in sorted((ROOT / "ztmon").glob("*.ps1")):
        text = path.read_text(encoding="ascii")
        assert "Start-Process" not in text and "UseShellExecute = $true" not in text
        assert text.count("Diagnostics.ProcessStartInfo") == text.count(".CreateNoWindow = $true")
