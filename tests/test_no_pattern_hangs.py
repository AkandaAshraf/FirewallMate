"""No text can make a search pattern run for hours.

A pattern in which two repeats can share the same characters tries every way of sharing them before it says no: with
each character more it takes twice as long. While Python does that, nothing else in the program runs, not the page
and not the part that notices a check that stands still. And what is searched here is often chosen by somebody else: the
name of a program, a sign-in's account, a line in a settings file.

So every pattern in the program is tried with the texts that would do it. For each of its repeats one is made in which
that repeat goes on and on, and then something that does not fit. In a process of its own, because nothing else can
end such a search. Windows' own scripts search the same way, so the patterns in them are tried here too.
"""
import ast
import importlib
import json
import queue
import re
import subprocess
import sys
import threading
from pathlib import Path

from ztmon import remote, vpn

ROOT = Path(__file__).resolve().parent.parent
ASKS = {"compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer"}
TABLES = {"remote": remote.TOOLS, "vpn": vpn.SIGNATURES}
PROGRAMS = ("sentinel_app.py", "sessions_app.py", "advisor.py", "fetch_lists.py", "guard.py")
MANY = 60                       # twice as long with each one more: that would be centuries, on any computer
SECONDS = 60                    # and the slowest computer needs less than one for a pattern that is sound
SCRIPTS = ("harden.ps1", "launch.ps1", "restart.ps1", "setup.ps1", "ztmon/collect.ps1")
# -match '...', -replace '...' and -split '...', also where a script is a text within the Python code
IN_A_SCRIPT = re.compile(r"-[ci]?(?:not)?(?:match|replace|split)\s+'((?:[^'\n]|'')*)'", re.IGNORECASE)
ENDS = ("\x00", "x\x00", "!", "")


# ------------------------------------------------------------------ every pattern there is
def files() -> list[Path]:
    return [*(ROOT / name for name in PROGRAMS), *sorted((ROOT / "ztmon").glob("*.py"))]


class Escaped(ast.NodeTransformer):
    """What the program puts into a pattern as plain text is only that. A word stands for it."""

    def visit_Call(self, node):
        if ast.unparse(node.func) == "re.escape":
            return ast.copy_location(ast.Constant("word"), node)
        return self.generic_visit(node)


def value(part: ast.expr, around: dict):
    """What a part of the source comes to. A name that is known only while the program runs stands for a word too."""
    whole = ast.Expression(Escaped().visit(part))
    code, names = compile(ast.fix_missing_locations(whole), "<pattern>", "eval"), {**around, "re": re}
    while True:
        try:
            return eval(code, names)            # noqa: S307  our own source, and nothing else
        except NameError as unknown:
            names[unknown.name] = "word"


def patterns() -> list[tuple[str, str, int]]:
    """(where it is, the pattern, its flags) for each one written in the program."""
    found = []
    for path in files():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        name = path.stem if path.parent == ROOT else f"ztmon.{path.stem}"
        for call in ast.walk(tree):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr in ASKS
                    and isinstance(call.func.value, ast.Name) and call.func.value.id == "re" and call.args):
                continue
            where = f"{path.name}:{call.lineno}"
            around = vars(importlib.import_module(name))
            flags = next((k.value for k in call.keywords if k.arg == "flags"), None) or (
                call.args[1] if call.func.attr == "compile" and len(call.args) > 1 else None)
            kept = call.args[0]             # or it is in a table of products
            for text in ([getattr(row, kept.attr) for row in TABLES[path.stem]] if isinstance(kept, ast.Attribute)
                         else [value(kept, around)]):
                written = text.decode("latin-1") if isinstance(text, bytes) else text
                assert isinstance(written, str), where
                found.append((where, written, int(value(flags, around)) if flags is not None else 0))
    return found


def script_patterns() -> list[tuple[str, str, int]]:
    """The same for the PowerShell scripts. What little is written differently there is changed to Python's way."""
    found = []
    for path in (*(ROOT / name for name in SCRIPTS), *files()):
        for at, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for text in IN_A_SCRIPT.findall(line):
                found.append((f"{path.name}:{at}", text.replace("''", "'").replace(r"\z", r"\Z"), int(re.IGNORECASE)))
    return found


# ------------------------------------------------------------------ the texts that would do it
CANDIDATES = "a0A1 ._-:\t\n\\/(),;=\"'%$@#[]{}<>|+*?!~&^x\u00e9\u0430z9fF"
try:
    from re import _constants as sre
    from re import _parser as parser
except ImportError:             # up to Python 3.10
    import sre_constants as sre  # type: ignore[no-redef]
    import sre_parse as parser  # type: ignore[no-redef]
REPEATS = tuple(getattr(sre, name) for name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(sre, name))


def fits(node) -> list[str]:
    """Characters that one part of a pattern takes, a few different ones."""
    op, what = node
    if op is sre.LITERAL:
        return [chr(what)]
    if op is sre.ANY:
        return ["a", " ", "."]
    tree = parser.parse("a")
    tree.data = [node]
    one = re.compile(_as_class(node), re.DOTALL)
    return [ch for ch in CANDIDATES if one.fullmatch(ch)][:40] or ["a"]


def _as_class(node) -> str:
    """One character class, written out again."""
    op, what = node
    if op is sre.NOT_LITERAL:
        return f"[^{re.escape(chr(what))}]"
    words = {sre.CATEGORY_DIGIT: r"\d", sre.CATEGORY_NOT_DIGIT: r"\D", sre.CATEGORY_SPACE: r"\s",
             sre.CATEGORY_NOT_SPACE: r"\S", sre.CATEGORY_WORD: r"\w", sre.CATEGORY_NOT_WORD: r"\W"}
    parts = []
    for kind, value in what if op is sre.IN else [node]:
        if kind is sre.NEGATE:
            parts.append("^")
        elif kind is sre.LITERAL:
            parts.append(re.escape(chr(value)))
        elif kind is sre.RANGE:
            parts.append(f"{re.escape(chr(value[0]))}-{re.escape(chr(value[1]))}")
        else:
            parts.append(words[value])
    return f"[{''.join(parts)}]"


def repeats(tree, inside=()):
    """Every repeat without a small limit, as the way that leads to it."""
    for at, (op, what) in enumerate(tree):
        here = (*inside, at)
        if op in REPEATS:
            if what[1] is sre.MAXREPEAT or what[1] >= MANY:
                yield here
            yield from repeats(what[2], here)
        elif op is sre.SUBPATTERN:
            yield from repeats(what[3], here)
        elif op is sre.BRANCH:
            for n, branch in enumerate(what[1]):
                yield from repeats(branch, (*here, n))
        elif op in (sre.ASSERT, sre.ASSERT_NOT):
            yield from repeats(what[1], here)
        elif op is getattr(sre, "ATOMIC_GROUP", None):
            yield from repeats(what, here)


def fill(tree, way, pick: int, groups: dict) -> str:
    """A text for the pattern in which the repeat at `way` goes on MANY times. `pick` says which of the possible
    characters and branches are taken, so that different ones are tried."""
    said = ""
    for at, (op, what) in enumerate(tree):
        on_the_way = way[1:] if way and way[0] == at else None
        if op in REPEATS:
            there = on_the_way == ()
            times = MANY if there else max(what[0], 1 if on_the_way else 0)
            said += "".join(fill(what[2], on_the_way or (), pick, groups) for _ in range(times))
        elif op is sre.SUBPATTERN:
            part = fill(what[3], on_the_way or (), pick, groups)
            groups[what[0]] = part
            said += part
        elif op is sre.BRANCH:
            branch = on_the_way[0] if on_the_way else pick % len(what[1])
            said += fill(what[1][branch], on_the_way[1:] if on_the_way else (), pick // len(what[1]), groups)
        elif op is sre.GROUPREF:
            said += groups.get(what, "")
        elif op is getattr(sre, "ATOMIC_GROUP", None):
            said += fill(what, on_the_way or (), pick, groups)
        elif op is sre.ASSERT and on_the_way:
            said += fill(what[1], on_the_way, pick, groups)
        elif op not in (sre.AT, sre.ASSERT, sre.ASSERT_NOT):
            some = fits((op, what))
            said += some[pick % len(some)]
    return said


def texts(pattern: str, flags: int) -> set[str]:
    tree, made = parser.parse(pattern, flags), set[str]()
    for way in repeats(tree):
        for pick in range(48):
            text = fill(tree, way, pick, {})
            made.update(text + end for end in ENDS)
            made.update(text[:-1] + end for end in ENDS)            # the last part cut short
    return made


# ------------------------------------------------------------------ trying them
TRY = f"import sys; sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / 'tests')!r}]; import {__name__} as this; this.try_all()"


def try_all() -> None:
    """What the other process does: it says when it is ready to begin, and "done" after each."""
    print("ready", flush=True)
    for _, pattern, flags in json.loads(sys.stdin.read()):
        ready = re.compile(pattern, flags)
        for text in texts(pattern, flags):
            ready.search(text)
            ready.fullmatch(text)
        print("done", flush=True)


def slow_ones(found: list[tuple[str, str, int]], seconds: float = SECONDS) -> list[str]:
    """Where the patterns are that do not come to an end, each tried after the last one that hung was ended.

    The time is the one that a single pattern may take, so that a slow computer has it for each of them."""
    slow, left, where = [], list(found), "the start"
    while left:
        with subprocess.Popen([sys.executable, "-c", TRY], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                              encoding="utf-8", cwd=ROOT) as child:
            said: queue.Queue[str] = queue.Queue()
            reader = threading.Thread(target=lambda out=child.stdout, to=said: [*map(to.put, out), to.put("")])
            reader.start()
            try:
                child.stdin.write(json.dumps(left))
                child.stdin.close()
                assert said.get(timeout=120) == "ready\n", "they were not tried"
                for where, _, _ in left:
                    left = left[1:]
                    assert said.get(timeout=seconds) == "done\n", f"{where} was not tried"
            except queue.Empty:
                slow.append(where)
            finally:
                child.kill()
                reader.join(60)
    return slow


def test_every_pattern_of_the_program_comes_to_an_end():
    found = patterns()
    assert len(found) > 100 and len({where.split(":")[0] for where, _, _ in found}) > 15
    assert slow_ones(found) == []


def test_every_pattern_of_the_scripts_comes_to_an_end():
    found = script_patterns()
    assert len(found) > 50
    assert {"collect.ps1", "setup.ps1", "firewall.py"} <= {where.split(":")[0] for where, _, _ in found}
    assert slow_ones(found) == []


def test_a_pattern_that_hangs_is_found():
    """Else the tests above would say nothing."""
    hang = [r"(?:\.exe|[\s._-]*\(\d+\)|[\s._-]+)+$", r"^(a+)+$", r"(?:x|\w\w|\w)*;", r"^(?:[a-z]+\s?)*$"]
    sound = [r"[\s._-]+$", r"^(?:[a-z]+\s)*$", r"(?:\.exe|\(\d+\)|[\s._-])+$", r"a*b*c*;"]
    slow = slow_ones([(text, text, 0) for text in (sound[0], *hang, *sound[1:])], 5)
    assert [text for text in slow if text in hang] == hang
    assert slow_ones([(text, text, 0) for text in slow if text in sound]) == []     # a PC can stand still for so long
    assert all(any(len(text) > MANY for text in texts(pattern, 0)) for pattern in hang)
