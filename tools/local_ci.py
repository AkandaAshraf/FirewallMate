"""Test every commit by itself on this PC, so that the answer is there when it is pushed.

.githooks/post-commit starts a run in the background, .githooks/pre-push and
tools/build_installer.py refuse to go on without a green one.

  python tools/local_ci.py status [COMMIT]   # green, red, being tested or not tested, and what failed
  python tools/local_ci.py run [COMMIT]      # test it now, or wait for the run that is going on
  python tools/local_ci.py need [COMMIT]     # exit code 0 only if it is green
  python tools/local_ci.py need --push       # the same for what a push would send (reads git's list from stdin)
  python tools/local_ci.py start             # test HEAD in the background

A run does what GitHub does (.github/workflows/tests.yml): ruff, mypy, and every
test with the coverage limit, on each Python of GitHub's list that has the test
packages here. Then every test but those of the pages once more, as on another
PC (tests/another_pc.py): in a folder with special letters, in another time zone,
in the other order. Then the program as the installer would install it, started
with its own Python (check_built.py), and whatever you add yourself, see below.
It tests a copy of what was committed, never the working folder.
The tests go in parts, several at once, at low priority, and a part starts only
while enough memory is free. `status` also says what was not run here.

A result belongs to the content (git's "tree") and not to the commit, so a new
message or a rebase that changes nothing needs no new run. Results and the
output of each part lie in the folder local-ci of the git folder, which all
worktrees share. One run at a time; a newer commit of a branch ends the run of
the older one, also one that still waits. No run starts on a disk that is
nearly full, and the copy and everything the tests left are deleted afterwards;
what a run left that was killed goes with the next command here.

Further checks, such as a scanner, go in the file extra.json in that folder
local-ci. It is yours and never committed. Each runs in the copy, counts like
any other part, and has to end with exit code 0:
  {"bandit": ["python", "-m", "bandit", "-q", "-r", "ztmon"]}

Settings, all of them environment variables:
  FM_NO_LOCAL_CI   set to anything: a commit starts no run
  FM_CI_JOBS       parts at once (default: half the processors, at most 4)
  FM_CI_FREE_MB    memory that must be free before a part starts (default 3000)
  FM_CI_DISK_MB    room there must be on the disk before a run (default 4000)
  FM_CI_PAUSE      seconds between two starts, for memory to show (default 8)
  FM_CI_FOLDER     where the copy goes; a short path, as Windows' limit is 260 (default: %LOCALAPPDATA%)
  FM_CI_PYTHON     the Pythons to use, with ; between them (default: looked for)
  FM_CI_ISCC       Inno Setup's ISCC.exe, to make the installer too (default: looked for)
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import functools
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterable
from ctypes import wintypes
from pathlib import Path
from typing import Any, NamedTuple
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parent.parent
WINDOWS = sys.platform == "win32"
# For CreateProcess. A process hands low priority and its hidden window on to what it starts.
NO_WINDOW, LOW, BREAKAWAY = (0x08000000, 0x4000, 0x01000000) if WINDOWS else (0, 0, 0)
TICK = 0.5              # seconds between two looks at the parts
LIMIT = 60 * 60         # seconds until a part counts as stuck
KEPT = 200              # results; the oldest go first
CHECKS = {"ruff": ["-m", "ruff", "check", "."], "mypy": ["-m", "mypy"]}
BUILT = "tools/check_built.py"      # run if the commit has it
OTHER_PC = "tests/another_pc.py"    # and the second pass too
OTHER_FOLDER = "Zo\u00eb \u0141u \u00fc"         # the copy and the temporary folder of that pass are in it
OTHER_ZONE = "CHA-12:45CHD"        # of the Chatham Islands: Windows wants three letters
COVERAGE = "from coverage.cmdline import main; raise SystemExit(main(['combine']) or main(['report']))"
TEST_FILE = re.compile(r"tests/(?:.*/)?(?:test_[^/]*|[^/]*_test)\.py")       # what pytest looks for in tests/
# These start real programs and take minutes each. The others go in tens, in the order of their
# names: the same files together every time, so that a failure can be repeated.
ALONE = ("test_integration", "test_page_", "test_powershell")
TOGETHER = 10
NO_BROWSER = "no browser for the tests"     # what such a test says when it is left out
GUESS = {True: 200, False: 20}      # seconds for a file, alone or not, until a green run has measured it
ELSEWHERE = ["what needs administrator rights", "install and update over an older version", "the antivirus scan",
             "Linux", "Windows Server"]

say = functools.partial(print, flush=True)


class Trouble(Exception):
    """Said as it is, without a traceback."""


def setting(name: str, default: int) -> int:
    return int(os.environ.get(name) or default)


# --- git -------------------------------------------------------------------------------------------------------------

def clean(**more: str) -> dict[str, str]:
    """The environment without what would lead git, Python or pytest somewhere else. A hook gets GIT_DIR from
    git, and with that every git command of a test would work on this repository."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GIT_", "PYTHON", "PYTEST_", "FM_"))}
    # no watcher program that stays and holds the copy open
    env.update(GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="core.fsmonitor", GIT_CONFIG_VALUE_0="false")
    return {**env, **more}


def git(*args: str, where: Path | None = None) -> str:
    try:
        done = subprocess.run(["git", *args], cwd=where or here().common, env=clean(), capture_output=True,  # noqa: S607
                              text=True, encoding="utf-8", errors="replace", check=False, creationflags=NO_WINDOW)
    except OSError as exc:
        raise Trouble(f"git could not be started: {exc}") from exc
    if done.returncode:
        raise Trouble(f"git {args[0]}: {done.stderr.strip() or f'exit code {done.returncode}'}")
    return done.stdout.strip()


class Here(NamedTuple):
    common: Path        # the git folder that all worktrees share. A run works there: its worktree may be gone by then
    commit: str
    tree: str
    branch: str         # what the next commit here belongs to


@functools.lru_cache
def here() -> Here:
    """All of it with one question to git: whoever commits waits for this."""
    said = git("rev-parse", "--path-format=absolute", "--git-common-dir", "--git-path", "rebase-merge/head-name",
               "--git-path", "rebase-apply/head-name", "--absolute-git-dir", "HEAD^{commit}", "HEAD^{tree}",
               "--symbolic-full-name", "HEAD", where=ROOT).splitlines()
    common, merge, apply, own, commit, tree, branch = said
    for moved in (merge, apply):        # in a rebase HEAD is on no branch, but git notes which one it moves
        with contextlib.suppress(OSError):
            branch = Path(moved).read_text(encoding="utf-8").strip()
    return Here(Path(common), commit, tree, own if branch == "HEAD" else branch)


def home() -> Path:
    return here().common / "local-ci"


def commit_of(name: str) -> str:
    return git("rev-parse", "--verify", f"{name}^{{commit}}", where=ROOT if ROOT.is_dir() else None)


def tree_of(name: str) -> str:
    return git("rev-parse", "--verify", f"{name}^{{tree}}")


def names_in(tree: str) -> list[str]:
    return git("ls-tree", "-r", "-z", "--full-tree", "--name-only", tree).split("\0")


def test_files(names: list[str]) -> list[str]:
    return sorted(name for name in names if TEST_FILE.fullmatch(name))


def versions_on_github(tree: str) -> list[str]:
    try:
        text = git("show", f"{tree}:.github/workflows/tests.yml")
    except Trouble:
        return []
    lists = re.findall(r"^\s*python-version: \[(.*)\]", text, re.MULTILINE)
    return sorted({v for one in lists for v in re.findall(r"3\.\d+", one)}, key=lambda v: int(v[2:]))


# --- files that a crash cannot leave half written --------------------------------------------------------------------

def patiently(work: Callable[[], Any]) -> Any:
    """Windows refuses while another program has the file open, which is a matter of moments."""
    for _ in range(50):
        try:
            return work()
        except PermissionError:
            time.sleep(0.1)
    return work()


def write(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_name(f"{path.name}.{os.getpid()}")
    new.write_text(json.dumps(value, indent=1), encoding="utf-8")
    patiently(lambda: new.replace(path))


def read(path: Path) -> dict:
    """Nothing for a file that is missing or damaged: then there is no result."""
    try:
        value = json.loads(patiently(lambda: path.read_text(encoding="utf-8")))
    except (FileNotFoundError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


# --- Windows ---------------------------------------------------------------------------------------------------------

class _Memory(ctypes.Structure):
    """MEMORYSTATUSEX"""
    _fields_ = [("size", wintypes.DWORD), ("load", wintypes.DWORD),
                *((name, ctypes.c_uint64) for name in ("total", "free", "commit", "commit_free", "virtual",
                                                       "virtual_free", "extended"))]


class _Limits(ctypes.Structure):
    """JOBOBJECT_EXTENDED_LIMIT_INFORMATION, of which only the flags are used."""
    _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64), ("flags", wintypes.DWORD),
                ("least", ctypes.c_size_t), ("most", ctypes.c_size_t), ("active", wintypes.DWORD),
                ("affinity", ctypes.c_size_t), ("priority", wintypes.DWORD), ("scheduling", wintypes.DWORD),
                ("counters", ctypes.c_uint64 * 6), ("memory", ctypes.c_size_t * 4)]


@functools.lru_cache
def kernel() -> Any:
    dll = ctypes.WinDLL("kernel32", use_last_error=True)
    for name in ("OpenProcess", "CreateJobObjectW", "GetCurrentProcess"):
        dll[name].restype = wintypes.HANDLE
    return dll


def free_mb() -> int:
    now = _Memory(size=ctypes.sizeof(_Memory))
    return now.free // 2**20 if kernel().GlobalMemoryStatusEx(ctypes.byref(now)) else 0


def start_time(pid: int) -> int:
    """When that process started, in Windows' own count, or 0 if there is none (any more)."""
    handle = kernel().OpenProcess(0x1000, False, pid)       # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return 0
    try:
        code, times = wintypes.DWORD(), [wintypes.FILETIME() for _ in range(4)]
        if not kernel().GetExitCodeProcess(wintypes.HANDLE(handle), ctypes.byref(code)) or code.value != 259:
            return 0                                        # it ended, and somebody still holds a handle to it
        if not kernel().GetProcessTimes(wintypes.HANDLE(handle), *map(ctypes.byref, times)):
            return 0
        return times[0].dwHighDateTime << 32 | times[0].dwLowDateTime
    finally:
        kernel().CloseHandle(wintypes.HANDLE(handle))


def me() -> dict:
    return {"pid": os.getpid(), "born": start_time(os.getpid())}


def alive(who: dict) -> bool:
    """Whether the process that wrote this still runs. Windows gives a number out again, so the start counts too."""
    return bool(who.get("born")) and start_time(who.get("pid", 0)) == who["born"]


class Job:
    """What is put in here ends when this is closed, with everything it started, also if this program is killed."""

    def __init__(self) -> None:
        self.handle = wintypes.HANDLE(kernel().CreateJobObjectW(None, None))
        limits = _Limits(flags=0x2000)                      # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.handle or not kernel().SetInformationJobObject(
                self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            raise Trouble(f"no job object from Windows (error {ctypes.get_last_error()}), so nothing is started")

    def add(self, process: int | None) -> bool:
        return bool(kernel().AssignProcessToJobObject(self.handle, wintypes.HANDLE(process)))

    def close(self) -> None:
        if self.handle:
            kernel().TerminateJobObject(self.handle, 1)
            kernel().CloseHandle(self.handle)
            self.handle = wintypes.HANDLE()


# --- one run at a time -----------------------------------------------------------------------------------------------

def take_lock(folder: Path) -> bool:
    """True if this process may run now. The lock of a process that is gone counts for nothing."""
    import msvcrt
    home().mkdir(parents=True, exist_ok=True)
    with (home() / "lock.guard").open("ab") as guard:       # two that find a dead lock must not both take it
        try:
            msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        try:
            held = read(home() / "lock.json")
            if alive(held):
                return False
            if held:
                remove(Path(held["folder"]))                # what a run that was cut off left behind
            write(home() / "lock.json", {**me(), "folder": str(folder)})
            return True
        finally:
            guard.seek(0)
            msvcrt.locking(guard.fileno(), msvcrt.LK_UNLCK, 1)


def tidy() -> None:
    """Delete what a run left that was killed, or that the PC was switched off under."""
    held = read(home() / "lock.json")
    if held and not alive(held) and take_lock(Path()):
        patiently((home() / "lock.json").unlink)


def room_in(place: Path) -> None:
    need, free = setting("FM_CI_DISK_MB", 4000), shutil.disk_usage(place).free // 2**20
    if free < need:
        raise Trouble(f"too little room to test: {free} MB are free on {place.anchor} and {need} are needed")


def _wanted(branch: str) -> Path:
    return home() / "wanted" / f"{hashlib.sha256(branch.encode()).hexdigest()[:16]}.json"


def want(branch: str, tree: str) -> None:
    write(_wanted(branch), {"branch": branch, "tree": tree})


def make_way(branch: str, tree: str) -> None:
    if branch and read(_wanted(branch)).get("tree", tree) != tree:
        raise Trouble("a newer commit of the branch took its place")


# --- the copy --------------------------------------------------------------------------------------------------------

def _anyway(again: Callable[[str], Any], path: str, _: Any) -> None:
    """git's own files are read-only, and Windows does not delete those."""
    with contextlib.suppress(OSError):
        os.chmod(path, stat.S_IWRITE)
        again(path)


def where() -> Path:
    """Not the temporary folder: when the disk is nearly full Windows clears that one by itself (Storage Sense), and
    takes the folder of a part that has nothing in it between two tests."""
    own = os.environ.get("LOCALAPPDATA") if WINDOWS else None
    return Path(os.environ.get("FM_CI_FOLDER") or own or tempfile.gettempdir())


def delete(folder: Path) -> None:
    for _ in range(20):                                     # a program that was just ended lets go a moment later
        shutil.rmtree(folder, onerror=_anyway)
        if not folder.exists():
            return
        time.sleep(0.5)


def remove(folder: Path) -> None:
    if folder.name.startswith("fm-ci-"):
        for copy in (folder / "copy", folder / OTHER_FOLDER / "copy"):
            with contextlib.suppress(Trouble):              # twice: also one that git had not finished
                git("worktree", "remove", "--force", "--force", str(copy))
        delete(folder)


# --- the Pythons -----------------------------------------------------------------------------------------------------

def ask_version(python: str) -> str:
    """Such as 3.14, or nothing if it does not start or lacks what the tests need."""
    code = ("import coverage, flask, mypy, pytest, pytest_cov, sys, waitress\n"
            "print('%d.%d' % sys.version_info[:2])")
    try:
        done = subprocess.run([python, "-I", "-c", code], cwd=here().common, env=clean(), stdin=subprocess.DEVNULL,
                              capture_output=True, encoding="utf-8", errors="replace", check=False, timeout=120,
                              creationflags=NO_WINDOW)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def interpreters() -> list[str]:
    """Where a Python with the test packages may be, the best first. A worktree mostly has no .venv of its own."""
    if os.environ.get("FM_CI_PYTHON"):
        return os.environ["FM_CI_PYTHON"].split(";")
    found = [str(p) for top in (ROOT, here().common.parent) for p in sorted(top.glob(".venv*/Scripts/python.exe"))]
    with contextlib.suppress(OSError):
        listed = subprocess.run(["py", "-0p"], env=clean(), capture_output=True, encoding="utf-8",  # noqa: S607
                                errors="replace", check=False, timeout=60, stdin=subprocess.DEVNULL,
                                creationflags=NO_WINDOW)
        found += re.findall(r"^ -V:\S+ .*?([A-Za-z]:\\.*\.exe)\s*$", listed.stdout, re.MULTILINE)
    return [*found, sys.executable]


def pythons(wanted: list[str]) -> dict[str, str]:
    """The Pythons to test with: the first that has the packages, and one for each other version GitHub uses."""
    found: dict[str, str] = {}
    for python in dict.fromkeys(interpreters()):
        version = ask_version(python)
        if version and version not in found and (not found or version in wanted):
            found[version] = python
    if not found:
        raise Trouble("no Python here has the test packages; CONTRIBUTING.md says how to install them")
    return found


# --- the parts -------------------------------------------------------------------------------------------------------

def plan(files: list[str]) -> list[list[str]]:
    alone = [f for f in files if f.rsplit("/", 1)[1].startswith(ALONE)]
    rest = [f for f in files if f not in alone]
    return [[f] for f in alone] + [rest[i:i + TOGETHER] for i in range(0, len(rest), TOGETHER)]


def extra(path: str) -> dict[str, list[str]]:
    """The owner's own checks. One that cannot run stops everything: left out quietly it would pass for done."""
    file = home() / "extra.json"
    checks = read(file)
    if file.exists() and not (checks and all(c and isinstance(c, list) and all(isinstance(word, str) for word in c)
                                             for c in checks.values())):
        raise Trouble(f'{file} is not of the form {{"name": ["program", "argument"]}}')
    for name, command in checks.items():
        program = shutil.which(command[0], path=path)
        if not program:
            raise Trouble(f"{file}: {command[0]}, for the check {name}, is not on this PC")
        checks[name] = [program, *command[1:]]
    return checks


def inno() -> str:
    """Inno Setup's compiler: as given, where build_installer.py --fetch-inno puts it, or installed."""
    if os.environ.get("FM_CI_ISCC"):
        return os.environ["FM_CI_ISCC"]
    places = [here().common.parent / "build" / "inno" / "ISCC.exe",
              *(Path(os.environ.get(name, "C:/Program Files")) / "Inno Setup 7" / "ISCC.exe"
                for name in ("ProgramFiles", "ProgramFiles(x86)"))]
    return next((str(place) for place in places if place.is_file()), "")


def path_with(python: str) -> str:
    """PATH as in a venv that is switched on."""
    return f"{Path(python).parent}{os.pathsep}{os.environ.get('PATH', '')}"


def all_parts(names: list[str], found: dict[str, str]) -> list[dict]:
    """Everything a run has to do. All of it is written down before the first part starts, so what never ran shows."""
    first = next(iter(found.values()))
    parts: list[dict] = [{"name": name, "command": [first, *more]} for name, more in CHECKS.items()]
    if BUILT in names:
        parts.append({"name": BUILT, "command": [first, BUILT, "--downloads", str(home() / "downloads"),
                                                 *(["--iscc", inno()] if inno() else [])]})
    parts += [{"name": f"extra {name}", "command": command} for name, command in extra(path_with(first)).items()]
    for version, python in found.items():
        parts += [{"name": f"part {n} on {version}", "command": [python, "-m", "pytest"], "python": version,
                   "files": some} for n, some in enumerate(plan(test_files(names)), 1)]
    if OTHER_PC in names:
        version, python = list(found.items())[-1]
        as_there = [python, "-m", "pytest", "-p", "tests.another_pc"]
        parts += [{"name": f"part {n} elsewhere on {version}", "command": as_there, "python": version,
                   "elsewhere": True, "files": some} for n, some in enumerate(plan(test_files(names)), 1)]
    parts += [{"name": f"coverage on {version}", "command": [python, "-c", COVERAGE], "python": version}
              for version, python in found.items()]
    return [{"python": "", "files": [], **part, "exit": None, "ran": {}, "tests": 0, "failed": []} for part in parts]


def longest_first(parts: list[dict], seconds: dict[str, float]) -> list[dict]:
    def expected(part: dict) -> float:
        return sum(seconds.get(f, GUESS[f.rsplit("/", 1)[1].startswith(ALONE)]) for f in part["files"]) \
            or seconds.get(part["name"], GUESS[False])
    return sorted(parts, key=expected, reverse=True)


def browser() -> str:
    """Which browser the tests may start here, or "none": see tests/test_integration.py. "" leaves it to them."""
    with contextlib.suppress(Trouble):
        return os.environ.get("FM_TEST_BROWSER") or git("config", "--get", "firewallmate.testbrowser")
    return ""


def outcome(report: Path, files: list[str]) -> tuple[dict[str, float], int, list[str], int, dict[str, str]]:
    """What pytest wrote at its very end: seconds for each file, the number of tests, those that failed, how
    many were left out because there was no browser, and the others that were left out, with the reason.

    A part that was cut off has no such file, whatever its exit code says.
    """
    modules = {file[:-3].replace("/", "."): file for file in files}
    ran: dict[str, float] = {}
    tests, failed, unseen, left = 0, [], 0, {}
    try:
        cases = list(ElementTree.parse(report).iter("testcase"))        # noqa: S314 - our own pytest wrote it
    except (OSError, ElementTree.ParseError):
        return {}, 0, [], 0, {}
    for case in cases:
        # tests.test_x or tests.test_x.TestClass; a file that was skipped or did not load has only a name
        name = case.get("name", "")
        where = case.get("classname") or name
        file = next((f for m, f in modules.items() if where == m or where.startswith(f"{m}.")), None)
        if file:
            ran[file] = ran.get(file, 0.0) + float(case.get("time", 0))
        tests += 1
        if case.find("failure") is not None or case.find("error") is not None:
            failed.append(f"{file or where}::{name}")
        if (skipped := case.find("skipped")) is not None:
            reason = skipped.get("message", "")
            if NO_BROWSER in reason:
                unseen += 1
            else:
                left[f"{file or where}::{name}"] = reason
    return ran, tests, failed, unseen, left


class Going:
    """A part while it runs."""

    def __init__(self, part: dict, python: str, place: Path, logs: Path) -> None:
        self.part, self.began = part, time.monotonic()
        other = part.get("elsewhere", False)
        place = place / OTHER_FOLDER if other else place
        name = part["name"].removeprefix("part ").replace(" on ", "-")      # short: Windows' paths are
        name, command = re.sub(r"[^\w.-]+", "-", name), part["command"]
        self.report = place / f"{name}.xml"
        data = place / f"coverage-{part['python']}" / ".coverage"
        for folder in (place / "t", place / "temp", data.parent):
            folder.mkdir(exist_ok=True)
        if part["files"]:
            # GitHub's `pytest --cov`, cut in parts: the limit is looked at when all of them are put together
            command = [*command, *([] if other else ["--cov", "--cov-report=", "--cov-fail-under=0"]),
                       "-q", "--tb=short",
                       "-o", "tmp_path_retention_policy=failed",        # a copied browser profile for every page test
                       "-p", "no:cacheprovider", f"--basetemp={place / 't' / name}", f"--junitxml={self.report}",
                       *part["files"]]
            data = data.with_name(f".coverage.{name}")
        env = clean(FM_TEST_BROWSER="none" if other else browser(), TEMP=str(place / "temp"), TMP=str(place / "temp"),
                    COVERAGE_FILE=str(data), PATH=path_with(python), **({"TZ": OTHER_ZONE} if other else {}))
        self.job = Job()
        with (logs / f"{name}.txt").open("wb") as log:
            self.process = subprocess.Popen(command, cwd=place / "copy", env=env, stdin=subprocess.DEVNULL,
                                            stdout=log, stderr=subprocess.STDOUT, creationflags=NO_WINDOW | LOW)
        # Refused only if it has ended already. What it starts in the moment before this still ends with the run.
        self.job.add(int(self.process._handle))             # type: ignore[attr-defined,unused-ignore]

    def ended(self) -> bool:
        code, seconds = self.process.poll(), time.monotonic() - self.began
        if code is None and seconds < LIMIT:
            return False
        self.end()
        ran, tests, failed, unseen, left = outcome(self.report, self.part["files"])
        self.part.update(exit="stopped after an hour" if code is None else code, seconds=round(seconds, 1),
                         ran=ran, tests=tests, failed=failed, unseen=unseen, left=left)
        return True

    def end(self) -> None:
        self.job.close()
        self.process.wait()


def ending(part: dict) -> str:
    return part["exit"] if isinstance(part["exit"], str) else f"exit code {part['exit']}"


def work(parts: list[dict], start: Callable[[dict], Going], note: Callable[[str | None], None],
         check: Callable[[], None]) -> None:
    """Run the parts in this order, as many at once as this PC can take. `check` raises when it has to end early."""
    jobs = setting("FM_CI_JOBS", max(1, min(4, (os.cpu_count() or 2) // 2)))
    need, pause = setting("FM_CI_FREE_MB", 3000), setting("FM_CI_PAUSE", 8)
    waiting, last, short = list(parts), float("-inf"), False
    going: list[Going] = []
    try:
        while waiting or going:
            check()
            for one in [g for g in going if g.ended()]:
                going.remove(one)
                part = one.part
                say(f"{part['name']}: {ending(part)}, {part['seconds']:.0f} s")
                note(None)
            if waiting and len(going) < jobs and time.monotonic() - last >= pause:
                was, short = short, free_mb() < need
                if short != was:
                    note(f"waits until {need} MB of memory are free" if short else "")
                if not short:
                    going.append(start(waiting.pop(0)))
                    last = time.monotonic()
            time.sleep(TICK)
    finally:
        for one in going:
            one.end()


# --- results ---------------------------------------------------------------------------------------------------------

def result(tree: str) -> dict:
    return read(home() / tree / "result.json")


def problems(record: dict, names: list[str]) -> list[str]:
    """Why a finished run is not green.

    Worked out each time from what every part did and from the commit's own list of test files. A run never
    writes down that it was green, so one that lost a part cannot claim it.
    """
    parts, files = record.get("parts", []), test_files(names)
    why = [f"{name} was not run" for name in [*CHECKS, *(name for name in names if name == BUILT)]
           if name not in [p["name"] for p in parts]]
    for part in parts:
        if part["exit"] != 0:
            where = f"{'as on another PC, ' if part.get('elsewhere') else 'on '}Python {part['python']}"
            why += [f"{name} failed {where}" for name in part["failed"]] or [
                f"{part['name']} did not run" if part["exit"] is None else f"{part['name']}: {ending(part)}"]
    usual, elsewhere = ([p for p in parts if p.get("elsewhere", False) is other] for other in (False, True))
    if unseen := sum(part.get("unseen", 0) for part in usual):
        why.append(f"{unseen} tests of the pages were left out: {NO_BROWSER}")
    for version in record.get("pythons", []) or ["(none)"]:
        ran = {file for part in usual if part["python"] == version for file in part["ran"]}
        why += [f"{file} was not run on Python {version}" for file in files if file not in ran]
    if OTHER_PC in names:
        ran = {file for part in elsewhere for file in part["ran"]}
        why += [f"{file} was not run as on another PC" for file in files if file not in ran]
        # one that is left out in the usual pass too is not for this PC
        known = {(part["python"], name) for part in usual for name in part.get("left", {})}
        why += [f"{name} was left out as on another PC: {reason}" for part in elsewhere
                for name, reason in part.get("left", {}).items() if (part["python"], name) not in known]
    return why if files else [*why, "there is no test in it"]


def state(tree: str) -> tuple[str, list[str]]:
    record = result(tree)
    if not record:
        return "not tested yet", []
    if "finished" not in record:
        if not alive(record):
            return "not tested to the end", [record.get("stopped") or "the run was cut off"]
        done = [p for p in record["parts"] if p["exit"] is not None]
        so_far = [f"{len(done)} of {len(record['parts'])} parts done" if record["parts"] else "",
                  record.get("note", ""), *(f"{p['name']} is not clean" for p in done if p["exit"] != 0)]
        return "being tested now", [line for line in so_far if line]
    why = problems(record, names_in(tree))
    return ("red", why) if why else ("green", [])


def some_of(why: list[str]) -> list[str]:
    return why if len(why) <= 25 else [*why[:25], f"and {len(why) - 25} more"]


def refusal(name: str = "HEAD", committed: bool = False) -> str:
    """Why nothing may be pushed or built from this commit now, or nothing if it may.

    With `committed`, changes in this folder that are in no commit are a reason too.
    """
    try:
        if committed and git("status", "--porcelain", where=ROOT):
            return "this folder has changes that are not committed, and only commits are tested"
        now, why = state(tree_of(commit_of(name)))
        if now == "green":
            return ""
        short = commit_of(name)[:10]
    except Trouble as exc:
        return f"nobody knows whether this was tested: {exc}"
    return "\n  ".join([f"commit {short} is {now}", *some_of(why)]) + (
        f"\nTest it, or wait for the run that is going on, with:  python tools/local_ci.py run {short}")


def describe(name: str) -> str:
    commit = commit_of(name)
    tree = tree_of(commit)
    (now, why), record = state(tree), result(tree)
    lines = [f"commit {commit[:10]} is {now}", *(f"  {line}" for line in some_of(why))]
    if "finished" in record:
        tests = sum(p["tests"] for p in record["parts"])
        when, minutes = time.localtime(record["finished"]), (record["finished"] - record["began"]) / 60
        lines.append(f"  {tests} tests, {minutes:.0f} min, Python {', '.join(record['pythons'])}, "
                     f"{time.strftime('%Y-%m-%d %H:%M', when)}")
        others = [f"Python {v}" for v in versions_on_github(tree) if v not in record["pythons"]]
        if not any("--iscc" in p.get("command", []) for p in record["parts"]):
            others.append("making the installer, for want of Inno Setup")
        if any(p.get("elsewhere") for p in record["parts"]):
            lines.append("  all but the pages also as on another PC: other letters, another time zone, the other order")
        lines.append(f"  not run here: {', '.join([*others, *ELSEWHERE])} (GitHub does that)")
    if record:
        lines.append(f"  output of each part: {home() / tree}")
    return "\n".join(lines)


# --- the run ---------------------------------------------------------------------------------------------------------

def test(commit: str, tree: str, branch: str, place: Path) -> None:
    folder = home() / tree
    for old in folder.glob("*.txt"):
        if old.name != "run.txt":                           # that one is the output of this very process
            patiently(old.unlink)
    record: dict = {**me(), "commit": commit, "tree": tree, "began": time.time(), "pythons": [], "parts": [],
                    "note": "makes a copy"}

    def note(text: str | None) -> None:
        if text is not None:
            record["note"] = text
        write(folder / "result.json", record)

    note("makes a copy")
    place.mkdir(parents=True)                               # with the rights of its parent, unlike mkdtemp
    room_in(place)
    found = pythons(versions_on_github(tree))
    names = names_in(tree)
    for folder_of in (place, place / OTHER_FOLDER) if OTHER_PC in names else (place,):
        git("worktree", "add", "--detach", str(folder_of / "copy"), commit)
    record.update(pythons=list(found), parts=all_parts(names, found))
    note("")
    times = home() / "seconds.json"
    at_the_end = [p for p in record["parts"] if p["name"].startswith("coverage")]
    before = [p for p in record["parts"] if p not in at_the_end]

    def work_on(parts: list[dict]) -> None:
        first = next(iter(found.values()))
        work(parts, lambda part: Going(part, found.get(part["python"], first), place, folder), note,
             lambda: make_way(branch, tree))

    work_on(longest_first(before, read(times)))
    if all(p["exit"] == 0 for p in before):                 # after a failure the number would say nothing
        work_on(at_the_end)
    record["finished"] = time.time()
    note("")
    if state(tree)[0] == "green":
        write(times, {k: v for p in record["parts"] for k, v in (
            {p["name"]: p["seconds"]} | ({} if p.get("elsewhere") else p["ran"])).items()})


def run(commit: str, branch: str) -> bool:
    tree, asked = tree_of(commit), time.time()
    place = where() / f"fm-ci-{tree[:8]}-{os.getpid()}"
    if state(tree)[0] != "green":
        try:
            if not alive(now := result(tree)) or now.get("note") == "starts":        # else a run of it is going on
                write(home() / tree / "result.json", {**me(), "commit": commit, "parts": [],
                                                      "note": "waits for another run to end"})
            while not take_lock(place):
                make_way(branch, tree)
                time.sleep(TICK)
            try:
                # the run this one waited for may have been about the same content
                if result(tree).get("finished", 0) < asked:
                    test(commit, tree, branch, place)
            finally:
                remove(place)
                patiently((home() / "lock.json").unlink)
        except Trouble as exc:
            record = result(tree)
            if record.get("pid") == os.getpid():
                write(home() / tree / "result.json", {**record, "stopped": str(exc)})
            raise
        for old in sorted(home().glob("*/result.json"), key=lambda p: p.stat().st_mtime, reverse=True)[KEPT:]:
            shutil.rmtree(old.parent, ignore_errors=True)
    say(describe(commit))
    return state(tree)[0] == "green"


def start() -> None:
    """For the hook: note what is wanted while git still waits, so that two quick commits keep their order."""
    _, commit, tree, branch = here()
    want(branch, tree)
    if "finished" in result(tree):
        say(f"the content of {commit[:10]} was tested before; the answer:  python tools/local_ci.py status")
        return
    folder = home() / tree
    folder.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, str(Path(__file__).resolve()), "run", commit, "--branch", branch]
    # Out of the terminal's own job if that is allowed, so that closing the window does not end the run.
    # And not in this folder, which could not be deleted then.
    for more in (BREAKAWAY, 0):
        try:
            with (folder / "run.txt").open("ab") as log:
                pid = subprocess.Popen(command, cwd=home(), stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                       creationflags=NO_WINDOW | LOW | more).pid
            break
        except PermissionError:
            if not more:
                raise
    if not alive(result(tree)):
        write(folder / "result.json", {"pid": pid, "born": start_time(pid), "parts": [], "note": "starts"})
    say(f"tests of {commit[:10]} run in the background; to look:  python tools/local_ci.py status")


def pushed(lines: Iterable[str]) -> list[str]:
    """git gives a pre-push hook one line per branch: name, commit, name there, commit there (zeros: deleted)."""
    parts = [line.split() for line in lines]
    commits = dict.fromkeys(p[1] for p in parts if len(p) == 4 and set(p[1]) != {"0"})
    return [why for why in map(refusal, commits) if why]


def main() -> int:
    ap = argparse.ArgumentParser(description="Test every commit by itself on this PC")
    what = ap.add_subparsers(dest="what", required=True)
    for name in ("run", "status", "need"):
        one = what.add_parser(name)
        one.add_argument("commit", nargs="?", default="HEAD")
        if name == "run":
            one.add_argument("--branch", help=argparse.SUPPRESS)
        if name == "need":
            one.add_argument("--push", action="store_true")
    what.add_parser("start")
    args = ap.parse_args()
    if not WINDOWS:
        say("the tests need Windows, so none are run or asked for here")
        return 0 if args.what in ("start", "need") and getattr(args, "push", True) else 2
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    try:
        if args.what == "start":
            start()
            return 0
        tidy()
        if args.what == "status":
            say(describe(args.commit))
        elif args.what == "need":
            refused = pushed(sys.stdin) if args.push else [why for why in [refusal(args.commit)] if why]
            say("\n".join(refused), file=sys.stderr, end="\n" if refused else "")
            return 1 if refused else 0
        else:
            everything = Job()                              # whatever happens to this process, nothing outlives it
            if not everything.add(kernel().GetCurrentProcess()):
                raise Trouble("this process cannot join a job object, so nothing is started")
            commit, branch = commit_of(args.commit), args.branch
            if branch is None and commit == here().commit:
                branch = here().branch
                want(branch, here().tree)
            return 0 if run(commit, branch or "") else 1
    except Trouble as exc:
        say(exc, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        say("stopped", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
