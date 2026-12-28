"""The tests that run by themselves after a commit (tools/local_ci.py), on small invented repositories.

ruff and mypy are stand-ins there: a file ruff.py in the folder is what `python -m ruff` starts. The tests
wait for what has to happen and never for a time, so a slow computer only makes them slower.
"""
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(sys.platform != "win32" or not shutil.which("git"), reason="needs Windows and git")
# The python.exe of a venv starts the real one and ends it with itself, which would hide that the program here
# does not end what it started. So that one runs with the real one.
PYTHON = getattr(sys, "_base_executable", sys.executable)
PASSES = "import prog\n\n\ndef test_it():\n    assert prog.two() == 2\n"
PAGE = """import os
import pytest

def test_page():
    if os.environ["FM_TEST_BROWSER"] == "none":
        pytest.skip("no browser for the tests")
"""
# Says who it is and what it started, then waits until it may go on.
WAITS = """import pathlib, subprocess, sys, time, os

def test_it():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(900)"])
    here = pathlib.Path({folder!r})
    (here / "new").write_text(f"{{os.getpid()}} {{child.pid}}")
    (here / "new").replace(here / "going")
    end = time.monotonic() + 900
    while not (here / "go-on").exists() and time.monotonic() < end:
        time.sleep(0.1)
"""


def until(happened, seconds=600):
    """Its answer as soon as there is one. The limit is only for a program that is broken."""
    end = time.monotonic() + seconds
    while not (answer := happened()):
        assert time.monotonic() < end, "it never happened"
        time.sleep(0.1)
    return answer


class Repo:
    """A repository of its own, with the hooks switched on and a place to push to."""

    def __init__(self, folder: Path, monkeypatch) -> None:
        self.folder, self.here = folder, folder / "work"
        for name in [n for n in os.environ if n.startswith(("GIT_", "FM_")) or n == "GITHUB_ACTIONS"]:
            monkeypatch.delenv(name)
        for name, value in {"CI": "true", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                            "FM_CI_FREE_MB": "0", "FM_CI_DISK_MB": "1", "FM_CI_PAUSE": "0",
                            "FM_CI_PYTHON": sys.executable, "FM_CI_FOLDER": str(folder / "copies"),
                            "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"}.items():
            monkeypatch.setenv(name, value)
        (folder / "copies").mkdir()
        self.here.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("init", "-q", "--bare", str(folder / "there"))
        self.git("remote", "add", "origin", str(folder / "there"))
        shutil.copytree(ROOT / ".githooks", self.here / ".githooks")
        for hook in (self.here / ".githooks").iterdir():
            hook.chmod(0o755)
        self.git("config", "core.hooksPath", ".githooks")
        for name in ("local_ci.py", "check_private.py"):
            self.put(f"tools/{name}", (ROOT / "tools" / name).read_text(encoding="utf-8"))
        for name in ("ruff.py", "mypy.py"):
            self.put(name, "")
        self.put("pytest.ini", "[pytest]\ntestpaths = tests\n")
        self.put(".gitignore", "__pycache__/\n")
        self.put("prog.py", "def two():\n    return 2\n")
        self.put("tests/test_a.py", PASSES)

    def put(self, name: str, text: str) -> None:
        (self.here / name).parent.mkdir(parents=True, exist_ok=True)
        (self.here / name).write_text(text, encoding="utf-8", newline="\n")

    def git(self, *args, ok=True, **more) -> str:
        done = subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.com", *args],  # noqa: S607
                              cwd=self.here, env={**os.environ, **more}, capture_output=True, encoding="utf-8",
                              errors="replace")
        assert (done.returncode == 0) is ok, done.stdout + done.stderr
        return done.stdout + done.stderr

    def commit(self, *more, test=False) -> str:
        """The new commit. Its tests start by themselves only if the test is about that."""
        self.git("add", "-A")
        self.said = self.git("commit", "-q", "-m", "a change", *more, **{} if test else {"FM_NO_LOCAL_CI": "1"})
        return self.git("rev-parse", "HEAD").strip()

    def begin(self, *args) -> subprocess.Popen:
        return subprocess.Popen([PYTHON, "tools/local_ci.py", *args], cwd=self.here, encoding="utf-8", errors="replace",
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

    def ci(self, *args) -> tuple[int, str]:
        process = self.begin(*args)
        said = process.communicate(timeout=900)[0]
        return process.returncode, said

    def tool(self):
        """The program itself, for this repository."""
        spec = importlib.util.spec_from_file_location("local_ci_here", ROOT / "tools" / "local_ci.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.ROOT = self.here
        return module

    def going(self) -> list[int]:
        """The test that waits and the program it started, as soon as both run."""
        return [int(n) for n in until(lambda: (self.folder / "going").exists()
                                      and (self.folder / "going").read_text(encoding="utf-8").split())]


@pytest.fixture
def repo(tmp_path, monkeypatch):
    made = Repo(tmp_path, monkeypatch)
    yield made
    (tmp_path / "go-on").touch()
    tool = made.tool()
    for path in made.here.glob(".git/local-ci/*/result.json"):
        if tool.alive(who := tool.read(path)) and who["pid"] != os.getpid():       # some tests run it in this process
            os.kill(who["pid"], signal.SIGTERM)


def gone(tool, *pids):
    return until(lambda: not any(map(tool.start_time, pids)))


def test_only_what_is_committed_counts_and_only_a_green_commit_is_pushed(repo, monkeypatch):
    commit = repo.commit()
    said = repo.git("push", "origin", "main", ok=False)
    assert f"{commit[:10]} is not tested yet" in said and f"tools/local_ci.py run {commit[:10]}" in said
    # the folder is broken now, and Python is even told to look there; what was committed is not
    repo.put("prog.py", "def two():\n    return 3\n")
    monkeypatch.setenv("PYTHONPATH", str(repo.here))
    code, said = repo.ci("run")
    assert code == 0 and f"{commit[:10]} is green" in said and "1 tests" in said
    assert "not run here: " in said and "install and update over an older version" in said
    assert "what needs administrator rights" in said
    monkeypatch.delenv("PYTHONPATH")
    assert repo.ci("need")[0] == 0 and not list((repo.folder / "copies").iterdir())
    assert "copies" not in repo.git("worktree", "list")
    # an installer is made from the folder, so what is not committed counts there
    tool = repo.tool()
    assert "changes that are not committed" in tool.refusal(committed=True)
    repo.git("checkout", "-q", "prog.py")
    assert tool.refusal(committed=True) == ""
    repo.put("new.py", "")
    assert "changes that are not committed" in tool.refusal(committed=True)
    (repo.here / "new.py").unlink()
    repo.git("push", "-q", "origin", "main", "main:other")
    # the same content under another commit id needs no other run; an empty change to the message is one
    again = repo.commit("--amend", "-m", "other words", test=True)
    assert again != commit and "tested before" in repo.said and repo.ci("need")[0] == 0
    repo.git("push", "-q", "--force", "origin", "main")
    # a branch may be deleted there whatever is here, and the look for private things still comes first
    repo.put("key.txt", "sk-" + "ant-" + "not-a-real-key-" * 3)
    repo.commit("--no-verify")
    repo.git("push", "-q", "origin", ":other")
    assert "an Anthropic key" in repo.git("push", "origin", "main", ok=False)


def test_everything_that_is_not_green_says_why(repo):
    repo.put("tests/test_a.py", PASSES + "\n\ndef test_wrong():\n    assert prog.two() == 3\n")
    repo.put("tests/test_integration_b.py", "import os\n\n\ndef test_ends_early():\n    os._exit(0)\n")
    repo.put("tests/test_integration_c.py", "import nothing_of_this_name\n")
    repo.put("mypy.py", "raise SystemExit('prog.py:1: error')")
    repo.commit()
    code, said = repo.ci("run")
    assert code == 1 and "is red" in said and repo.ci("need")[0] == 1
    for why in ("tests/test_a.py::test_wrong failed", "mypy: exit code 1", "test_integration_c failed",
                "tests/test_integration_b.py was not run"):         # though its exit code was 0
        assert why in said, why
    assert "ruff" not in said.split("is red")[1] and "test_it failed" not in said
    # the hook leaves it at that answer, a run by hand tries again
    repo.commit("--amend", "-m", "other words", test=True)
    assert "tested before" in repo.said


def test_a_run_without_a_browser_for_the_page_tests_is_not_green(repo):
    """Somebody may not want the tests to start a browser. Then they are left out, and nobody takes that for a pass."""
    repo.put("tests/test_page_b.py", PAGE)
    repo.git("config", "firewallmate.testbrowser", "none")
    repo.commit()
    code, said = repo.ci("run")
    assert code == 1 and "1 tests of the pages were left out: no browser for the tests" in said
    repo.git("config", "firewallmate.testbrowser", "C:/some/browser.exe")
    code, said = repo.ci("run")
    assert code == 0 and "is green" in said


# Writes down where it runs, and in which order.
LOOKS = """import json, os, pathlib, tempfile, time

def note(name, folder):
    with pathlib.Path({log!r}).open("a", encoding="utf-8") as log:
        log.write(json.dumps([name, os.getcwd(), tempfile.gettempdir(), str(folder), time.timezone,
                              os.environ["FM_TEST_BROWSER"]]) + "\\n")

def test_one(tmp_path):
    note("one", tmp_path)

def test_two(tmp_path):
    note("two", tmp_path)
"""


def test_every_test_runs_once_more_as_on_another_pc(repo, monkeypatch):
    log = repo.folder / "log"
    monkeypatch.setenv("FM_TEST_BROWSER", "C:/some/browser.exe")
    monkeypatch.setenv("FM_CI_JOBS", "1")
    monkeypatch.setenv("TZ", "UTC0")                        # this test is itself run as on another PC
    repo.put("tests/another_pc.py", (ROOT / "tests" / "another_pc.py").read_text(encoding="utf-8"))
    repo.put("tests/test_a.py", LOOKS.format(log=str(log)))
    repo.put("tests/test_page_b.py", PAGE)                  # left out there, and that is no reason
    commit = repo.commit()
    code, said = repo.ci("run")
    assert code == 0 and "6 tests" in said and "as on another PC: other letters, another time zone" in said
    rows = []
    for name, *folders, zone, browser in map(json.loads, log.read_text(encoding="utf-8").splitlines()):
        # the first folder in that of the run: where the copy is, the temporary files, and what the test may write in
        inside = [Path(f).relative_to(repo.folder / "copies").parts[1] for f in folders]
        rows.append((name, *inside, zone, browser))
    folder = "Zo\u00eb \u0141u \u00fc"
    usual = [(name, "copy", "temp", "t", 0, "C:/some/browser.exe") for name in ("one", "two")]
    other = [(name, folder, folder, folder, -(12 * 60 + 45) * 60, "none") for name in ("two", "one")]
    assert rows in (usual + other, other + usual)
    assert not list((repo.folder / "copies").iterdir()) and "copies" not in repo.git("worktree", "list")
    # what fails only there is not green, and neither is a pass that lacks a file
    repo.put("tests/test_a.py", PASSES + "    assert __import__('time').timezone != -45900\n")
    repo.put("tests/test_c.py", """import time
import pytest

def test_here():
    if time.timezone == -45900:
        pytest.skip("not on this PC")

@pytest.mark.skip(reason="on no PC")
def test_nowhere():
    pass
""")
    repo.commit()
    code, said = repo.ci("run")
    assert code == 1 and "tests/test_a.py::test_it failed as on another PC, Python 3." in said
    assert "failed on Python" not in said
    assert "tests/test_c.py::test_here was left out as on another PC: not on this PC" in said
    assert "test_nowhere" not in said
    tool = repo.tool()
    tree = tool.tree_of(commit)
    record = tool.result(tree)
    [first] = [p for p in record["parts"] if "tests/test_a.py" in p["ran"] and not p.get("elsewhere")]
    # the next run puts the longest first, by the times of the pass that leaves nothing out
    assert tool.read(tool.home() / "seconds.json")["tests/test_a.py"] == first["ran"]["tests/test_a.py"]
    [part] = [p for p in record["parts"] if "tests/test_a.py" in p["ran"] and p.get("elsewhere")]
    part["ran"] = {}
    tool.write(tool.home() / tree / "result.json", record)
    assert tool.state(tree) == ("red", ["tests/test_a.py was not run as on another PC"])


def test_a_program_in_use_is_not_deleted_as_on_windows_server(repo):
    """Here Windows deletes a program that runs by one of its names. The second pass must not. The program is held
    here as Windows holds one that runs: others may read and delete it, and not write."""
    repo.put("tests/another_pc.py", (ROOT / "tests" / "another_pc.py").read_text(encoding="utf-8"))
    repo.put("tests/test_a.py", """import ctypes, os, pathlib
import pytest

@pytest.mark.parametrize("delete", [lambda p: os.remove(p), lambda p: p.unlink()])
def test_it(tmp_path, delete):
    program = tmp_path / "held.exe"
    program.write_bytes(b"MZ")
    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateFileW.restype = ctypes.c_void_p
    held = ctypes.c_void_p(kernel.CreateFileW(str(program), 0x80000000, 5, None, 3, 0, None))
    with pytest.raises(PermissionError):
        delete(program)
    assert program.exists()
    kernel.CloseHandle(held)
    delete(program)
    assert not program.exists()
    with pytest.raises(FileNotFoundError):
        delete(program)
""")
    for as_there, found in ((["-p", "tests.another_pc"], "2 passed"), ([], "2 failed")):
        done = subprocess.run([sys.executable, "-m", "pytest", "-q", *as_there, "-p", "no:cacheprovider",
                               f"--basetemp={repo.folder / 't'}"], cwd=repo.here, capture_output=True,
                              encoding="utf-8", errors="replace", timeout=300, check=False)
        assert found in done.stdout, done.stdout + done.stderr


def test_a_run_that_is_cut_off_is_not_green_and_blocks_nobody(repo):
    repo.put("tests/test_integration_b.py", WAITS.format(folder=str(repo.folder)))
    repo.commit()
    run = repo.begin("run")
    tool, pids = repo.tool(), repo.going()
    tree = tool.here().tree
    assert "being tested now" in repo.ci("status")[1] and repo.ci("need")[0] == 1
    until(lambda: any(p["exit"] == 0 for p in tool.result(tree)["parts"]))
    left = next((repo.folder / "copies").iterdir())
    os.kill(tool.result(tree)["pid"], signal.SIGTERM)
    run.communicate()
    assert gone(tool, *pids)                                # nothing it started stays
    # its lock and its copy are still there, until the next command
    lock = tool.home() / "lock.json"
    held = tool.read(lock)
    assert held["folder"] == str(left) and (left / "copy" / "prog.py").exists()
    code, said = repo.ci("need")
    assert code == 1 and "not tested to the end" in said and "cut off" in said
    assert not left.exists() and not lock.exists() and "copies" not in repo.git("worktree", "list")
    # the same when that is a run, which goes on; and what a test leaves running ends with its part
    tool.write(lock, held)
    left.mkdir()
    (repo.folder / "going").unlink()
    (repo.folder / "go-on").touch()
    code, said = repo.ci("run")
    assert code == 0 and gone(tool, *repo.going()) and not left.exists()


def test_the_built_program_and_the_owners_own_checks_count(repo, monkeypatch):
    repo.put("tools/check_built.py", "import sys\nsys.stdout.reconfigure(encoding='utf-8')\n"
             "print(*sys.argv[1:])\n")
    repo.put("scan.py", "import pathlib\nraise SystemExit('BAD' in pathlib.Path('prog.py').read_text())\n")
    tool = repo.tool()
    commit = repo.commit()
    tool.write(tool.home() / "extra.json", {"my scan": ["python", "scan.py"]})
    monkeypatch.setenv("FM_CI_ISCC", "C:/inno/ISCC.exe")
    code, said = repo.ci("run")
    logs = tool.home() / tool.tree_of(commit)
    assert code == 0 and "making the installer" not in said and (logs / "extra-my-scan.txt").exists()
    given = (logs / "tools-check_built.py.txt").read_text(encoding="utf-8").split()
    assert given[-2:] == ["--iscc", "C:/inno/ISCC.exe"]
    monkeypatch.delenv("FM_CI_ISCC")
    for name in ("ProgramFiles", "ProgramFiles(x86)"):
        monkeypatch.setenv(name, str(repo.folder))
    repo.put("tools/check_built.py", "raise SystemExit('FAILED: it does not start')")
    repo.put("prog.py", "def two():\n    return 2     # BAD\n")
    repo.commit()
    code, said = repo.ci("run")
    assert code == 1 and "tools/check_built.py: exit code 1" in said and "extra my scan: exit code 1" in said
    assert "not run here: making the installer, for want of Inno Setup" in said
    # one that cannot run is not left out quietly
    for text, why in (('{"x": ["no-such-scanner"]}', "no-such-scanner, for the check x, is not on this PC"),
                      ('{"x": "python scan.py"}', "is not of the form"), ("{", "is not of the form")):
        (tool.home() / "extra.json").write_text(text, encoding="utf-8")
        code, said = repo.ci("run")
        assert code == 1 and why in said and why in repo.ci("need")[1]


def test_a_newer_commit_ends_the_run_of_the_older_one(repo):
    repo.put("tests/test_integration_b.py", WAITS.format(folder=str(repo.folder)))
    older = repo.commit(test=True)
    pids = repo.going()                                     # so the commit came back while its tests still ran
    assert "run in the background" in repo.said
    repo.put("tests/test_integration_b.py", PASSES)
    newer = repo.commit(test=True)
    tool = repo.tool()
    until(lambda: tool.state(tool.tree_of(newer))[0] == "green")
    assert gone(tool, *pids)
    assert tool.state(tool.tree_of(older)) == ("not tested to the end", ["a newer commit of the branch took its place"])
    until(lambda: not list((repo.folder / "copies").iterdir()))


def test_a_run_that_still_waits_makes_way_too_but_not_for_another_branch(repo):
    repo.git("checkout", "-q", "-b", "slow")
    repo.put("tests/test_integration_b.py", WAITS.format(folder=str(repo.folder)))
    slow = repo.commit(test=True)
    repo.going()
    repo.git("checkout", "-q", "-b", "quick")
    (repo.here / "tests" / "test_integration_b.py").unlink()
    commits = []
    for n in range(3):
        repo.put("prog.py", f"def two():\n    return 2     # {n}\n")
        commits.append(repo.commit(test=True))
    tool = repo.tool()
    slow, *trees, newest = map(tool.tree_of, (slow, *commits))
    until(lambda: all(tool.state(tree)[0] == "not tested to the end" for tree in trees))
    assert gone(tool, *(tool.result(tree)["pid"] for tree in trees))        # none piles up
    until(lambda: tool.state(newest) == ("being tested now", ["waits for another run to end"]))
    assert tool.state(slow)[0] == "being tested now"
    (repo.folder / "go-on").touch()
    until(lambda: tool.state(newest)[0] == "green")
    assert tool.state(slow)[0] == "green"


def test_no_run_starts_on_a_disk_that_is_nearly_full(repo, monkeypatch):
    monkeypatch.setenv("FM_CI_DISK_MB", str(10**9))
    repo.commit()
    code, said = repo.ci("run")
    assert code == 1 and "too little room to test" in said and "1000000000 are needed" in said
    assert "too little room" in repo.ci("need")[1] and not list((repo.folder / "copies").iterdir())
    # there is room again: nothing of the refusal stays
    monkeypatch.setenv("FM_CI_DISK_MB", "1")
    assert repo.ci("run")[0] == 0


@pytest.mark.skipif(os.name != "nt", reason="only Windows clears the temporary folder of a PC in use")
def test_a_run_keeps_nothing_where_windows_clears_up(repo, monkeypatch):
    tool, local, temporary = repo.tool(), repo.folder / "Local", repo.folder / "Local" / "Temp"
    for name, value in {"LOCALAPPDATA": local, "TEMP": temporary, "TMP": temporary}.items():
        monkeypatch.setenv(name, str(value))
    assert tool.where() == repo.folder / "copies"               # the one that was chosen
    monkeypatch.delenv("FM_CI_FOLDER")
    assert tool.where() == local
    # and a run goes there, with the folders of its tests
    repo.commit()
    seen = []
    monkeypatch.setattr(tool, "test", lambda commit, tree, branch, place: seen.append(place))
    tool.run(repo.git("rev-parse", "HEAD").strip(), "main")
    assert [place.parent for place in seen] == [local] and seen[0].name.startswith("fm-ci-")


def test_two_runs_at_once_take_turns(repo):
    log = repo.folder / "log"
    log.touch()
    repo.put("tests/test_a.py", f"""import pathlib, time
def test_it():
    for word in ("in", "out"):
        with pathlib.Path({str(log)!r}).open("a") as log:
            log.write(word + " ")
        time.sleep(3)
""")
    first = repo.commit()
    repo.put("prog.py", "")
    second = repo.commit()
    # neither is the newest of a branch as far as they know, so none makes way for the other
    runs = [repo.begin("run", commit, "--branch", "") for commit in (first, second)]
    assert [run.communicate(timeout=900) and run.returncode for run in runs] == [0, 0]
    assert log.read_text(encoding="utf-8").split() == ["in", "out"] * 2


def test_a_test_file_that_no_part_holds_is_not_green(repo, monkeypatch):
    repo.put("tests/test_integration_b.py", PASSES)
    commit, tool = repo.commit(), repo.tool()
    whole = tool.plan
    monkeypatch.setattr(tool, "plan", lambda files: whole(files)[1:])
    assert not tool.run(commit, "")
    now, why = tool.state(tool.tree_of(commit))
    assert now == "red" and len(why) == 1 and why[0].startswith("tests/test_integration_b.py was not run on Python 3.")


def test_a_part_waits_for_memory(repo, monkeypatch):
    repo.commit()
    tool, looks, started, notes = repo.tool(), iter([100, 200, 2999, 3000, 50, 4000]), [], []

    class Quick:
        def __init__(self, part):
            started.append((part["name"], memory[-1]))
            self.part = {**part, "exit": 0, "seconds": 0}

        def ended(self):
            return True
    memory = []
    monkeypatch.setattr(tool, "free_mb", lambda: memory.append(next(looks)) or memory[-1])
    monkeypatch.setattr(tool, "TICK", 0)
    monkeypatch.setenv("FM_CI_FREE_MB", "3000")
    tool.work([{"name": "a"}, {"name": "b"}], Quick, notes.append, lambda: None)
    assert started == [("a", 3000), ("b", 4000)]
    assert [n for n in notes if n is not None] == ["waits until 3000 MB of memory are free", ""] * 2


def test_the_hook_never_harms_a_commit(repo, monkeypatch):
    def hook():
        done = subprocess.run(["git", "hook", "run", "post-commit"], cwd=repo.here, capture_output=True,  # noqa: S607
                              encoding="utf-8", errors="replace")
        return done.returncode, done.stdout + done.stderr
    repo.commit()
    results = repo.here / ".git" / "local-ci"
    for name in ("FM_NO_LOCAL_CI", "GITHUB_ACTIONS"):
        monkeypatch.setenv(name, "true")
        assert hook() == (0, "") and not results.exists()
        monkeypatch.delenv(name)
    repo.put("tools/local_ci.py", "this is no Python\n")
    commit = repo.commit("--allow-empty", test=True)
    assert "were not started" in repo.said and repo.git("rev-parse", "HEAD").strip() == commit
    code, said = hook()
    assert code == 0 and "were not started" in said


def test_the_longest_part_starts_first_and_files_stay_together(repo):
    tool = repo.tool()
    files = [f"tests/test_{n:02}.py" for n in range(12)] + ["tests/test_integration.py", "tests/test_page_x.py"]
    parts = [{"name": str(n), "files": some} for n, some in enumerate(tool.plan(files))]
    assert [p["files"] for p in parts] == [files[12:13], files[13:], files[:10], files[10:12]]
    assert [p["name"] for p in tool.longest_first(parts, {})] == ["0", "1", "2", "3"]       # nothing measured yet
    measured = {"tests/test_integration.py": 5, "tests/test_page_x.py": 300, "tests/test_10.py": 400}
    assert [p["name"] for p in tool.longest_first(parts, measured)] == ["3", "1", "2", "0"]


def test_each_python_of_githubs_list_that_is_here_is_used(repo, monkeypatch):
    repo.put(".github/workflows/tests.yml", """
        python-version: ["3.11", "3.12", "3.14"]
          python-version: "3.13"
        python-version: ["3.9", "3.14"]
""")
    commit, tool = repo.commit(), repo.tool()
    tree = tool.tree_of(commit)
    assert tool.versions_on_github(tree) == ["3.9", "3.11", "3.12", "3.14"]
    here = {"bare": "", "venv": "3.14", "same": "3.14", "old": "3.12", "other": "3.10"}     # "": lacks the packages
    monkeypatch.setattr(tool, "interpreters", lambda: list(here))
    monkeypatch.setattr(tool, "ask_version", here.get)
    assert tool.pythons(tool.versions_on_github(tree)) == {"3.14": "venv", "3.12": "old"}
    monkeypatch.setattr(tool, "interpreters", lambda: ["bare"])
    with pytest.raises(tool.Trouble, match="CONTRIBUTING"):
        tool.pythons([])
    # what a green run says about itself
    done = {"exit": 0, "tests": 1, "failed": [], "seconds": 1}
    parts = [{**done, "name": name, "python": "3.14", "files": [], "ran": {}} for name in tool.CHECKS]
    parts += [{**done, "name": f"part {v}", "python": v, "files": [], "ran": {"tests/test_a.py": 1}}
              for v in ("3.12", "3.14")]
    tool.write(tool.home() / tree / "result.json", {"parts": parts, "pythons": ["3.14", "3.12"], "began": 0,
                                                    "finished": 60})
    said = tool.describe(commit)
    assert "is green" in said and "not run here: Python 3.9, Python 3.11, " in said
    # and it is not green when one of its Pythons ran less
    parts[-2]["ran"] = {}
    tool.write(tool.home() / tree / "result.json", {"parts": parts, "pythons": ["3.14", "3.12"], "finished": 60})
    assert tool.state(tree) == ("red", ["tests/test_a.py was not run on Python 3.12"])
