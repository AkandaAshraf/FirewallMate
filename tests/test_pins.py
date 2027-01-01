"""The pinned dependencies can be installed on every Python setup accepts."""
import configparser
import hashlib
import importlib.util
import io
import os
import re
import shutil
import subprocess
import sys
import textwrap
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_patterns_only import alone, git_bash

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def pins():
    spec = importlib.util.spec_from_file_location("pin_hashes", ROOT / "tools" / "pin_hashes.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wheels(*pythons: str) -> list[str]:
    return [f"markupsafe-0-cp{p}-cp{p}-{platform}.whl" for p in pythons
            for platform in ("win32", "win_amd64", "win_arm64")]


def test_a_version_without_a_wheel_for_a_supported_python_is_noticed(pins):
    # MarkupSafe 3.0.3 was like this: a PC with only Python 3.15 could not install
    old = wheels("310", "311", "312", "313", "314")
    assert pins.missing_wheels(old) == [f"Python 3.15 on {p}" for p in ("win_amd64", "win32", "win_arm64")]
    assert pins.missing_wheels([*old, *wheels("315")]) == []
    assert pins.missing_wheels(["flask-3.1.3-py3-none-any.whl"]) == []
    # a free-threaded build is another Python, and a Linux wheel is no help
    assert pins.missing_wheels([*old, "markupsafe-0-cp315-cp315t-win_amd64.whl",
                                "markupsafe-0-cp315-cp315-manylinux_2_28_x86_64.whl"]) != []


def test_the_script_refuses_such_a_version(pins, monkeypatch):
    def answer(names):
        files = [{"filename": n, "packagetype": "bdist_wheel", "digests": {"sha256": f"{i:064x}"}}
                 for i, n in enumerate(names)]
        monkeypatch.setattr(pins.urllib.request, "urlopen", lambda *a, **k: io.BytesIO())
        monkeypatch.setattr(pins.json, "load", lambda response: {"urls": files})
    answer(wheels("310", "311", "312", "313", "314"))
    with pytest.raises(SystemExit, match=r"Python 3\.15 on win_amd64"):
        pins.wheel_hashes("MarkupSafe", "3.0.3")
    answer(wheels("310", "311", "312", "313", "314", "315"))
    assert len(pins.wheel_hashes("MarkupSafe", "3.0.4")) == 18


def test_the_one_compiled_dependency_is_new_enough_for_python_3_15():
    text = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    found = re.search(r"^MarkupSafe==(\d+)\.(\d+)\.(\d+) ", text, re.MULTILINE)
    assert found and tuple(map(int, found.groups())) >= (3, 0, 4)   # the first with wheels for 3.15


# The development tools run in the same release run that keeps the installer.
def locked() -> dict[str, str]:
    text = (ROOT / "requirements-dev.txt").read_text(encoding="utf-8").replace("\\\n", " ")
    lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    for line in lines:
        assert re.match(r"[\w.-]+==[\w.]+( ; [^-]+)?\s+--hash=sha256:[0-9a-f]{64}", line), line[:60]
    return {re.sub(r"[-_.]+", "-", line.split("==")[0]).lower(): line for line in lines}


def test_everything_the_development_tools_need_is_locked():
    lock = locked()
    for name in lock:
        try:
            needs = metadata.requires(name) or []
        except metadata.PackageNotFoundError:
            assert "python_version <" in lock[name] or "sys_platform" in lock[name], name
            continue
        for need in needs:
            wanted = re.match(r"[\w.-]+", need).group()
            if "extra ==" not in need:
                assert re.sub(r"[-_.]+", "-", wanted).lower() in lock, f"{name} needs {need}"


def test_no_workflow_installs_what_is_not_locked():
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "pip install" in line:
                assert "--require-hashes --only-binary :all: -r requirements" in line, line


def test_the_published_files_are_compared_with_what_the_building_job_reported():
    flows = ROOT / ".github" / "workflows"
    tests, release = ((flows / n).read_text(encoding="utf-8") for n in ("tests.yml", "release.yml"))
    build = tests[tests.index("  build-installer:"):tests.index("  antivirus-scan:")]
    assert "requirements-dev" not in build and "built: ${{ steps.built.outputs.sums }}" in build
    assert build.index("build_installer.py") < build.index("id: built") < build.index("upload-artifact")
    assert "value: ${{ jobs.build-installer.outputs.built }}" in tests
    assert "BUILT: ${{ needs.tests.outputs.built }}" in release
    assert release.index("sha256sum --check --strict -") < release.index("attest-build-provenance")
    scan = tests[tests.index("  antivirus-scan:"):tests.index("  installer:")]
    assert "scanned: ${{ steps.scanned.outputs.sum }}" in scan
    assert scan.index("clamav_scan.py") < scan.index("id: scanned") < scan.index("upload-artifact")
    assert "value: ${{ jobs.antivirus-scan.outputs.scanned }}" in tests
    assert "SCANNED: ${{ needs.tests.outputs.scanned }}" in release


def in_bash(flow, step, here, **env):
    """Run one step of a workflow as GitHub does."""
    bash = git_bash() if shutil.which("git") else ""
    if not bash:
        pytest.skip("there is no bash")
    text = (ROOT / ".github" / "workflows" / flow).read_text(encoding="utf-8")
    [block] = re.findall(rf"^      - name: {re.escape(step)}\n(?:        .*\n)*?"
                         r"        run: (\|\n(?:          .*\n)+|.*)", text, re.MULTILINE)
    script = textwrap.dedent(block.removeprefix("|\n"))
    done = subprocess.run([bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", script], cwd=here,
                          env=alone(**env), capture_output=True, encoding="utf-8", errors="replace")
    return done.returncode, done.stdout + done.stderr


def test_a_release_is_made_only_of_a_commit_on_main_and_with_the_version_of_its_tag(tmp_path):
    if not shutil.which("git"):
        pytest.skip("needs git")

    def git(*args):
        subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.com", *args], cwd=tmp_path,  # noqa: S607
                       env=alone(), capture_output=True, check=True)

    def released(tag="v9.9.9"):
        code, said = in_bash("release.yml", "The tag must match the program's version, and its commit must be on main",
                             tmp_path, GITHUB_REF_NAME=tag, PATH=path)
        return code == 0, said
    path = f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"
    git("init", "-q", "-b", "main")
    (tmp_path / "ztmon").mkdir()
    (tmp_path / "ztmon" / "__init__.py").write_text('__version__ = "9.9.9"\n', encoding="ascii")
    git("add", "-A")
    git("commit", "-q", "-m", "the release")
    assert not released()[0]                                    # nobody knows what is on main
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    assert released()[0]
    assert "does not match" in released("v9.9.8")[1] and not released("v9.9.8")[0]
    git("commit", "-q", "--allow-empty", "-m", "beside main")
    assert released() == (False, "the commit of tag v9.9.9 is not on main\n")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    git("switch", "-q", "--detach", "HEAD~1")
    assert released()[0]                                        # main has gone on since


@pytest.fixture
def packages(tmp_path):
    """What the job that publishes has before it: five files, and what two jobs said about them."""
    dist, notes = tmp_path / "work" / "dist", tmp_path / "work" / "docs"
    dist.mkdir(parents=True)
    notes.mkdir()
    (notes / "release-notes.md").write_text("What is new\n", encoding="utf-8")
    sums = {}
    for name in "FirewallMate-Setup-9.9.9.exe", "FirewallMate-9.9.9.zip":
        (dist / name).write_bytes(name.encode())
        sums[name] = hashlib.sha256(name.encode()).hexdigest()
        (dist / f"{name}.sha256").write_text(f"{sums[name]}  {name}\n", encoding="ascii", newline="\n")
    scan = "".join(f"{value}  {name}\n" for name, value in sums.items()) + "\nNo threat was found.\n"
    (dist / "FirewallMate-9.9.9-clamav.txt").write_text(scan, encoding="ascii", newline="\n")

    def publish(built=None, scanned=None):
        # with the star that sha256sum writes on Windows
        said = "\n".join(f"{value} *{name}" for name, value in sums.items()) if built is None else built
        report = hashlib.sha256(scan.encode()).hexdigest() if scanned is None else scanned
        code, _ = in_bash("release.yml", "The files must be the ones that were built and scanned, and match the tag",
                          dist.parent, BUILT=said, SCANNED=report, GITHUB_REF_NAME="v9.9.9")
        return code == 0
    return dist, publish


def test_the_five_files_are_published_with_the_last_line_of_the_scan(packages):
    dist, publish = packages
    assert publish()
    assert (dist.parent / "notes.md").read_text(encoding="utf-8") == (
        "What is new\n\n## Antivirus scan\n\nNo threat was found.\n")


@pytest.mark.parametrize("name", ["FirewallMate-Setup-9.9.9.exe", "FirewallMate-9.9.9.zip",
                                  "FirewallMate-Setup-9.9.9.exe.sha256", "FirewallMate-9.9.9.zip.sha256",
                                  "FirewallMate-9.9.9-clamav.txt"])
def test_nothing_is_published_if_one_of_them_was_changed_or_is_missing(packages, name):
    dist, publish = packages
    with (dist / name).open("ab") as file:
        file.write(b"and more")
    assert not publish()
    (dist / name).unlink()
    assert not publish() and not (dist.parent / "notes.md").exists()


def test_nothing_is_published_if_a_file_was_changed_with_all_that_is_written_about_it(packages):
    dist, publish = packages
    scan, setup = dist / "FirewallMate-9.9.9-clamav.txt", dist / "FirewallMate-Setup-9.9.9.exe"
    was, now = (hashlib.sha256(data).hexdigest() for data in (setup.read_bytes(), b"another"))
    text = scan.read_text(encoding="ascii")
    # the scan was of another file
    scan.write_text(text.replace(was, now), encoding="ascii", newline="\n")
    report = hashlib.sha256(scan.read_bytes()).hexdigest()
    assert not publish(scanned=report)
    # and everything fits together, but the job that built says something else
    setup.write_bytes(b"another")
    (dist / f"{setup.name}.sha256").write_text(f"{now}  {setup.name}\n", encoding="ascii", newline="\n")
    assert not publish(scanned=report)
    zipped = hashlib.sha256((dist / "FirewallMate-9.9.9.zip").read_bytes()).hexdigest()
    assert publish(built=f"{now} *{setup.name}\n{zipped} *FirewallMate-9.9.9.zip", scanned=report)


def test_the_scanning_job_hands_on_the_sum_that_the_release_compares(packages):
    dist, publish = packages
    (dist.parent / "scan").mkdir()
    shutil.copyfile(dist / "FirewallMate-9.9.9-clamav.txt", dist.parent / "scan" / "FirewallMate-9.9.9-clamav.txt")
    code, said = in_bash("tests.yml", "Note the SHA-256 of the report, as build-installer does with its files",
                         dist.parent, GITHUB_OUTPUT="said.txt")
    assert code == 0, said
    name, _, value = (dist.parent / "said.txt").read_text(encoding="utf-8").strip().partition("=")
    assert name == "sum" and publish(scanned=value)


def test_nothing_is_published_beside_them_or_without_the_word_of_both_jobs(packages):
    dist, publish = packages
    assert not publish(built="") and not publish(scanned="")
    assert not publish(built=f"{hashlib.sha256(b'FirewallMate-9.9.9.zip').hexdigest()} *FirewallMate-9.9.9.zip")
    for name in "FirewallMate-9.9.8.zip", "other.sha256", ".hidden":
        (dist / name).write_bytes(b"x")
        assert not publish(), name
        (dist / name).unlink()
    assert publish()


def test_a_release_is_made_although_a_job_was_left_out_and_never_after_one_that_failed():
    """One job of the tests runs only for new patterns. GitHub would leave out what follows a job that was left out."""
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    package = release[release.index("\n  package:"):]
    assert "\n    if: ${{ !cancelled() && needs.tests.result == 'success' }}\n" in package.partition("\n    steps:")[0]


def test_a_newer_push_stops_the_older_run_but_never_one_of_a_release_or_of_main():
    text = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    [rule] = re.findall(r"^  group: tests-\$\{\{ (.+) \}\}\n  cancel-in-progress: true$", text, re.MULTILINE)
    rule = rule.replace("&&", "and").replace("||", "or")

    def group(kind, ref, run):
        github = SimpleNamespace(ref_type=kind, ref=ref, run_id=run)
        return eval(rule, {"__builtins__": {}}, {"github": github})     # noqa: S307 - our own workflow
    for ref in ("refs/heads/work", "refs/pull/7/merge"):
        assert group("branch", ref, "1") == group("branch", ref, "2") != group("branch", "refs/heads/other", "2")
    for kind, ref in (("tag", "refs/tags/v9.9.9"), ("branch", "refs/heads/main")):
        assert group(kind, ref, "1") != group(kind, ref, "2")


def test_a_tag_is_tested_by_the_release_only():
    flows = ROOT / ".github" / "workflows"
    tests, release = ((flows / n).read_text(encoding="utf-8") for n in ("tests.yml", "release.yml"))
    [push] = re.findall(r"^  push:.*\n((?:    .*\n)*)", tests, re.MULTILINE)
    # branches only: without a filter, tags would be tested here too
    assert push.startswith('    branches: ["**"]') and "    tags:" not in push
    assert '    tags: ["v*.*.*"]' in release and "uses: ./.github/workflows/tests.yml" in release
    assert "concurrency" not in release


def test_every_job_has_a_time_limit():
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        jobs = path.read_text(encoding="utf-8").split("\njobs:\n")[1]
        for job in re.split(r"^(?=  [\w-]+:$)", jobs, flags=re.MULTILINE):
            if "    runs-on: " in job:          # one that only calls another workflow cannot have a limit
                [limit] = re.findall(r"^    timeout-minutes: (\d+)$", job, re.MULTILINE)
                assert 20 <= int(limit) <= 90, job[:60]


def test_the_script_keeps_the_condition_of_a_line(pins):
    text = 'tomli==2.5.0 ; python_version < "3.11" \\\n    --hash=sha256:old\nruff==1.0\n'
    assert pins.rewrite(text, lambda name, version: ["a", "b"]) == (
        'tomli==2.5.0 ; python_version < "3.11" \\\n    --hash=sha256:a \\\n    --hash=sha256:b\n'
        'ruff==1.0 \\\n    --hash=sha256:a \\\n    --hash=sha256:b\n')


def test_other_files_for_a_version_that_stayed_are_said_loudly(pins, monkeypatch, tmp_path, capsys):
    """Somebody with the sign-in of a package's owner can add a file to a version that everybody trusts by now."""
    was = pins.rewrite("Flask==3.1.3\nclick==8.1.0\n", lambda name, version: ["aa", "bb"])
    monkeypatch.setattr(pins, "ROOT", tmp_path)
    monkeypatch.setattr(pins, "use_windows_certificates", lambda: None)
    monkeypatch.setattr(pins, "committed", lambda name: was)
    now = {"Flask": ["aa", "bb"], "click": ["aa", "bb"]}
    monkeypatch.setattr(pins, "wheel_hashes", lambda name, version, everywhere: now[name])

    def run(text=was):
        for name in ("requirements.txt", "requirements-dev.txt"):
            (tmp_path / name).write_text(text, encoding="utf-8")
        return pins.main(), capsys.readouterr().out
    assert run()[0] == 0
    now["Flask"] = ["aa", "bb", "cc"]
    code, said = run()
    assert code == 1 and "LOOK AT THIS" in said
    assert "requirements.txt: flask==3.1.3: 1 new, 0 gone" in said and "click" not in said
    now["Flask"] = ["aa"]
    assert "flask==3.1.3: 0 new, 1 gone" in run()[1]
    assert run(was.replace("3.1.3", "3.1.4"))[0] == 0           # a new version, written above the old hashes


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs a git checkout")
def test_what_was_committed_is_compared(pins):
    for name in ("requirements.txt", "requirements-dev.txt"):
        found = pins.pinned(pins.committed(name))
        assert found and all(hashes for hashes in found.values())
        assert pins.other_files(pins.committed(name), pins.committed(name)) == []


def test_the_oldest_python_is_the_same_everywhere_and_is_tested(pins):
    # 3.10 stays out: it is not safe for a program that runs as administrator
    def text(*parts):
        return (ROOT.joinpath(*parts)).read_text(encoding="utf-8")
    [oldest] = re.findall(r"sys\.version_info >= \(3, (\d+)\)", text("setup.ps1"))
    assert int(oldest) >= 11 and pins.PYTHONS[0] == f"3.{oldest}"
    for matrix in re.findall(r"python-version: \[(.+)\]", text(".github", "workflows", "tests.yml")):
        assert matrix.startswith(f'"3.{oldest}"')
    for name in ("README.md", "CONTRIBUTING.md", "docs/release-notes.md", "setup.ps1"):
        said = re.findall(r"Python 3\.(\d+) or newer", text(name))
        assert said and set(said) == {oldest}, name


def test_what_is_said_to_be_tested_is_what_the_workflow_tests():
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    windows = workflow[workflow.index("\n  windows:\n"):]
    newest = re.search(r'python-version: \[.*"3\.(\d+)"\]', windows)[1]
    setup = (ROOT / "setup.ps1").read_text(encoding="ascii")
    assert re.findall(r"Tested = \[int\]\(\$version\.FileMinorPart -le (\d+)\)", setup) == [newest]
    for text, times in ((setup, 2), ((ROOT / "README.md").read_text(encoding="utf-8"), 2)):
        assert re.findall(r"3\.11 to 3\.(\d+)", text) == [newest] * times


def test_no_program_file_is_left_out_of_the_type_check_or_the_coverage():
    """A new file of the program has to be named in three places, and nothing else would tell."""
    here = {path.name for path in ROOT.glob("*.py")}
    assert {"sentinel_app.py", "fetch_lists.py"} <= here
    settings = configparser.ConfigParser()
    settings.read([ROOT / "mypy.ini", ROOT / ".coveragerc"], encoding="utf-8")
    assert set(settings["mypy"]["files"].split(", ")) == {"ztmon", "tools", *here}
    program = {"ztmon", *(name.removesuffix(".py") for name in here - {"make_icons.py"})}   # that is run by hand
    assert set(settings["run"]["source"].split()) == program
    ruff = re.search(r"known-first-party = \[(.+)\]", (ROOT / "ruff.toml").read_text(encoding="utf-8"))[1]
    assert set(re.findall(r'"(\w+)"', ruff)) == {*program, "conftest"}


def test_the_documents_name_every_check_of_the_workflow():
    workflow = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    lint = workflow[workflow.index("\n  lint:\n"):workflow.index("\n  windows:\n")]
    checks = re.findall(r"- run: python (.+)", lint)
    assert len(checks) == 3
    for name in ("README.md", "CONTRIBUTING.md", "tests/README.md", "requirements-dev.txt"):
        text = (ROOT / name).read_text(encoding="utf-8").replace("\\", "/")
        for check in [*checks, "-m pytest --cov"]:
            assert re.search(rf"python(\.exe)? {re.escape(check)}\s", text), f"{name}: {check}"
        assert "about an hour" in text and "two minutes" not in text, name


@pytest.mark.parametrize("program", ["sentinel_app.py", "sessions_app.py", "advisor.py"])
def test_started_by_hand_on_an_older_python_it_says_what_it_needs(program):
    code = ("import flask, runpy, sys; sys.version_info = (3, 10, 11, 'final', 0); "
            f"sys.argv = [{program!r}, '--help']; "         # should the check be gone, nothing starts
            f"runpy.run_path({program!r}, run_name='__main__')")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, encoding="utf-8", errors="replace",
                          timeout=60, cwd=ROOT)
    assert done.stderr.startswith("FirewallMate needs Python 3.11 or newer."), done.stderr[-400:]
    assert done.returncode == 1 and "Traceback" not in done.stderr and not done.stdout
