"""The pinned dependencies can be installed on every Python setup accepts."""
import configparser
import importlib.util
import io
import re
import subprocess
import sys
from importlib import metadata
from pathlib import Path
from types import SimpleNamespace

import pytest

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
