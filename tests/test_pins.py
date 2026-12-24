"""The pinned dependencies can be installed on every Python setup accepts."""
import importlib.util
import io
import re
import subprocess
import sys
from importlib import metadata
from pathlib import Path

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


def test_the_script_keeps_the_condition_of_a_line(pins):
    text = 'tomli==2.5.0 ; python_version < "3.11" \\\n    --hash=sha256:old\nruff==1.0\n'
    assert pins.rewrite(text, lambda name, version: ["a", "b"]) == (
        'tomli==2.5.0 ; python_version < "3.11" \\\n    --hash=sha256:a \\\n    --hash=sha256:b\n'
        'ruff==1.0 \\\n    --hash=sha256:a \\\n    --hash=sha256:b\n')


def test_the_oldest_python_is_the_same_everywhere_and_is_tested(pins):
    # 3.10 stays out: others can get their code loaded as it starts, before any of ours runs.
    # test_a_socket_opens_whatever_the_variable_says_windows_is fails on it.
    def text(*parts):
        return (ROOT.joinpath(*parts)).read_text(encoding="utf-8")
    [oldest] = re.findall(r"sys\.version_info >= \(3, (\d+)\)", text("setup.ps1"))
    assert int(oldest) >= 11 and pins.PYTHONS[0] == f"3.{oldest}"
    for matrix in re.findall(r"python-version: \[(.+)\]", text(".github", "workflows", "tests.yml")):
        assert matrix.startswith(f'"3.{oldest}"')
    for name in ("README.md", "CONTRIBUTING.md", "docs/release-notes.md", "setup.ps1"):
        said = re.findall(r"Python 3\.(\d+) or newer", text(name))
        assert said and set(said) == {oldest}, name


@pytest.mark.parametrize("program", ["sentinel_app.py", "sessions_app.py", "advisor.py"])
def test_started_by_hand_on_an_older_python_it_says_what_it_needs(program):
    code = ("import flask, runpy, sys; sys.version_info = (3, 10, 11, 'final', 0); "
            f"sys.argv = [{program!r}, '--help']; "         # should the check be gone, nothing starts
            f"runpy.run_path({program!r}, run_name='__main__')")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60, cwd=ROOT)
    assert done.returncode == 1 and done.stderr.startswith("FirewallMate needs Python 3.11 or newer."), done.stderr[-400:]
    assert "Traceback" not in done.stderr and not done.stdout
