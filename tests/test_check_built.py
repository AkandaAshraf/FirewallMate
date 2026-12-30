"""The check of the built program (tools/check_built.py).

That the program works as built is what the check itself finds out, after each commit (tools/local_ci.py).
Here is only what must not go wrong with the check: that it notices a program that does not work.
"""
import importlib.util
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def tool(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location("check_built", ROOT / "tools" / "check_built.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.integration
@pytest.mark.skipif(sys.platform != "win32", reason="the dashboards only run on Windows")
def test_a_file_that_was_left_out_shows(tool, monkeypatch, tmp_path):
    stage = tmp_path / "stage"
    for relative in tool.build_release.package_files():
        if relative.name != "flows.py":
            (stage / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, stage / relative)
    monkeypatch.setattr(tool, "python_in", lambda folder: sys.executable)
    with pytest.raises(SystemExit) as failed:
        tool.try_out(stage, tmp_path)
    assert "FAILED: sentinel_app.py" in str(failed.value) and "flows" in str(failed.value)


def test_a_file_that_a_package_lists_and_nobody_installs_shows(tool, tmp_path):
    info = tmp_path / "python" / "Lib" / "site-packages" / "thing-1.0.dist-info"
    info.mkdir(parents=True)
    (info / "RECORD").write_text('thing-1.0.dist-info/RECORD,,\n"thing/a, b.py",sha256=ab,1\n', encoding="utf-8")
    assert tool.not_there(tmp_path) == ["thing/a, b.py"]
    (info.parent / "thing").mkdir()
    (info.parent / "thing" / "a, b.py").touch()
    assert tool.not_there(tmp_path) == []


def test_the_packages_are_fetched_once_and_only_a_whole_download_counts(tool, monkeypatch, tmp_path):
    asked = []

    def pip(what, *more):
        folder = Path(more[more.index("--dest") + 1])
        folder.mkdir(parents=True)
        (folder / f"{len(asked)}.whl").touch()
        asked.append(what)
        if len(asked) == 1:
            raise OSError("the line went dead")
    monkeypatch.setattr(tool.build_installer, "pip", pip)
    with pytest.raises(OSError):
        tool.packages(tmp_path)
    kept = tool.packages(tmp_path)
    assert [f.name for f in kept.iterdir()] == ["1.whl"] and tool.packages(tmp_path) == kept
    assert asked == ["download"] * 2
    monkeypatch.setattr(tool.build_installer, "PYTHON_SHORT", "3.99")       # another Python needs other files
    assert tool.packages(tmp_path) != kept and len(asked) == 3


def test_it_is_not_run_as_administrator(tool, monkeypatch):
    # there the program would switch rules and block addresses in the real firewall
    monkeypatch.setattr(sys, "argv", ["check_built.py"])
    monkeypatch.setattr(tool, "ctypes", SimpleNamespace(windll=SimpleNamespace(
        shell32=SimpleNamespace(IsUserAnAdmin=lambda: 1))))
    monkeypatch.setattr(tool.build_installer, "stage", lambda *a: pytest.fail("it went on"))
    with pytest.raises(SystemExit, match="not as administrator"):
        tool.main()
