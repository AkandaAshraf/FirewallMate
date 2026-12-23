"""The pinned dependencies can be installed on every Python setup accepts."""
import importlib.util
import io
import re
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
