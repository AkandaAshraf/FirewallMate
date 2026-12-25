"""The weekly look for security fixes of the pinned parts, with invented answers. Nothing here goes online."""
import importlib.util
import io
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PYPI = re.compile(r"https://pypi\.org/pypi/([\w.-]+)/([\w.]+)/json")


@pytest.fixture
def tool(monkeypatch):
    spec = importlib.util.spec_from_file_location("check_pins", ROOT / "tools" / "check_pins.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module.pin_hashes, "use_windows_certificates", lambda: None)

    def never(*a, **k):
        raise AssertionError("a test must not go online")
    monkeypatch.setattr(module.urllib.request, "urlopen", never)
    monkeypatch.setattr(module.build_installer, "PYTHON", "3.14.5")
    monkeypatch.setattr(module.build_installer, "INNO_URL", "https://example.org/is-7_1_1/innosetup-7.1.1-x64.exe")
    return module


@pytest.fixture
def world(tool, monkeypatch):
    """Answers in the form of the real ones, in which every part is fine. `asked` is what went out."""
    class World:
        holes: dict = {}
        python = ["Python 3.14.4", "Python 3.14.5", "Python 3.15.1", "Python 3.14.6rc1", "Python install manager 26.1"]
        tags = ["is-6_7_9", "is-7_1_0", "is-7_1_1", "is-7_1_2-beta", "is-7_2_0"]
        asked: list = []

        def answer(self, url):
            self.asked.append(url)
            if package := PYPI.fullmatch(url):
                return json.dumps({"info": {}, "urls": [], "vulnerabilities": self.holes.get(package[1], [])}).encode()
            if url == "https://www.python.org/api/v2/downloads/release/?is_published=true":
                return json.dumps([{"name": name, "is_published": True} for name in self.python]).encode()
            assert url == "https://github.com/jrsoftware/issrc/info/refs?service=git-upload-pack"
            refs = [f"{'a' * 40} refs/heads/main\n", *(f"{'b' * 40} refs/tags/{tag}\n" for tag in self.tags)]
            return ("001e# service=git-upload-pack\n0000" + "".join(f"{len(r) + 4:04x}{r}" for r in refs)
                    + "0000").encode()
    world = World()
    monkeypatch.setattr(tool, "ask", world.answer)
    return world


def test_all_is_well_only_when_every_part_was_asked_about(tool, world, capsys):
    assert tool.main() == 0
    pinned = set(re.findall(r"^([\w.-]+)==([\w.]+)", (ROOT / "requirements.txt").read_text(encoding="utf-8")
                            + (ROOT / "requirements-dev.txt").read_text(encoding="utf-8"), re.MULTILINE))
    assert len(pinned) > 20 and {PYPI.fullmatch(url).groups() for url in world.asked if "pypi.org" in url} == pinned
    assert len(world.asked) == len(pinned) + 2      # Python and Inno Setup, and nobody else
    assert capsys.readouterr().out == f"{len(pinned) + 2} parts looked at. To do: 0. Could not find out: 0.\n"


def test_a_known_hole_is_told_and_one_that_was_withdrawn_is_not(tool, world, capsys):
    world.holes["Flask"] = [{"id": "PYSEC-2030-1", "aliases": ["CVE-2030-11"], "fixed_in": ["9.9.9"],
                             "withdrawn": None}]
    world.holes["click"] = [{"id": "PYSEC-2030-2", "aliases": [], "fixed_in": ["9"],
                             "withdrawn": "2030-01-01T00:00:00Z"}]
    world.holes["pytest"] = [{"id": "PYSEC-2030-3", "aliases": [], "fixed_in": []}]
    assert tool.main() == 1
    flask, pytest_, total = capsys.readouterr().out.splitlines()
    assert re.fullmatch(r"TO DO: Flask [\d.]+: security hole PYSEC-2030-1, CVE-2030-11, fixed in 9\.9\.9", flask)
    assert re.fullmatch(r"TO DO: pytest [\d.]+: security hole PYSEC-2030-3, fixed in no version yet", pytest_)
    assert "To do: 2. Could not find out: 0." in total


def test_a_newer_patch_release_of_python_or_inno_setup_is_told(tool, world, capsys):
    world.python.extend(["Python 3.14.6", "Python 3.14.10"])
    world.tags.append("is-7_1_2")
    assert tool.main() == 1
    out = capsys.readouterr().out
    assert "TO DO: Python 3.14.5: 3.14.10 is out\n" in out      # by number, not by letter
    assert "TO DO: Inno Setup 7.1.1: 7.1.2 is out\n" in out and "To do: 2. Could not find out: 0." in out


@pytest.mark.parametrize("url, bad", [
    ("https://pypi.org/pypi/Flask/", OSError("no way\n::error::to there")),
    ("https://pypi.org/pypi/Flask/", b"<html>busy</html>"),
    ("https://pypi.org/pypi/Flask/", b'{"info": {}, "urls": []}'),              # says nothing about holes
    ("https://pypi.org/pypi/Flask/", b'{"vulnerabilities": null}'),
    ("https://pypi.org/pypi/Flask/", b'{"vulnerabilities": {}}'),
    ("https://www.python.org/", b"[]"),                                         # not even the one in use
    ("https://www.python.org/", b'[{"name": "Python 3.14.4"}]'),
    ("https://www.python.org/", b'{"detail": "moved"}'),
    ("https://github.com/", b""),
    ("https://github.com/", TimeoutError()),
])
def test_what_could_not_be_found_out_is_said_and_is_not_fine(tool, world, monkeypatch, capsys, url, bad):
    def ask(wanted):
        if wanted.startswith(url):
            if isinstance(bad, Exception):
                raise bad
            return bad
        return world.answer(wanted)
    monkeypatch.setattr(tool, "ask", ask)
    assert tool.main() == 1
    said, total = capsys.readouterr().out.splitlines()       # one line, whatever the other side wrote
    assert said.startswith("NOT KNOWN: ") and "could not find out" in said and "::" not in said
    assert "To do: 0. Could not find out: 1." in total


def test_a_pin_it_cannot_read_stops_it(tool, monkeypatch, tmp_path):
    for name, text in (("requirements.txt", "Flask>=3\n"), ("requirements-dev.txt", "")):
        (tmp_path / name).write_text(text, encoding="utf-8")
    monkeypatch.setattr(tool, "ROOT", tmp_path)
    with pytest.raises(SystemExit, match="not understood: Flask>=3"):
        tool.packages()


def test_only_the_address_goes_out(tool, monkeypatch):
    sent = []
    monkeypatch.setattr(tool.urllib.request, "urlopen", lambda *a, **k: sent.append((a, k)) or io.BytesIO(b"x"))
    assert tool.ask("https://pypi.org/pypi/a/1/json") == b"x"
    assert sent == [(("https://pypi.org/pypi/a/1/json",), {"timeout": 30})]


def test_it_runs_every_week_and_can_only_read():
    text = (ROOT / ".github" / "workflows" / "pins.yml").read_text(encoding="utf-8")
    assert re.search(r'^    - cron: "\d+ \d+ \* \* \d"$', text, re.MULTILINE)
    assert re.search(r"^permissions:\n  contents: read\n\n", text, re.MULTILINE) and text.count("permissions:") == 1
    assert "- run: python tools/check_pins.py\n" in text and "continue-on-error" not in text and "secrets" not in text


def test_every_action_is_fixed_by_its_commit():
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        for used in re.findall(r"uses: (.+)", path.read_text(encoding="utf-8")):
            assert re.fullmatch(r"\./\S+|[\w-]+/[\w-]+@[0-9a-f]{40}  # v[\d.]+", used), used
