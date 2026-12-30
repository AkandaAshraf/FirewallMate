"""The release's ClamAV scan: only a complete, clean scan counts. ClamAV itself is made up here."""
import hashlib
import importlib.util
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ABOUT = "ClamAV 1.4.3/27860/Wed Dec 23 08:26:12 2026\n"


@pytest.fixture
def tool():
    spec = importlib.util.spec_from_file_location("clamav_scan", ROOT / "tools" / "clamav_scan.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Clam:
    """A scanner that answers as ClamAV does. `odd`: what it says of a file by name, instead of OK."""

    def __init__(self):
        self.about, self.notices, self.odd, self.code, self.calls = ABOUT, True, {}, 0, []

    def __call__(self, *args, feed=""):
        self.calls.append(args)
        code, out = 0, ""
        if args == ("--version",):
            out = self.about
        elif args[0] == "--no-summary":
            assert feed.startswith("X5O!") and feed.endswith("H+H*") and len(feed) == 68
            code, out = (1, "stdin: Eicar-Test-Signature FOUND\n") if self.notices else (0, "stdin: OK\n")
        else:
            files = Path(args[-1].split("=", 1)[1]).read_text(encoding="utf-8").splitlines()
            for name in files:
                size = Path(name).stat().st_size
                said = self.odd.get(Path(name).name, "OK" if size else "Empty file")
                out += f"{name}: {said}\n" if said else ""
            code, out = self.code, out + "\n----------- SCAN SUMMARY -----------\nInfected files: 0\n"
        return subprocess.CompletedProcess(args, code, out, "")


@pytest.fixture
def bench(tool, monkeypatch, tmp_path):
    clam = Clam()
    monkeypatch.setattr(tool, "clamscan", clam)
    for name in ("FirewallMate-Setup-9.9.9.exe", "FirewallMate-9.9.9.zip"):
        (tmp_path / "dist").mkdir(exist_ok=True)
        (tmp_path / "dist" / name).write_bytes(name.encode())
        (tmp_path / "dist" / f"{name}.sha256").write_text("x", encoding="ascii")
    (tmp_path / "stage" / "ztmon").mkdir(parents=True)
    (tmp_path / "stage" / "app.py").write_text("x", encoding="ascii")
    (tmp_path / "stage" / "ztmon" / "empty.py").write_bytes(b"")

    def run():
        monkeypatch.setattr("sys.argv", ["x", "--packages", str(tmp_path / "dist"), "--contents",
                                         str(tmp_path / "stage"), "--out", str(tmp_path / "scan")])
        tool.main()
        return (tmp_path / "scan" / "FirewallMate-9.9.9-clamav.txt").read_text(encoding="utf-8")
    return clam, run, tmp_path


def test_a_clean_scan_is_written_down_with_what_it_rests_on(bench):
    clam, run, folder = bench
    text = run()
    for path in (folder / "dist").glob("*[ep]"):
        assert f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" in text
    assert "ClamAV version: 1.4.3\nDatabase version: 27860\nDatabase date: Wed Dec 23 08:26:12 2026\n" in text
    assert "the 2 files that the installer was made from" in text
    last = text.splitlines()[-1]
    assert last.endswith("No threat was found. One scan cannot prove that a file is safe.")
    assert not re.search(r"certif|verif|virus[- ]free|approved", text, re.I)
    scans = [call for call in clam.calls if any(a.startswith("--file-list=") for a in call)]
    assert len(scans) == 2 and all(
        {"--alert-exceeds-max=yes", "--alert-encrypted=yes"} <= set(call) for call in scans)


@pytest.mark.parametrize("name", ["FirewallMate-Setup-9.9.9.exe", "FirewallMate-9.9.9.zip", "app.py"])
@pytest.mark.parametrize("said", ["Heuristics.Limits.Exceeded.MaxFileSize FOUND", "Win.Test FOUND", "Empty file",
                                  "Access denied", "Excluded", ""])
def test_a_file_found_skipped_or_too_large_stops_the_release(bench, name, said):
    clam, run, folder = bench
    clam.odd[name] = said
    with pytest.raises(SystemExit, match="not scanned with a clean result"):
        run()
    assert not (folder / "scan").exists()


def test_a_scanner_that_fails_or_knows_nothing_stops_the_release(bench):
    clam, run, _ = bench
    clam.code = 2                                       # also what an old database gives
    with pytest.raises(SystemExit, match="ended with code 2"):
        run()
    clam.code, clam.notices = 0, False
    with pytest.raises(SystemExit, match="did not notice the harmless test file"):
        run()
    clam.notices, clam.about = True, "ClamAV 1.4.3\n"   # no database at all
    with pytest.raises(SystemExit, match="which database"):
        run()


def test_missing_files_stop_the_release(bench, tool):
    _, run, folder = bench
    with pytest.raises(tool.ScanError, match="nothing to scan"):
        tool.scan([])
    (folder / "dist" / "FirewallMate-9.9.9.zip").unlink()
    with pytest.raises(SystemExit, match="one installer and one zip"):
        run()


@pytest.fixture
def lists(bench, tool, monkeypatch):
    clam, _, folder = bench
    files = [folder / "patterns.json", folder / "patterns.signed"]
    for path in files:
        path.write_text("some patterns", encoding="ascii")

    def run(*more):
        monkeypatch.setattr("sys.argv", ["x", "--files", *map(str, files), *more])
        tool.main()
    return clam, run, files


def test_the_pattern_database_is_scanned_by_itself(lists, capsys):
    clam, run, files = lists
    run()
    said = capsys.readouterr().out
    assert "scanned patterns.json, patterns.signed. No threat was found. One scan cannot prove" in said
    [scan] = [call for call in clam.calls if any(a.startswith("--file-list=") for a in call)]
    assert {"--alert-exceeds-max=yes", "--fail-if-cvd-older-than=3"} <= set(scan)
    assert ("--no-summary", "-") in clam.calls                      # the scanner itself was tried first
    assert not (files[0].parent / "scan").exists()


@pytest.mark.parametrize("name", ["patterns.json", "patterns.signed"])
@pytest.mark.parametrize("said", ["Win.Test FOUND", "Heuristics.Limits.Exceeded.MaxFileSize FOUND", "Excluded", ""])
def test_a_pattern_file_that_is_found_or_skipped_is_red(lists, capsys, name, said):
    clam, run, _ = lists
    clam.odd[name] = said
    with pytest.raises(SystemExit, match="not scanned with a clean result"):
        run()
    assert "No threat was found" not in capsys.readouterr().out


def test_a_pattern_file_that_is_missing_or_empty_and_an_old_database_are_red(lists):
    clam, run, files = lists
    clam.code = 2
    with pytest.raises(SystemExit, match="ended with code 2"):
        run()
    clam.code, clam.notices = 0, False
    with pytest.raises(SystemExit, match="did not notice the harmless test file"):
        run()
    clam.notices = True
    files[1].write_bytes(b"")
    with pytest.raises(SystemExit, match=r"missing or empty: patterns\.signed"):
        run()
    files[1].unlink()
    with pytest.raises(SystemExit, match=r"missing or empty: patterns\.signed"):
        run()


def test_half_an_order_is_refused(lists, tool, monkeypatch, capsys):
    _, run, _ = lists
    with pytest.raises(SystemExit):
        run("--out", "scan")
    for args in ([], ["--packages", "dist", "--contents", "stage"], ["--out", "scan"]):
        monkeypatch.setattr("sys.argv", ["x", *args])
        with pytest.raises(SystemExit):
            tool.main()
    assert "either --files, or --packages" in capsys.readouterr().err


def test_nothing_is_published_without_the_scan():
    tests = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    job = tests[tests.index("\n  antivirus-scan:"):tests.index("\n  portable:")]
    assert "needs: build-installer" in job and "freshclam" in job and "tools/clamav_scan.py" in job
    assert "contents: read" in job and "write" not in job and "secrets" not in job and "continue-on-error" not in job
    package = release[release.index("\n  package:"):]
    assert "needs: tests" in package and "-clamav.txt" in package
