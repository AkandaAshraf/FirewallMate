"""Scan the release files with ClamAV and write down what came of it.

    python tools/clamav_scan.py --packages dist --contents stage --out scan
    python tools/clamav_scan.py --files patterns/patterns.json ...

The second way is for the pattern database, which names tools that such scanners look for: it goes to people's PCs
without a release. Nothing is written then, only said.

For the build machines (Linux). `--packages` holds the .exe and .zip that will
be published, `--contents` the files the installer was made from, in case
ClamAV cannot look inside a packed installer. Anything but a clean, complete
scan ends in an error: a file that was found, skipped, too large or not read,
and also a scanner that does not notice the harmless EICAR test file.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

# ClamAV calls a file it gave up on, or could not decrypt, "OK" unless told otherwise. The limits are
# far above these files, and going over one is reported as a finding.
LIMITS = ["--alert-exceeds-max=yes", "--alert-encrypted=yes", "--max-filesize=1900M",
          "--max-scansize=1900M", "--max-files=200000",
          "--max-recursion=50", "--max-scantime=0", "--fail-if-cvd-older-than=3"]
# The test text every scanner knows, https://www.eicar.org - backwards here,
# so that no antivirus takes this source file for the test file.
EICAR = r"*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X"[::-1]
VERSION = re.compile(r"ClamAV ([\w.~+-]+)/(\d+)/(.+)")


class ScanError(Exception):
    pass


def clamscan(*args: str, feed: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(["clamscan", *args], input=feed, capture_output=True, encoding="utf-8",  # noqa: S607
                          errors="replace", check=False)


def version() -> tuple[str, str, str]:
    """(ClamAV version, database version, database date)."""
    match = VERSION.fullmatch(clamscan("--version").stdout.strip())
    if not match:
        raise ScanError("ClamAV does not say which database it uses")
    return match[1], match[2], " ".join(match[3].split())


def check_scanner() -> None:
    """A scanner that finds nothing at all must not pass for a clean result."""
    result = clamscan("--no-summary", "-", feed=EICAR)          # through a pipe, never as a file
    if result.returncode != 1 or "FOUND" not in result.stdout:
        raise ScanError("ClamAV did not notice the harmless test file, so its answer means nothing")


def scan(files: list[Path]) -> None:
    """Every one of these files was read to the end and nothing was found in it."""
    if not files:
        raise ScanError("there is nothing to scan")
    with tempfile.TemporaryDirectory() as folder:
        listed = Path(folder) / "files.txt"
        listed.write_text("".join(f"{path}\n" for path in files), encoding="utf-8", newline="\n")
        result = clamscan(*LIMITS, f"--file-list={listed}")
    print(result.stdout[-3000:], result.stderr[-3000:])
    said = set(result.stdout.splitlines())
    # an empty file has nothing to scan, and ClamAV says so instead of "OK"
    missed = [str(path) for path in files
              if f"{path}: OK" not in said and not (path.stat().st_size == 0 and f"{path}: Empty file" in said)]
    if missed:
        raise ScanError(f"not scanned with a clean result: {', '.join(missed[:10])}")
    if result.returncode != 0 or "Infected files: 0" not in said:
        raise ScanError(f"ClamAV ended with code {result.returncode}")


def report(packages: list[Path], contents: int, about: tuple[str, str, str]) -> str:
    """The published text. Its last line is the one for the release notes."""
    engine, database, date = about
    rows = [f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}" for path in packages]
    return "\n".join([
        "Files (SHA-256):", *rows, "",
        f"Also scanned: the {contents} files that the installer was made from.",
        f"ClamAV version: {engine}", f"Database version: {database}", f"Database date: {date}", "",
        f"ClamAV {engine} (database {database} of {date}) scanned the installer, the zip and the files that go into "
        "the installer. No threat was found. One scan cannot prove that a file is safe."]) + "\n"


def these_files(files: list[Path]) -> None:
    try:
        if gone := [path.name for path in files if not path.is_file() or not path.stat().st_size]:
            raise ScanError(f"missing or empty: {', '.join(gone)}")
        engine, database, date = version()
        check_scanner()
        scan(files)
    except ScanError as exc:
        raise SystemExit(f"scan failed: {exc}") from exc
    print(f"ClamAV {engine} (database {database} of {date}) scanned {', '.join(path.name for path in files)}. "
          "No threat was found. One scan cannot prove that a file is safe.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan the release files with ClamAV")
    parser.add_argument("--packages", type=Path)
    parser.add_argument("--contents", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--files", type=Path, nargs="+")
    args = parser.parse_args()
    release = (args.packages, args.contents, args.out)
    if args.files and release == (None, None, None):
        these_files([path.resolve() for path in args.files])
        return
    if args.files or None in release:
        parser.error("either --files, or --packages, --contents and --out")
    packages = sorted((p.resolve() for p in args.packages.iterdir() if p.suffix in (".exe", ".zip")),
                      key=lambda p: p.suffix)
    contents = sorted(p.resolve() for p in args.contents.rglob("*") if p.is_file())
    try:
        if [p.suffix for p in packages] != [".exe", ".zip"]:
            raise ScanError("expected one installer and one zip")
        if not contents:
            raise ScanError("the files of the installer are missing")
        about = version()
        check_scanner()
        scan(packages)
        scan(contents)
    except ScanError as exc:
        raise SystemExit(f"scan failed: {exc}") from exc
    text = report(packages, len(contents), about)
    args.out.mkdir(parents=True, exist_ok=True)
    name = packages[1].name.removesuffix(".zip")
    (args.out / f"{name}-clamav.txt").write_text(text, encoding="utf-8", newline="\n")
    print(text)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    main()
