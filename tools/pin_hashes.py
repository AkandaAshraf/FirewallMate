"""Rewrite requirements.txt and requirements-dev.txt so every pinned package
carries the SHA-256 of each wheel published for that version.

    python tools/pin_hashes.py            # rewrites both files in place

setup.ps1 installs with --require-hashes, so pip refuses any file whose
content differs from what was published when this was run, whatever index or
cache it came from. Run this after changing a version, and review the diff.
PyPI lets the owner of a package add a file to a version that is long out. So
if a version is the one of the last commit and its files are not, that is said,
and the result is 1: find out why there is a new file before you commit it.
Only wheels are listed; setup never builds from source. A version without a
wheel for every Python in PYTHONS is refused: setup would accept that Python
and then fail to install. The development tools only have to install where the
tests run, so that check is left out for them.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The Pythons setup.ps1 can be given, on every kind of Windows PC. Add a new
# one here when it comes out, then run this again.
PYTHONS = ("3.11", "3.12", "3.13", "3.14", "3.15")
PLATFORMS = ("win_amd64", "win32", "win_arm64")
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.!+-]+)(\s*;[^\\]*?)?\s*\\?$")


def missing_wheels(filenames: list[str]) -> list[str]:
    """The Python and Windows pairs that none of these wheels can be installed on."""
    missing = []
    for python in PYTHONS:
        tag = "cp" + python.replace(".", "")
        for platform in PLATFORMS:
            if not any(name.endswith(("-none-any.whl", f"-{tag}-{tag}-{platform}.whl")) for name in filenames):
                missing.append(f"Python {python} on {platform}")
    return missing


def wheel_hashes(name: str, version: str, everywhere: bool = True) -> list[str]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urllib.request.urlopen(url, timeout=60) as response:
        files = json.load(response)["urls"]
    wheels = [f for f in files if f["packagetype"] == "bdist_wheel"]
    hashes = sorted({f["digests"]["sha256"] for f in wheels})
    if not hashes:
        raise SystemExit(f"{name}=={version} has no wheels on PyPI; setup could not install it")
    if everywhere and (missing := missing_wheels([f["filename"] for f in wheels])):
        raise SystemExit(f"{name}=={version} has no wheel for {', '.join(missing)}; setup could not install it there")
    return hashes


def committed(name: str) -> str:
    """The file as it was committed last. The one in the folder may have a new version above the old hashes."""
    return subprocess.run(["git", "-c", "core.fsmonitor=false", "show", f"HEAD:{name}"], cwd=ROOT,  # noqa: S607
                          capture_output=True, encoding="utf-8", check=True).stdout


def pinned(text: str) -> dict[tuple[str, str], set[str]]:
    """The hashes that stand under each name and version."""
    found: dict[tuple[str, str], set[str]] = {}
    at: set[str] = set()
    for line in text.splitlines():
        if pin := PIN.match(line.strip()):
            at = found.setdefault((pin[1].lower(), pin[2]), set())
        at.update(re.findall(r"--hash=sha256:([0-9a-f]+)", line))
    return found


def other_files(before: str, after: str) -> list[str]:
    """The versions that were pinned before as well, and have other files now."""
    old, said = pinned(before), []
    for (name, version), hashes in pinned(after).items():
        had = old.get((name, version))
        if had and had != hashes:
            said.append(f"{name}=={version}: {len(hashes - had)} new, {len(had - hashes)} gone")
    return said


def rewrite(text: str, lookup=wheel_hashes) -> str:
    out: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("--hash="):
            continue    # replaced below
        pin = PIN.match(line.strip())
        if not pin:
            out.append(line)
            continue
        name, version, only_where = pin.groups()
        hashes = lookup(name, version)
        out.append(f"{name}=={version}{only_where or ''} \\")
        out.extend(f"    --hash=sha256:{digest}" + (" \\" if i < len(hashes) - 1 else "")
                   for i, digest in enumerate(hashes))
    return "\n".join(out) + "\n"


def use_windows_certificates() -> None:
    try:    # when pip's copy of truststore is there
        from pip._vendor import truststore
        truststore.inject_into_ssl()
    except Exception as exc:
        print(f"note: using Python's own certificates ({exc})", file=sys.stderr)


def main() -> int:
    use_windows_certificates()
    odd = []
    for name, everywhere in (("requirements.txt", True), ("requirements-dev.txt", False)):
        target = ROOT / name
        text = rewrite(target.read_text(encoding="utf-8"), lambda n, v, e=everywhere: wheel_hashes(n, v, e))
        target.write_text(text, encoding="utf-8", newline="\n")
        print(f"rewrote {target}")
        odd += [f"{name}: {row}" for row in other_files(committed(name), text)]
    if odd:
        print("\nLOOK AT THIS BEFORE YOU COMMIT: the version stayed the same, and PyPI has other files for it now.\n  "
              + "\n  ".join(odd))
    return bool(odd)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    sys.exit(main())
