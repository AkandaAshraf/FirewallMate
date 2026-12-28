"""Rewrite requirements.txt and requirements-dev.txt so every pinned package
carries the SHA-256 of each wheel published for that version.

    python tools/pin_hashes.py            # rewrites both files in place

setup.ps1 installs with --require-hashes, so pip refuses any file whose
content differs from what was published when this was run, whatever index or
cache it came from. Run this after changing a version, and review the diff.
Only wheels are listed; setup never builds from source. A version without a
wheel for every Python in PYTHONS is refused: setup would accept that Python
and then fail to install. The development tools only have to install where the
tests run, so that check is left out for them.
"""
from __future__ import annotations

import json
import re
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


def main() -> None:
    use_windows_certificates()
    for name, everywhere in (("requirements.txt", True), ("requirements-dev.txt", False)):
        target = ROOT / name
        text = rewrite(target.read_text(encoding="utf-8"), lambda n, v, e=everywhere: wheel_hashes(n, v, e))
        target.write_text(text, encoding="utf-8", newline="\n")
        print(f"rewrote {target}")


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    main()
