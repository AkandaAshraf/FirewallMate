"""Ask whether a part that is fixed to one version has had a security fix since.

    python tools/check_pins.py

Fixed versions mean that no fix arrives by itself. This looks at every package
in requirements.txt and requirements-dev.txt (PyPI lists the known holes of
each version), and at the Python and the Inno Setup that the installer is made
with (is there a newer patch release, such as 3.14.12 after 3.14.11? A new 3.15
is not told). It changes nothing. .github/workflows/pins.yml runs it once a week.

It ends with 1 when there is something to do, and also when it could not find
out: no answer is not good news. It sends nothing but the names and versions
in those files, which are public. It does not look at the actions that the
workflows use.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_installer
import pin_hashes

ROOT = pin_hashes.ROOT
PYTHON_RELEASES = "https://www.python.org/api/v2/downloads/release/?is_published=true"
# What git itself asks for to list the tags. GitHub's API would do too, but it
# refuses callers without a key when others on the same machine asked a lot.
INNO_TAGS = "https://github.com/jrsoftware/issrc/info/refs?service=git-upload-pack"
Version = tuple[int, ...]


def ask(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as reply:      # noqa: S310 - only the https addresses in this file
        return reply.read()


def plain(text: object) -> str:
    """Words from outside, so that they stay on one line and are only words."""
    return re.sub(r"[^\w .,()+-]+", " ", str(text), flags=re.ASCII).strip()[:150]


def packages() -> list[tuple[str, str]]:
    pins = set()
    for name in ("requirements.txt", "requirements-dev.txt"):
        for line in (ROOT / name).read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#") and not line.lstrip().startswith("--hash="):
                pin = pin_hashes.PIN.match(line.strip())
                if not pin:
                    raise SystemExit(f"{name}: not understood: {line}")
                pins.add((pin[1], pin[2]))
    return sorted(pins, key=lambda pin: (pin[0].lower(), pin[1]))


def holes(name: str, version: str) -> str:
    """What is wrong with this version of a package, or nothing."""
    known = json.loads(ask(f"https://pypi.org/pypi/{name}/{version}/json"))["vulnerabilities"]
    if not isinstance(known, list):
        raise ValueError("no list of known holes in the answer")
    said = []
    for hole in known:
        if not hole.get("withdrawn"):
            names = ", ".join(map(str, [hole["id"], *(hole.get("aliases") or [])]))
            fixed = ", ".join(map(str, hole.get("fixed_in") or [])) or "no version yet"
            said.append(f"security hole {plain(names)}, fixed in {plain(fixed)}")
    return "; ".join(said)


def newer(version: str, released: set[Version]) -> str:
    """The newest patch release after this version, or nothing."""
    mine = tuple(map(int, version.split(".")))
    if mine not in released:        # then the answer is not the list it is taken for
        raise ValueError(f"{version} itself is not in the list of releases")
    newest = max(v for v in released if v[:2] == mine[:2])
    return "" if newest == mine else f"{'.'.join(map(str, newest))} is out"


def newer_python(version: str) -> str:
    names = [str(release["name"]) for release in json.loads(ask(PYTHON_RELEASES))]
    found = [re.fullmatch(r"Python (\d+)\.(\d+)\.(\d+)", name) for name in names]       # not 3.15.0rc1
    return newer(version, {tuple(map(int, f.groups())) for f in found if f})


def newer_inno(version: str) -> str:
    found = re.findall(rb" refs/tags/is-(\d+)_(\d+)_(\d+)\n", ask(INNO_TAGS))           # not is-7_2_0-beta
    return newer(version, {tuple(map(int, f)) for f in found})


def parts() -> list[tuple[str, str, Callable[[], str]]]:
    inno = re.search(r"/innosetup-(\d+\.\d+\.\d+)", build_installer.INNO_URL)
    if not inno:
        raise SystemExit("tools/build_installer.py: no version in INNO_URL")
    return [("Python", build_installer.PYTHON, lambda: newer_python(build_installer.PYTHON)),
            ("Inno Setup", inno[1], lambda: newer_inno(inno[1])),
            *((name, version, lambda n=name, v=version: holes(n, v)) for name, version in packages())]


def main() -> int:
    pin_hashes.use_windows_certificates()
    looked = parts()
    to_do = unknown = 0
    for name, version, look in looked:
        try:
            wrong = look()
        except Exception as exc:        # whatever it was: this part was not checked
            unknown += 1
            print(f"NOT KNOWN: {name} {version}: could not find out ({type(exc).__name__}: {plain(exc)})")
            continue
        if wrong:
            to_do += 1
            print(f"TO DO: {name} {version}: {wrong}")
    print(f"{len(looked)} parts looked at. To do: {to_do}. Could not find out: {unknown}.")
    return 1 if to_do or unknown else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    raise SystemExit(main())
