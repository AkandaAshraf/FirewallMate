"""Refuse to publish keys, private files or this PC's own details.

This repository is public. What is pushed once is copied within minutes, and
removing the commit afterwards does not bring it back: a key that got out has
to be revoked. So this looks before a commit and before a push (.githooks/),
and again in CI.

  python tools/check_private.py             # the files as they are now
  python tools/check_private.py --staged    # what the next commit would add
  python tools/check_private.py --history   # every file version and message in every commit
  python tools/check_private.py --push      # what a push would send (reads git's list from stdin)

Turn the hooks on once per checkout:  python tools/hooks.py

It prints where something was found and what kind of thing it is, never the
thing itself. On your own PC it also looks for the computer's name, your user
folder, the PC's addresses, and any words you list, one to a line, in
%APPDATA%\\FirewallMate\\private-words.txt.
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import re
import socket
import subprocess
import sys
from collections.abc import Iterable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SHAPES: dict[str, re.Pattern[str]] = {
    "an Anthropic key": re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    "an OpenAI-style key": re.compile(r"\bsk-(?!ant-)[A-Za-z0-9_-]{32,}"),
    "a Google key": re.compile(r"\bAIza[A-Za-z0-9_-]{35}"),
    "a GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"),
    "an AWS key": re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    "a private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/=]{40,}"),
    # What tools/sign_patterns.py makes: the key file by what it says of itself, whatever it is called, and the letters
    # of a passphrase or of the reserve key, with the dashes as they are made, or typed without them. Among them is a
    # letter that no hexadecimal number has, and without dashes also a digit, or six short words would be taken for it.
    "the file with the key for the detection patterns": re.compile(
        r"""["']what["']\s*:\s*["']firewallmate-patterns-key"""),
    "the letters of a passphrase or of the reserve key": re.compile(
        r"(?<![0-9a-z])(?=.{0,28}[ghjkmnp-tv-z])(?:[0-9a-hjkmnp-tv-z]{4}(?:-[0-9a-hjkmnp-tv-z]{4}){5}"
        r"|(?=.{0,28}[0-9])[0-9a-hjkmnp-tv-z]{4}(?: [0-9a-hjkmnp-tv-z]{4}){5})(?![0-9a-z])", re.I),
}
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
# Addresses that name nobody: reserved example domains and no-reply senders. And what the
# installer's script calls a function of Windows: Name@library.dll. No mail goes to a .dll.
OPEN_MAIL = re.compile(r"(?:.*\.)?(?:example(?:\.(?:com|org|net))?|test|invalid|noreply\.github\.com|dll)", re.I)
NO_REPLY = {"noreply@anthropic.com", "noreply@github.com", "git@github.com"}

# State the program writes at run time. It describes a real machine.
FILES = re.compile(r"""(?:^|/)(?:data/.*|\.env(?:\..*)?|.*\.(?:key|pem|pfx|jsonl)(?:\..*)?
    |(?:allowlist|trusted_sources|own_addresses|firewall-off|baseline|respond(?:-asked)?|flows(?:-asked)?|settings|lists|trial|harden-log|advisor(?:-tests|-used)?|claude-spend)\.json(?:\..*)?
    |claude-key\..*|private-words\.txt)$""", re.I | re.X)


def git(*args: str, feed: bytes | None = None) -> bytes:
    return subprocess.run(["git", *args], cwd=ROOT, input=feed, capture_output=True, check=True).stdout  # noqa: S607


def own_details() -> dict[str, list[str]]:
    """What would give away the PC this runs on. Nothing on a CI machine."""
    if os.environ.get("CI"):
        return {}
    host, user = socket.gethostname(), os.environ.get("USERNAME") or os.environ.get("USER") or ""
    found = {"this computer's name": [host] if len(host) > 4 else [],
             "your user folder": [f"{s}users{s}{user}" for s in ("\\", "/", "\\\\")] if user else []}
    addresses = set()
    try:
        addresses = {str(info[4][0]).split("%")[0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        pass
    found["one of this PC's addresses"] = [
        a for a in addresses if not (ipaddress.ip_address(a).is_loopback or ipaddress.ip_address(a).is_unspecified)]
    roaming = Path(os.environ.get("APPDATA") or Path.home())
    words = roaming / "FirewallMate" / "private-words.txt"
    if not words.exists():      # the program's name up to 1.6.0
        words = roaming / "ZeroTierSentinel" / "private-words.txt"
    try:
        found["one of your private words"] = [w.strip() for w in words.read_text(encoding="utf-8-sig").splitlines()
                                              if len(w.strip()) > 2]
    except FileNotFoundError:
        pass
    return found


def problems_in(name: str, data: bytes, own: dict[str, list[str]]) -> Iterator[str]:
    """Where and what, never the text itself."""
    # UTF-16 (what PowerShell writes) would hide everything from a UTF-8 look
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
    hits = [(m.start(), kind) for kind, shape in SHAPES.items() for m in shape.finditer(text)]
    hits += [(m.start(), "an email address") for m in EMAIL.finditer(text)
             if not OPEN_MAIL.fullmatch(m[1]) and m[0].lower() not in NO_REPLY]
    for kind, values in own.items():
        for value in values:
            # whole names and addresses only: 10.0.0.1 is not in 10.0.0.12
            edge = ("", "") if value[0] in "\\/" else (r"(?<![\w.])", r"(?!\w|\.\d)")
            hits += [(m.start(), kind) for m in re.finditer(edge[0] + re.escape(value) + edge[1], text, re.I)]
    for line, kind in sorted({(text.count("\n", 0, start) + 1, kind) for start, kind in hits}):
        yield f"{name}:{line}: {kind}"


def name_problems(name: str) -> Iterator[str]:
    if FILES.search(name):
        yield f"{name}: a private file, which belongs outside the repository"


def _names(raw: bytes) -> list[str]:
    return [n for n in raw.decode("utf-8", "replace").split("\0") if n]


def now() -> Iterator[tuple[str, bytes]]:
    """Tracked files, and new ones git would offer to add."""
    for name in _names(git("ls-files", "-z", "--cached", "--others", "--exclude-standard")):
        if (ROOT / name).is_file():
            yield name, (ROOT / name).read_bytes()


def staged() -> Iterator[tuple[str, bytes]]:
    for name in _names(git("diff", "--cached", "--name-only", "--diff-filter=d", "-z")):
        yield name, git("show", f":{name}")


def commits(*which: str) -> Iterator[tuple[str, bytes]]:
    """Every version of every file those commits bring, and their messages."""
    names: dict[str, str] = {}
    for line in git("rev-list", "--objects", *which).decode("utf-8", "replace").splitlines():
        sha, _, name = line.partition(" ")
        names.setdefault(sha, name)
    # One git process for all of them: "<sha> <type> <size>", the content, a line end
    raw, at = git("cat-file", "--batch", feed="".join(f"{sha}\n" for sha in names).encode()), 0
    for sha, name in names.items():
        end = raw.index(b"\n", at)
        kind, size = raw[at:end].split()[1:3]
        content, at = raw[end + 1:end + 1 + int(size)], end + 2 + int(size)
        if kind != b"tree":                     # a file, a commit or a tag, with its authors and message
            yield (name if kind == b"blob" else f"{kind.decode()} {sha[:10]}"), content


def pushed(lines: Iterable[str], remote: str) -> Iterator[tuple[str, bytes]]:
    """git gives a pre-push hook one line per branch: name, commit, name there, commit there.

    Only what `remote` itself already has is left out. Another remote may be a
    private one, and what is there was not published. An address in place of a
    name matches none, so then everything is looked at.
    """
    known = ["--not", f"--remotes={remote}"] if re.fullmatch(r"[A-Za-z0-9._-]+", remote) else []
    for line in lines:
        parts = line.split()
        if len(parts) == 4 and set(parts[1]) != {"0"}:
            yield from commits(parts[1], *known)


def check(items: Iterable[tuple[str, bytes]], own: dict[str, list[str]]) -> tuple[int, list[str]]:
    count, found = 0, []
    for name, data in items:
        count += 1
        found += [*name_problems(name), *problems_in(name, data, own)]
    return count, found


def main() -> int:
    ap = argparse.ArgumentParser(description="Refuse to publish keys, private files or this PC's own details")
    which = ap.add_mutually_exclusive_group()
    for flag in ("--staged", "--history"):
        which.add_argument(flag, action="store_true")
    which.add_argument("--push", nargs="?", const="", metavar="REMOTE")
    args = ap.parse_args()
    items = (staged() if args.staged else commits("--all") if args.history
             else pushed(sys.stdin, args.push) if args.push is not None else now())
    count, found = check(items, own_details())
    for line in found:
        print(line)
    if found:
        print(f"\n{len(found)} thing(s) that must not be published. If a key was ever pushed or committed,"
              "\nrevoke it now: taking the commit away is not enough.")
        return 1
    print(f"nothing private found in {count} file(s) and message(s)")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    sys.exit(main())
