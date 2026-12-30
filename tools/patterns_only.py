"""Does a push change the pattern database and nothing else? Then a short check is enough.

    python tools/patterns_only.py is BEFORE AFTER --repo OWNER/NAME     # says short=true or short=false, and why
    python tools/patterns_only.py check BEFORE AFTER                    # what is looked at then, apart from the tests

New patterns should reach people on the day they are signed, and every test there is takes most of
an hour. A push that changes nothing but the three files of the database (THREE) cannot break the program: it
is data, and the program checks it again on every PC. So such a push gets the short way: `check`, the tests in
SHORT_TESTS, and the scan for private data. GitHub asks this for every push (.github/workflows/tests.yml), and it asks
the tool as it was before the push. local_ci.py does not ask: on the PC every commit gets every test.

Whatever is not clear gets every test: a new branch, a merge, a commit that was put in the place of another one, a
file that was added, removed, renamed or got other rights, one single other file in any of the commits, or anything
that goes wrong while looking. So does a push onto a commit whose own tests did not pass, or did not end: a newer
push stops the tests of the one before, and the short way would hide that nobody tested it.

`check` wants of each commit: the signature of the key that this program listens to, a form it can read, a number
above the one before, dates that fit the commit, the same patterns in all three files, and in the commit's
message a record of where each new or changed pattern comes from (see docs/patterns.md, "The daily round").
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
SOURCE, SIGNED, SHIPPED = THREE = ("patterns/patterns.json", "patterns/patterns.signed", "ztmon/patterns.shipped")
SHORT_TESTS = ("tests/test_patterns_database.py", "tests/test_patterns.py", "tests/test_recall.py")
MOST = 10                       # commits in one push: more than that are no daily update
LEAP = 100                      # as in sign_patterns.py
DAY = 86400
OLD_DAYS = 7                    # from the signature to the commit
LEFT_DAYS = 14                  # that a database is still good for when it is published
LEAST_SOURCES = 2               # for a new or changed pattern, on different sites

_COMMIT = re.compile(r"[0-9a-f]{40}")
_CHANGE = re.compile(rb":100644 100644 [0-9a-f]{40} [0-9a-f]{40} M")
_HEAD = re.compile(r"(new|changed|out|back) ([a-z][a-z0-9-]{2,39}|to version [0-9]{1,10}): (\S.{9,})")
_LINK = re.compile(r"- (https://[a-z0-9.-]+(?:/\S*)?) \(read ([0-9]{4}-[0-9]{2}-[0-9]{2})\)")
_REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9._-]+")


class No(Exception):
    """This is not as it must be; the message says what."""


def git(*args: str, root: Path = ROOT) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}     # a hook gets some from git
    # and no watcher program that git may start for a folder, and that stays
    done = subprocess.run(["git", "-c", "core.fsmonitor=false", *args], cwd=root, env=env,      # noqa: S607
                          capture_output=True, check=False,
                          creationflags=0x08000000 if sys.platform == "win32" else 0)
    if done.returncode:
        raise No(f"git {args[0]} did not work: {done.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return done.stdout


# --------------------------------------------------------- is it the database alone?
def commits(before: str, after: str, root: Path = ROOT) -> list[tuple[str, str]]:
    """(the one before, the commit) for each commit of this push, the oldest first. They have to be one straight
    line that begins at `before`."""
    for name in (before, after):
        if not _COMMIT.fullmatch(name) or set(name) == {"0"}:
            raise No("there is no commit before it to compare with")
    found, at = [], after
    for line in git("rev-list", "--parents", f"--max-count={MOST + 1}", f"{before}..{after}",
                    root=root).decode("ascii").splitlines():
        commit, *parents = line.split()
        if commit != at or len(parents) != 1:
            raise No("its commits are not one straight line")
        at = parents[0]
        found.append((at, commit))
    if not found:
        raise No("it brings no commit")
    if len(found) > MOST:
        raise No(f"it brings more than {MOST} commits")
    if at != before:
        raise No("it does not go on from the commit before")
    return found[::-1]


def changed(parent: str, commit: str, root: Path = ROOT) -> set[str]:
    """The files that this commit changes, or No if one is not one of the three, or more than its content changes."""
    said = git("diff-tree", "-r", "-z", "--raw", "--no-renames", "--full-index", parent, commit, root=root).split(b"\0")
    names = set()
    for change, name in zip(said[:-1:2], said[1::2], strict=True):
        if name.decode("utf-8", "replace") not in THREE:
            raise No("it changes a file that is not one of the three of the pattern database")
        if not _CHANGE.fullmatch(change):
            raise No("a file of the pattern database was added, removed or got other rights")
        names.add(name.decode("ascii"))
    return names


def why_not(before: str, after: str, root: Path = ROOT) -> str:
    """Why this push needs every test, or '' if it changes the pattern database and nothing else."""
    try:
        for parent, commit in commits(before, after, root):
            if changed(parent, commit, root) not in ({SIGNED}, set(THREE)):
                raise No("it changes a part of the pattern database only, and that is neither a new database nor a "
                         "fresh date")
    except (No, OSError, ValueError) as exc:
        return str(exc) or type(exc).__name__
    return ""


def _asked(url: str) -> Any:
    """GitHub's answer. With the token of the run first, which has a larger allowance; what is public needs none."""
    last: Exception = No("GitHub was not asked")
    for token in dict.fromkeys((os.environ.get("GITHUB_TOKEN", ""), "")):
        ask = urllib.request.Request(url, headers={     # noqa: S310 - https, see passed()
            "User-Agent": "patterns-only", "Accept": "application/vnd.github+json",
            **({"Authorization": f"Bearer {token}"} if token else {})})
        try:
            with urllib.request.urlopen(ask, timeout=30) as answer:     # noqa: S310
                return json.loads(answer.read(4 * 1024 * 1024))
        except (OSError, ValueError) as exc:
            last = exc
    raise No(f"GitHub did not say whether the commit before it passed its tests ({last})")


def not_passed(commit: str, repo: str, ask: Callable[[str], Any] = _asked) -> str:
    """Why nobody can say that this commit passed its tests on GitHub, or '' if it did."""
    if not _REPO.fullmatch(repo) or not _COMMIT.fullmatch(commit):
        return "it is not clear where to ask for the tests of the commit before it"
    try:
        said = ask(f"https://api.github.com/repos/{repo}/actions/workflows/tests.yml/runs"
                   f"?head_sha={commit}&event=push&status=success&per_page=20")
        good = [run for run in said["workflow_runs"] if (run["head_sha"], run["event"], run["conclusion"]) ==
                (commit, "push", "success")]
    except No as exc:
        return str(exc)
    except (KeyError, TypeError):
        return "GitHub's answer about the tests of the commit before it cannot be read"
    return "" if good else "the tests of the commit before it did not pass, or did not end"


# ------------------------------------------------------------------ the record
def site(url: str) -> str:
    """Two pages of GitHub from two projects are two sites; two pages of one advisory are one."""
    parts = urlsplit(url)
    if parts.netloc in ("github.com", "raw.githubusercontent.com"):
        return "/".join(["github", *parts.path.split("/")[1:3]]).casefold()
    return parts.netloc.removeprefix("www.").casefold()


class Record(NamedTuple):
    """What the message of a commit says about its patterns."""
    sources: dict[str, set[str]]        # id of a new or changed pattern -> the sites that were read
    out: set[str]
    back: int                           # the version whose patterns these are again, or 0


def record(message: str) -> Record:
    found, at = Record({}, set(), 0), ""
    for line in message.splitlines():
        head, link = _HEAD.fullmatch(line), _LINK.fullmatch(line)
        if head:
            what, name, _ = head.groups()
            at = ""
            if (what == "back") != name.startswith("to version "):
                continue
            if what == "back":
                found = found._replace(back=int(name.rsplit(" ", 1)[1]))
            elif what == "out":
                found.out.add(name)
            else:
                found.sources.setdefault(name, set())
                at = name
        elif link and at:
            found.sources[at].add(site(link[1]))
        elif line.strip():
            at = ""
    return found


# ------------------------------------------------------------ what is looked at
def _one(parent: str, commit: str, root: Path) -> str:
    """Look at one commit. Returns what it is in a few words, or raises No."""
    sys.path[:0] = [p for p in (str(ROOT), str(ROOT / "tools")) if p not in sys.path]
    import sign_patterns

    from ztmon import patterns

    def held(name: str, at: str = commit) -> bytes:
        return git("cat-file", "blob", f"{at}:{name}", root=root)

    def opened(data: bytes) -> tuple[patterns.Database, dict]:
        try:
            database = patterns.opened(data, patterns.usable_keys(patterns.KEYS), patterns.KEYS_EPOCH)
            return database, patterns.plain.loads(data.partition(b"\n\n")[2].decode("ascii"))
        except patterns.PatternError as exc:
            raise No(f"no PC would take {SIGNED}: {exc}") from None

    names = changed(parent, commit, root)
    (new, now), (old, before) = opened(held(SIGNED)), opened(held(SIGNED, parent))
    if new.epoch != old.epoch or new.needs != old.needs:
        raise No("the key was replaced, or it needs another version of FirewallMate: that is not for the short way")
    if not old.version < new.version <= old.version + LEAP:
        raise No(f"version {new.version} does not follow version {old.version}")
    when = int(git("show", "-s", "--format=%ct", commit, root=root))
    if not -DAY <= when - new.made <= OLD_DAYS * DAY:
        raise No(f"it was made on {new.made_on}, and that does not fit the day of the commit")
    if new.expires - when < LEFT_DAYS * DAY:
        raise No(f"it is good until {new.expires_on} only")

    same = sign_patterns.content
    if names == {SIGNED}:
        if same(now) != same(before):
            raise No(f"the patterns in {SIGNED} changed, and the two other files did not")
    elif not held(SIGNED).partition(b"\n\n")[2] == held(SOURCE) == held(SHIPPED):
        raise No("the three files do not hold the same database")
    for name in (SOURCE, SHIPPED):
        if same(patterns.plain.loads(held(name).decode("ascii"))) != same(now):
            raise No(f"{name} does not hold the patterns that were signed")

    was, are = ({e.id: e for e in database.entries} for database in (old, new))
    said = record(git("show", "-s", "--format=%B", commit, root=root).decode("utf-8", "replace"))
    if said.back:
        if same(now) != same(_version(said.back, parent, root)):
            raise No(f"the message says that these are the patterns of version {said.back}, and they are not")
        return f"version {new.version}, the patterns of version {said.back} again"
    fresh = [i for i in are if are[i] != was.get(i)]
    for ident in fresh:
        if len(said.sources.get(ident, ())) < LEAST_SOURCES:
            raise No(f"the message does not name {LEAST_SOURCES} sites from which {ident} comes, with the day on which "
                     "they were read")
    gone = was.keys() - are.keys()
    if gone - said.out:
        raise No(f"the message does not say why {min(gone - said.out)} was taken out")
    if wrong := (said.sources.keys() - set(fresh)) | (said.out - gone):
        raise No(f"the message speaks of {min(wrong)}, and that did not change")
    return (f"version {new.version}, {len(fresh)} new or changed, {len(gone)} taken out" if fresh or gone
            else f"version {new.version}, a fresh date for the same patterns")


def _version(number: int, commit: str, root: Path) -> dict:
    """The database with this number, from the history before this commit. It has to carry our signature."""
    from ztmon import patterns
    for at in git("rev-list", commit, "--", SIGNED, root=root).decode("ascii").split():
        try:
            data = git("cat-file", "blob", f"{at}:{SIGNED}", root=root)
            payload = patterns.signed_by(data, patterns.usable_keys(patterns.KEYS))[0]
            if patterns.read(payload).version == number:
                return patterns.plain.loads(payload.decode("ascii"))
        except (No, patterns.PatternError):         # not there, or from before the key was replaced
            continue
    raise No(f"there is no version {number} with our signature in the history")


def check(before: str, after: str, root: Path = ROOT) -> list[str]:
    """Look at each commit of the push. Returns a line for each, or raises No."""
    if why := why_not(before, after, root):
        raise No(f"the short way is not for this push: {why}")
    return [f"{commit[:10]}: {_one(parent, commit, root)}" for parent, commit in commits(before, after, root)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Does a push change the pattern database and nothing else?")
    ap.add_argument("what", choices=("is", "check"))
    ap.add_argument("before", help="the commit that was there")
    ap.add_argument("after", help="the commit that is there now")
    ap.add_argument("--repo", default="", help="owner/name on GitHub, to ask whether BEFORE passed its tests")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    if args.what == "is":
        why = why_not(args.before, args.after) or not_passed(args.before, args.repo)
        print(f"Every test: {why}." if why else "The short way: it changes the pattern database and nothing else, and "
              "the commit before it passed its tests.")
        line = f"short={'false' if why else 'true'}"
        print(line)
        if os.environ.get("GITHUB_OUTPUT"):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
                out.write(line + "\n")
        return 0
    try:
        print("\n".join(check(args.before, args.after)))
    except No as exc:
        print(f"No: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
