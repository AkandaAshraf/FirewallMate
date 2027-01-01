"""Switch on, for this checkout, what looks before a commit and a push and tests each commit.

  python tools/hooks.py

It copies the files of .githooks into the git folder, where git looks for them by itself, and all worktrees share
them. git could also be told to take them out of .githooks, but then whatever branch you switch to brings its own,
and git runs those at once. So run this again when .githooks has changed and you know the change; a push tells you.

What the hooks start (check_private.py, local_ci.py and the tests) is still that of the branch you are on, whenever
you commit, merge, pull or push there. To switch them off, delete the copies: this prints where they are.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OURS = ROOT / ".githooks"
MARK = b"tools/hooks.py"        # in each of them: so a hook of your own is not taken for one of ours


def git(*args: str) -> str:
    done = subprocess.run(["git", *args], cwd=ROOT, capture_output=True,  # noqa: S607
                          encoding="utf-8", errors="replace", check=False)
    return done.stdout.strip() if done.returncode == 0 else ""


def folder(*which: str) -> Path:
    return (ROOT / git("rev-parse", *which)).resolve()


def main() -> int:
    if not git("rev-parse", "--git-common-dir"):
        print("this is no git checkout, or there is no git", file=sys.stderr)
        return 1
    to = folder("--git-common-dir") / "hooks"
    ours = sorted(path for path in OURS.iterdir() if path.is_file())
    other = [to / path.name for path in ours if (to / path.name).is_file()
             and MARK not in (to / path.name).read_bytes()]
    if other:
        print(f"nothing was switched on: there is a hook of your own in {', '.join(map(str, other))}", file=sys.stderr)
        return 1
    said = git("config", "--local", "--get", "core.hooksPath")
    if said and (ROOT / said).resolve() == OURS:
        git("config", "--local", "--unset-all", "core.hooksPath")
    if folder("--git-path", "hooks") != to:
        print("nothing was switched on: git is told to take its hooks from somewhere else. See where with\n"
              "  git config --show-origin core.hooksPath", file=sys.stderr)
        return 1
    to.mkdir(exist_ok=True)
    for path in ours:
        (to / path.name).write_bytes(path.read_bytes())
        (to / path.name).chmod(0o755)
    print(f"switched on: {', '.join(path.name for path in ours)} in {to}")
    return 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    sys.exit(main())
