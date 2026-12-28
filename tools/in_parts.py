"""Run the tests in parts, each on a computer of its own, and prove afterwards that together they were everything.

  python tools/in_parts.py run 1 2 OUT          # part 1 of 2; what came out goes to the folder OUT
  python tools/in_parts.py together 2 FOLDER    # FOLDER holds the OUT of each part, all of one Windows and Python

GitHub's workflow does that (.github/workflows/tests.yml), because one after the other they take three quarters
of an hour. Which file goes to which part follows from the files alone, so that every computer divides them in the
same way. `together` is green only if each part is there and green, each test file is in one of the reports, and
the coverage of all of them reaches the limit.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import local_ci

ROOT = Path(__file__).resolve().parent.parent
# Seconds on one PC, only to make the parts about equally long. A file that is not named takes a few.
SLOW = {"tests/test_page_buttons.py": 360, "tests/test_integration.py": 340, "tests/test_page_faults.py": 275,
        "tests/test_local_ci.py": 275, "tests/test_integration_update.py": 225, "tests/test_page_clicks.py": 215,
        "tests/test_integration_actions.py": 165, "tests/test_fwcheck_windows.py": 125,
        "tests/test_blocks_and_switches.py": 115, "tests/test_page_signin.py": 90,
        "tests/test_install_hardening.py": 90, "tests/test_powershell.py": 80, "tests/test_page_lists.py": 65,
        "tests/test_tunnels.py": 60, "tests/test_handshake_scripts.py": 50, "tests/test_limits_kept.py": 40,
        "tests/test_claude_api.py": 40, "tests/test_collector_keys.py": 40}
OTHERS = 7


def test_files() -> list[str]:
    return local_ci.test_files([path.relative_to(ROOT).as_posix() for path in (ROOT / "tests").rglob("*.py")])


def split(files: list[str], of: int) -> list[list[str]]:
    """The slowest first, each to the part that has the least to do so far."""
    parts: list[list[str]] = [[] for _ in range(of)]
    seconds = [0] * of
    for file in sorted(files, key=lambda f: (-SLOW.get(f, OTHERS), f)):
        least = seconds.index(min(seconds))
        parts[least].append(file)
        seconds[least] += SLOW.get(file, OTHERS)
    return [sorted(part) for part in parts]


def run(part: int, of: int, out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    files = split(test_files(), of)[part - 1]
    print(f"part {part} of {of}: {len(files)} of the test files", flush=True)
    # the limit is looked at when the parts are put together
    return subprocess.run([sys.executable, "-m", "pytest", "--cov", "--cov-report=", "--cov-fail-under=0", "-v",
                           f"--junitxml={out / 'report.xml'}", *files], cwd=ROOT, check=False,
                          env={**os.environ, "COVERAGE_FILE": str((out / ".coverage").resolve())}).returncode


def together(of: int, folder: Path) -> list[str]:
    """What is missing or wrong."""
    files, why = test_files(), []
    ran: set[str] = set()
    found = sorted(folder.glob("*/report.xml"))
    if len(found) != of or len(list(folder.iterdir())) != of:
        why.append(f"{len(found)} of {of} parts are in {folder}")
    for report in found:
        there, tests, failed, unseen, _ = local_ci.outcome(report, files)
        print(f"{report.parent.name}: {tests} tests in {len(there)} files", flush=True)
        why += [f"{name} failed in {report.parent.name}" for name in failed]
        if unseen:
            why.append(f"{unseen} tests of the pages were left out in {report.parent.name}: {local_ci.NO_BROWSER}")
        ran |= set(there)
    why += [f"{file} was not run" for file in files if file not in ran]
    data = [path for path in (report.with_name(".coverage") for report in found) if path.is_file()]
    if len(data) != of:
        why.append(f"{len(data)} of {of} parts say what they covered")
    if not why and (code := covered(data)):
        why.append(f"the coverage is not as it has to be (exit code {code})")
    return why


def covered(data: list[Path]) -> int:
    with tempfile.TemporaryDirectory() as folder:
        for n, path in enumerate(data):
            shutil.copy(path, Path(folder) / f".coverage.{n}")
        env = {**os.environ, "COVERAGE_FILE": str(Path(folder) / ".coverage")}
        return subprocess.run([sys.executable, "-c", local_ci.COVERAGE], cwd=ROOT, env=env, check=False).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the tests in parts, and prove that together they were all")
    what = parser.add_subparsers(dest="what", required=True)
    one = what.add_parser("run")
    one.add_argument("part", type=int)
    one.add_argument("of", type=int)
    one.add_argument("out", type=Path)
    whole = what.add_parser("together")
    whole.add_argument("of", type=int)
    whole.add_argument("folder", type=Path)
    args = parser.parse_args()
    if args.what == "run":
        if not 1 <= args.part <= args.of:
            parser.error(f"there is no part {args.part} of {args.of}")
        return run(args.part, args.of, args.out)
    why = together(args.of, args.folder)
    print("\n".join(why) or "every test file was run, and nothing failed", flush=True)
    return 1 if why else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    sys.exit(main())
