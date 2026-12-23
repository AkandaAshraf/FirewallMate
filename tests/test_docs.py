"""What the documents tell people to type works as written."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = ("README.md", "CONTRIBUTING.md", "tests/README.md", "docs/release-notes.md")


def commands(name: str) -> list[list[str]]:
    """The lines of each block of commands in a document."""
    text = (ROOT / name).read_text(encoding="utf-8")
    return [block.splitlines() for block in re.findall(r"```powershell\n(.*?)```", text, re.DOTALL)]


@pytest.mark.parametrize("name", DOCS)
def test_no_script_is_started_by_its_name_alone(name):
    # Windows refuses that until the owner changes its execution policy
    text = (ROOT / name).read_text(encoding="utf-8")
    assert not re.findall(r"(?:^|`)\.\\\w+\.ps1.*", text, re.MULTILINE)
    for line in (line for block in commands(name) for line in block if ".ps1" in line):
        assert line.startswith("powershell -ExecutionPolicy Bypass -File "), line


@pytest.mark.parametrize("name", DOCS)
def test_the_tests_are_never_set_up_without_the_programs_own_requirements(name):
    # requirements-dev.txt alone has no Flask, and nothing starts without it
    for block in commands(name):
        installs = [line for line in block if "pip install" in line]
        if any("requirements-dev.txt" in line for line in installs):
            assert "--require-hashes -r requirements.txt" in installs[0], block


def test_the_readme_says_what_uninstalling_leaves_behind():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    after = text[text.index("setup.ps1\" -Uninstall -Purge"):][:1500]
    for left in (r"%APPDATA%\ZeroTierSentinel", r"%LOCALAPPDATA%\ZeroTierSentinel", "set-aside", "harden.ps1"):
        assert left in after, left
