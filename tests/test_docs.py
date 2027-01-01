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


@pytest.mark.parametrize("name", DOCS)
def test_packages_are_never_installed_with_the_settings_of_the_pc(name):
    """Any account can write those, and they can name a program that is then started."""
    for block in commands(name):
        installs = [n for n, line in enumerate(block) if "pip install" in line]
        before = block[:installs[0]] if installs else ["$env:PIP_CONFIG_FILE = 'nul'"]
        assert any(line.startswith("$env:PIP_CONFIG_FILE = 'nul'") for line in before), block


def test_the_security_page_claims_no_more_for_powershell_than_is_done():
    """Only what the dashboards start is given variables made for it (core.powershell_env)."""
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    point = " ".join(re.search(r"- \*\*PowerShell\.\*\*.*?(?=\n- \*\*)", text, re.DOTALL)[0].split())
    [claim] = [s for s in point.split(". ") if "profiler" in s]
    assert claim.startswith("What the dashboards start ")
    risk = text[text.index("*Residual risk:* `setup.ps1 -AllowUserPython`"):].split("\n\n")[0]
    elevates = [p.name for p in ROOT.glob("*.ps1") if "-Verb RunAs" in p.read_text(encoding="ascii")]
    assert sorted(elevates) == ["harden.ps1", "restart.ps1", "setup.ps1"]
    for name in elevates:
        assert f"`{name}`" in risk and "powershell_env" not in (ROOT / name).read_text(encoding="ascii")


def test_the_documents_say_what_the_part_that_downloads_does_without_a_yes_to_the_lists():
    from ztmon import web
    security, readme = (" ".join((ROOT / name).read_text(encoding="utf-8").split())
                        for name in ("SECURITY.md", "README.md"))
    [row] = re.findall(r"\| `fetch_lists.py`.*?\|.*?\|.*?\|", security)
    assert "patterns once a day unless you switched that off" in row and "lists if you switched them on" in row
    assert "patterns once a day unless you switch that off" in readme
    count = {3: "three", 4: "four", 5: "five", 6: "six"}[len(web.LISTS_ROUTES)]
    assert f"(`lists.key`). It opens {count} requests:" in security


def test_the_readme_says_what_uninstalling_leaves_behind():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    after = text[text.index("setup.ps1\" -Uninstall -Purge"):][:1500]
    for left in (r"%APPDATA%\FirewallMate", r"%LOCALAPPDATA%\FirewallMate", "set-aside", "FirewallMate-ai-",
                 "harden.ps1"):
        assert left in after, left


def test_the_readme_says_which_sign_ins_with_a_key_are_not_told():
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    limit = text[text.index("- **Sign-ins without an address.**"):].split(" - **")[0]
    assert "over SSH with a key is told only for the SSH server that comes with Windows" in limit
    assert "sshd(-session|-auth)?" in (ROOT / "ztmon" / "collect.ps1").read_text(encoding="ascii")


def test_the_preview_is_not_called_everything_that_is_sent():
    """It prints a review. The lists of connections and the questions about one finding are other prompts."""
    for name in ("README.md", "SECURITY.md", "advisor.py"):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        assert "prompt of a review" in text, name
        assert "exact prompt" not in text and "exactly what would be sent" not in text, name


def test_the_security_page_says_what_an_ai_gets_about_a_programs_file():
    text = " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
    leaves = text[text.index("*What does leave your PC when enabled*"):text.index("### 6.")]
    for part in ("signer, product, company and description", "Program Files", "Windows service"):
        assert part in leaves, part


def test_both_lists_of_what_an_ai_gets_name_what_is_sent_without_a_connection():
    for name, begin, end in (("SECURITY.md", "*What does leave your PC when enabled*", "### 6."),
                             ("README.md", "What does leave:", "- **The AI's own program may add more.**")):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        leaves = text[text.index(begin):].split(end)[0]
        for part in ("a program that waits for connections", "firewall rule lets in", "the id of the pattern",
                     "the name of one of Windows' own", "a browser behind a failed sign-in", "its status, its type",
                     "route all traffic", "bridged", "which of its settings changed", "how many ZeroTier devices",
                     "How many addresses are blocked and how many entries are trusted",
                     "which of FirewallMate's own checks failed"):
            assert part in leaves, (name, part)


def test_the_readme_names_variables_as_they_are_treated():
    import advisor
    text = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    part = text[text.index("Variables of your account that hold a key"):].split("One is passed on, to `claude` only")[0]
    left_out, passed_on = part.split("under some other name")
    for names, secret in ((left_out, True), (passed_on, False)):
        found = re.findall(r"`([A-Z_]+)`", names)
        assert found and all(bool(advisor._SECRET.search(name)) is secret for name in found), found
