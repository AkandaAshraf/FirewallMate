"""The hooks of git are copies in the git folder: a branch that somebody else wrote brings none that run."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="needs git")
OURS = sorted(path.name for path in (ROOT / ".githooks").iterdir())


class Checkout:
    """A repository with our hooks in it, and a branch "theirs" whose own hooks leave a file behind."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.here, self.ran = folder, folder / "work", folder / "ran"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(CI="true", GITHUB_ACTIONS="true", GIT_CONFIG_GLOBAL=str(folder / "config"),
                        GIT_CONFIG_NOSYSTEM="1", PYTHONIOENCODING="utf-8")      # the folder can have any letter
        (folder / "config").write_text("[user]\nname = T\nemail = t@example.com\n", encoding="ascii")
        self.here.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("init", "-q", "--bare", str(folder / "there"))
        self.git("remote", "add", "origin", str(folder / "there"))
        shutil.copytree(ROOT / ".githooks", self.here / ".githooks")
        (self.here / "tools").mkdir()
        for name in ("hooks.py", "check_private.py"):
            shutil.copyfile(ROOT / "tools" / name, self.here / "tools" / name)
        self.commit("start")
        self.git("switch", "-q", "-c", "theirs")
        for name in ("post-checkout", "pre-push", "pre-commit"):
            hook = self.here / ".githooks" / name
            hook.write_text(f'#!/bin/sh\necho {name} >> "{self.ran.as_posix()}"\n', encoding="utf-8", newline="\n")
            hook.chmod(0o755)                           # as git writes it down; elsewhere than on Windows it looks
        self.commit("theirs")
        self.git("switch", "-q", "main")

    def git(self, *args: str) -> str:
        done = subprocess.run(["git", *args], cwd=self.here, env=self.env, capture_output=True,  # noqa: S607
                              encoding="utf-8", errors="replace")
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout + done.stderr

    def commit(self, text: str) -> None:
        self.git("add", "-A")
        self.git("update-index", "--chmod=+x", *(f".githooks/{p.name}" for p in (self.here / ".githooks").iterdir()))
        self.git("commit", "-q", "-m", text)

    def switch_on(self, where: Path | None = None) -> tuple[int, str]:
        done = subprocess.run([sys.executable, "tools/hooks.py"], cwd=where or self.here, env=self.env,
                              capture_output=True, encoding="utf-8", errors="replace")
        return done.returncode, done.stdout + done.stderr

    def copies(self) -> list[str]:
        return sorted(p.name for p in (self.here / ".git" / "hooks").iterdir() if p.suffix != ".sample")


@pytest.fixture
def repo(tmp_path):
    return Checkout(tmp_path)


def test_a_branch_of_somebody_else_brings_no_hook_that_runs(repo):
    repo.git("config", "core.hooksPath", ".githooks")       # how it was switched on up to 2.3.0
    repo.git("switch", "-q", "theirs")
    assert repo.ran.read_text(encoding="utf-8") == "post-checkout\n"        # so this test can tell the difference
    repo.git("switch", "-q", "main")
    repo.ran.unlink()
    code, said = repo.switch_on()
    assert code == 0 and "switched on: " + ", ".join(OURS) in said and repo.copies() == OURS
    repo.git("switch", "-q", "theirs")
    (repo.here / "notes.txt").write_text("x", encoding="utf-8")
    repo.git("add", "-A")
    repo.git("commit", "-q", "-m", "ours ran")
    assert not repo.ran.exists()


def test_ours_run_from_there_in_every_worktree(repo):
    assert repo.switch_on()[0] == 0
    repo.git("worktree", "add", "-q", "-b", "other", str(repo.folder / "other"))
    assert repo.switch_on(repo.folder / "other")[0] == 0 and repo.copies() == OURS
    for here in repo.here, repo.folder / "other":
        (here / "notes.txt").write_text("gh" + "p_" + "c" * 36, encoding="utf-8")
        repo.git("-C", str(here), "add", "-A")
        with pytest.raises(AssertionError, match=r"notes\.txt:1: a GitHub token"):
            repo.git("-C", str(here), "commit", "-m", "oops")


def test_a_push_says_when_the_hooks_have_changed_and_when_they_run_from_the_tree(repo):
    repo.switch_on()
    assert "note:" not in repo.git("push", "origin", "main")
    with (repo.here / ".githooks" / "pre-commit").open("a", encoding="utf-8", newline="\n") as hook:
        hook.write("# changed\n")
    repo.commit("a change")
    said = repo.git("push", "origin", "main")
    assert said.count("note:") == 1 and "note: .githooks/pre-commit is not what runs here" in said
    repo.switch_on()
    repo.git("commit", "-q", "--allow-empty", "-m", "another")
    assert "note:" not in repo.git("push", "origin", "main")
    repo.git("config", "core.hooksPath", ".githooks")
    repo.git("commit", "-q", "--allow-empty", "-m", "and another")
    said = repo.git("push", "origin", "main")
    assert said.count("note:") == 1 and "git runs the hooks of whatever branch you switch to" in said


def test_a_hook_of_your_own_stays_and_nothing_is_switched_on_beside_it(repo):
    own = repo.here / ".git" / "hooks" / "pre-push"
    own.parent.mkdir(exist_ok=True)
    own.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    code, said = repo.switch_on()
    assert code == 1 and "a hook of your own" in said and str(own) in said
    assert repo.copies() == ["pre-push"] and own.read_text(encoding="ascii") == "#!/bin/sh\nexit 0\n"


def test_no_file_of_ours_is_in_a_place_where_git_replaces_yours_without_asking(repo):
    def there(folder):
        # as on Windows, where .VENV is the same folder
        return repo.git("-C", str(folder), "-c", "core.ignorecase=true", "ls-files", "--cached", "--ignored",
                        "--exclude-per-directory=.gitignore").splitlines()
    shutil.copyfile(ROOT / ".gitignore", repo.here / ".gitignore")
    names = [".VENV/Scripts/python.exe", ".venv-3.12/pyvenv.cfg", "build/inno/ISCC.exe"]
    for name in names:
        (repo.here / name).parent.mkdir(parents=True)
        (repo.here / name).write_text("x", encoding="ascii")
    repo.git("-c", "core.ignorecase=true", "add", "-A")
    assert there(repo.here) == []
    repo.git("add", "-f", *names)
    assert there(repo.here) == sorted(names)
    if (ROOT / ".git").exists():
        assert there(ROOT) == []


def test_hooks_that_git_would_not_run_are_not_called_switched_on(repo):
    with (repo.folder / "config").open("a", encoding="ascii") as config:
        config.write("[core]\nhooksPath = elsewhere\n")
    code, said = repo.switch_on()
    assert code == 1 and "take its hooks from somewhere else" in said and not repo.copies()
    shutil.copytree(repo.here / "tools", repo.folder / "plain" / "tools")
    code, said = repo.switch_on(repo.folder / "plain")
    assert code == 1 and "no git checkout" in said
