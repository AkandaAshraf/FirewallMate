"""The check that keeps keys and private details out of this public repository.

The key-shaped texts here are put together while the test runs, so that no
file of the repository holds one.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from pretend_patterns import tool as signs

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_private", ROOT / "tools" / "check_private.py")
check_private = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_private)

FAKE = "sk-" + "ant-" + "not-a-real-key-" * 3
SECRETS = [
    (FAKE, "an Anthropic key"),
    ("sk-" + "proj-" + "x1" * 20, "an OpenAI-style key"),
    ("AI" + "za" + "b" * 35, "a Google key"),
    ("gh" + "p_" + "c" * 36, "a GitHub token"),
    ("AK" + "IA" + "D" * 16, "an AWS key"),
    ("-----BEGIN PRIVATE " + "KEY-----\n" + "e" * 64, "a private key"),
    ("someone" + "@" + "mail.net", "an email address"),
    ('{"wh' + 'at": "firewallmate-patterns-' + 'key", "public": "00"}',
     "the file with the key for the detection patterns"),
    ("-".join(["7kq2"] * 6), "the letters of a passphrase or of the reserve key"),
    (" ".join(["AB3Z", "ghjk"] * 3), "the letters of a passphrase or of the reserve key"),
]
needs_git = pytest.mark.skipif(not shutil.which("git") or not (ROOT / ".git").exists(), reason="needs a git checkout")


@needs_git
def test_nothing_private_is_in_this_repository():
    count, found = check_private.check(check_private.now(), {})
    assert found == [] and count > 50


@pytest.mark.parametrize("secret, kind", SECRETS)
@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_each_kind_is_found_and_never_repeated(secret, kind, encoding):
    found = list(check_private.problems_in("a.txt", f"one\nx = '{secret}'\n".encode(encoding), {}))
    assert found == [f"a.txt:2: {kind}"]


def test_what_the_signing_tool_makes_is_known_whatever_the_file_is_called(tmp_path):
    """The key itself is never in a checkout. A copy of it under another name, or a note with the letters, could be."""
    for _ in range(300):
        letters = signs.new_letters()
        for text in (letters, letters.upper(), f"the letters: {letters}."):
            assert list(check_private.problems_in("notes.txt", text.encode(), {})) == [
                "notes.txt:1: the letters of a passphrase or of the reserve key"]
    path = tmp_path / "copy.txt"
    signs._put(path, signs.Key(bytes(32), signs.public_of(bytes(32)), ""), signs.new_letters())
    found = list(check_private.problems_in(path.name, path.read_bytes(), {}))
    assert len(found) == 1 and found[0].endswith("the file with the key for the detection patterns")


@pytest.mark.parametrize("text", [
    "sk-ant-...", "they start with sk-ant-", "you@example.com", "a@noreply.github.com", "noreply@anthropic.com",
    "external 'MessageBoxW@user32.dll stdcall'",
    "-----BEGIN PRIVATE KEY-----', 'CANARY'", "task-list-of-a-long-sentence-with-many-words-in-it-indeed",
    "7kq2-7kq2-7kq2", "00ff 12ab 34cd 56ef 7890 abcd 0011", "that were test data they kept then",
    "in 2024 test data were kept", "123e4567-e89b-12d3-a456-426614174000", 'KEY_FILE = "firewallmate-patterns-key"'])
def test_ordinary_text_passes(text):
    assert list(check_private.problems_in("a.md", text.encode(), {})) == []


@pytest.mark.parametrize("name", [
    "api.key", "patterns.key.bak", "x/cert.pem.old", "data/allowlist.json",
    "x/alerts.jsonl", "events.jsonl.1", "respond.json", "advisor.json.bak",
    "advisor-tests.json", "advisor-used.json", "settings.json",
    "claude-key.bin", "claude-spend.json", ".env", ".env.local", "private-words.txt", "cert.pem"])
def test_private_files_are_refused_by_name(name):
    assert list(check_private.name_problems(name))


@pytest.mark.parametrize("name", [
    "advisor.py", "ztmon/respond.py", "tests/data_shapes.py", "docs/keys.md", "ruff.toml"])
def test_program_files_are_not(name):
    assert not list(check_private.name_problems(name))


def test_this_pcs_own_details(monkeypatch, tmp_path):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setenv("USERNAME", "sam")
    monkeypatch.setattr(check_private.socket, "gethostname", lambda: "SAMS-PC")
    monkeypatch.setattr(check_private.socket, "getaddrinfo", lambda *a: [
        (0, 0, 0, "", ("192.0.2.1", 0)), (0, 0, 0, "", ("127.0.0.1", 0)), (0, 0, 0, "", ("fe80::1%7", 0))])
    (tmp_path / "FirewallMate").mkdir()
    (tmp_path / "FirewallMate" / "private-words.txt").write_text("Blue Harbour\n\n", encoding="utf-8")
    own = check_private.own_details()
    text = "at 192.0.2.1\nsams-pc\nC:\\Users\\Sam\\x\nblue harbour\n192.0.2.12 127.0.0.1\n1192.0.2.1\nfe80::1"
    lines = [f.split(":")[1] for f in check_private.problems_in("a", text.encode(), own)]
    assert lines == ["1", "2", "3", "4", "7"]
    monkeypatch.setenv("CI", "true")
    assert check_private.own_details() == {}


@pytest.fixture
def repo(tmp_path):
    """A repository of its own, with the check and the hooks switched on, and a place to push to."""
    if not shutil.which("git"):
        pytest.skip("needs git")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # as on GitHub, where a push is not asked for a test run on this PC: test_local_ci.py is about that
    env.update(CI="true", GITHUB_ACTIONS="true", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    here = tmp_path / "work"

    def git(*args, ok=True):
        done = subprocess.run(["git", "-c", "user.name=T", "-c", "user.email=t@example.com", *args],  # noqa: S607
                              cwd=here, env=env, capture_output=True, encoding="utf-8", errors="replace")
        assert (done.returncode == 0) is ok, done.stdout + done.stderr
        return done.stdout + done.stderr
    here.mkdir()
    git("init", "-q", "-b", "main")
    git("init", "-q", "--bare", str(tmp_path / "there"))
    git("remote", "add", "origin", str(tmp_path / "there"))
    for folder in (".githooks", "tools"):
        shutil.copytree(ROOT / folder, here / folder, ignore=shutil.ignore_patterns("__pycache__"))
    subprocess.run([sys.executable, "tools/hooks.py"], cwd=here, env=env, capture_output=True, check=True)
    git("add", "-A")
    git("commit", "-q", "-m", "start")
    git("push", "-q", "origin", "main")
    return here, git


def test_a_key_cannot_be_committed(repo):
    here, git = repo
    (here / "notes.txt").write_text(FAKE, encoding="utf-8")
    git("add", "-A")
    said = git("commit", "-m", "oops", ok=False)
    assert "notes.txt:1: an Anthropic key" in said and FAKE not in said


def test_a_key_that_was_committed_and_removed_still_cannot_be_pushed(repo):
    here, git = repo
    (here / "notes.txt").write_text(FAKE, encoding="utf-8")
    git("add", "-A")
    git("commit", "--no-verify", "-q", "-m", "one")
    (here / "notes.txt").write_text("clean", encoding="utf-8")
    git("commit", "-aqm", "two")
    said = git("push", "origin", "main", ok=False)
    assert "notes.txt:1: an Anthropic key" in said and FAKE not in said


def test_a_key_in_a_commit_message_cannot_be_pushed(repo):
    here, git = repo
    (here / "notes.txt").write_text("clean", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", f"use {FAKE}")
    assert "an Anthropic key" in git("push", "origin", "main", ok=False)


def test_clean_work_goes_through(repo):
    here, git = repo
    (here / "notes.txt").write_text("clean", encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "fine")
    git("push", "-q", "origin", "main")


def test_what_another_remote_already_has_is_still_checked():
    asked = []
    original = check_private.commits
    try:
        check_private.commits = lambda *which: asked.append(which) or iter(())
        for remote in ("origin", "https://example.com/x.git", ""):
            list(check_private.pushed(["refs/heads/main abc refs/heads/main 000"], remote))
    finally:
        check_private.commits = original
    assert asked == [("abc", "--not", "--remotes=origin"), ("abc",), ("abc",)]


def test_the_list_of_connections_is_never_committed():
    assert check_private.name_problems("flows.json")
