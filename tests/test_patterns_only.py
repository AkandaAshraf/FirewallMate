"""tools/patterns_only.py: which push gets the short way on GitHub, and what it must show there. On small git
repositories with throwaway keys. The important half is what does NOT get the short way."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from pretend_patterns import KEYS, NOW, ROOT, STRANGER, after, database, day, signed, written

from ztmon import patterns

sys.path.insert(0, str(ROOT / "tools"))
import patterns_only as only

DAY = 86400
WORKFLOW = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
NEW = {"id": "tool-example", "kind": "program", "severity": "warning", "name": "Example tool",
       "text": "Another program for the tests. Find out who started it.", "files": ["extool"]}
RECORD = ("Detection patterns: 1 new\n\nnew tool-example: named in a report on break-ins\n"
          "- https://www.example.com/report/1 (read 2027-01-15)\n- https://example.org/tool (read 2027-01-14)\n")


def alone(**more: str) -> dict[str, str]:
    """The environment without what git was told on this PC: a setting there may start a watcher for each folder."""
    return {**{k: v for k, v in os.environ.items() if not k.upper().startswith("GIT")},
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", **more}


class Repo:
    """A git repository with the pattern database and one other file. The first commit has version 1."""

    # Made once and written out again for each test: starting git a dozen times is slow. It is kept here and not in
    # a folder, because pytest can be told to remove the folder of a test that passed. A folder is None.
    made: dict[Path, bytes | None] = {}

    def __init__(self, folder: Path):
        self.folder = folder
        if Repo.made:
            folder.mkdir(parents=True)
            for name, held in Repo.made.items():
                if held is None:
                    (folder / name).mkdir()
                else:
                    (folder / name).write_bytes(held)
        else:
            for part in ("patterns", "ztmon", "tools"):
                (folder / part).mkdir(parents=True)
            self.git("init", "--quiet", "--initial-branch=main")
            with (folder / ".git" / "config").open("a", encoding="utf-8") as config:
                config.write("[user]\n\tname = x\n\temail = x@example.com\n[core]\n\tautocrlf = false\n"
                             "\thooksPath = none\n[commit]\n\tgpgsign = false\n")
            self.commit("First", {**self.files(1), "app.py": b"pass\n"})
            Repo.made = {path.relative_to(folder): None if path.is_dir() else path.read_bytes()
                         for path in sorted(folder.rglob("*"))}
        self.first = self.git("rev-parse", "HEAD")

    def git(self, *args: str, when: float = NOW) -> str:
        moment = f"{int(when)} +0000"
        done = subprocess.run(["git", *args], cwd=self.folder, capture_output=True, encoding="utf-8",  # noqa: S607
                              errors="replace", check=False,
                              env=alone(GIT_COMMITTER_DATE=moment, GIT_AUTHOR_DATE=moment))
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    @staticmethod
    def files(version: int, **changed) -> dict[str, bytes]:
        data = database(version, **changed)
        return {only.SOURCE: written(data), only.SIGNED: signed(data), only.SHIPPED: written(data)}

    def commit(self, message: str, files: dict[str, bytes | None], when: float = NOW) -> str:
        for name, held in files.items():
            if held is None:
                (self.folder / name).unlink()
            else:
                (self.folder / name).write_bytes(held)
        self.git("add", "--all")
        self.git("commit", "--quiet", "--allow-empty", "-m", message, when=when)
        return self.git("rev-parse", "HEAD")

    def new_one(self, version: int = 2, message: str = RECORD, **changed) -> str:
        """One pattern more, signed, with its record."""
        entries = [*database()["entries"], NEW]
        return self.commit(message, self.files(version, **{"entries": entries, **changed}))

    def why(self, before: str | None = None, at: str | None = None) -> str:
        return only.why_not(before or self.first, at or self.git("rev-parse", "HEAD"), self.folder)

    def check(self, before: str | None = None) -> list[str]:
        return only.check(before or self.first, self.git("rev-parse", "HEAD"), self.folder)

    def no(self, before: str | None = None) -> str:
        with pytest.raises(only.No) as told:
            self.check(before)
        return str(told.value)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setattr(patterns, "KEYS", KEYS)
    return Repo(tmp_path / "repo")


# ------------------------------------------------------------ who gets the short way
def test_new_patterns_and_a_fresh_date_get_the_short_way(repo):
    second = repo.new_one()
    assert repo.why() == ""
    data = database(3, entries=[*database()["entries"], NEW], expires=day(NOW + 40 * DAY))
    repo.commit("A fresh date", {only.SIGNED: signed(data)})
    assert repo.why() == "" and repo.why(second) == ""          # two commits in one push, and the last alone


@pytest.mark.parametrize("name", ["app.py", "patterns/patterns.json.bak", "patterns/readme.md", "patterns.json",
                                  "ztmon/patterns.py", "tools/patterns_only.py", "ztmon/patterns.shipped2"])
def test_one_other_file_gets_every_test(repo, name):
    repo.commit(RECORD, {**repo.files(2), name: b"changed\n"})
    assert "not one of the three" in repo.why()


def test_another_file_in_any_commit_gets_every_test_also_when_it_is_put_back(repo):
    repo.commit("Something else", {"app.py": b"other\n"})
    repo.commit("Put back", {"app.py": b"pass\n"})
    last = repo.new_one()
    assert repo.git("diff", "--name-only", repo.first, last).count("\n") == 2        # as a whole: the three files
    assert "not one of the three" in repo.why()


def test_a_part_of_the_database_gets_every_test(repo):
    files = repo.files(2)
    for names in ((only.SOURCE,), (only.SHIPPED,), (only.SOURCE, only.SIGNED), (only.SOURCE, only.SHIPPED)):
        before = repo.git("rev-parse", "HEAD")
        repo.commit("A part", {name: files[name] + b"\n" * len(names) for name in names})
        assert "a part of the pattern database only" in repo.why(before), names
        repo.git("reset", "--quiet", "--hard", before)


def test_a_file_that_goes_comes_or_gets_other_rights_gets_every_test(repo):
    gone = repo.commit("Gone", {only.SIGNED: None})
    assert "added, removed" in repo.why()
    repo.commit("Back", {only.SIGNED: repo.files(1)[only.SIGNED]})
    back = repo.git("rev-parse", "HEAD")
    assert "added, removed" in repo.why(gone)
    repo.commit("Files", repo.files(2))
    repo.git("update-index", "--chmod=+x", only.SOURCE)
    repo.git("commit", "--quiet", "--amend", "--no-edit")
    assert "other rights" in repo.why(back)
    link = repo.git("hash-object", "-w", only.SOURCE)
    repo.git("update-index", "--cacheinfo", f"120000,{link},{only.SOURCE}")
    repo.git("commit", "--quiet", "--amend", "--no-edit")
    assert "other rights" in repo.why(back)
    repo.git("reset", "--quiet", "--hard", back)
    repo.git("mv", only.SOURCE, "patterns/renamed.json")
    repo.git("commit", "--quiet", "-m", "Renamed")
    assert repo.why(back)


def test_a_new_branch_a_merge_and_a_replaced_commit_get_every_test(repo):
    second = repo.new_one()
    assert "no commit before it" in repo.why("0" * 40)
    assert repo.why("1" * 40) and repo.why("main") and repo.why(second, repo.first) and repo.why(second, second)
    repo.git("checkout", "--quiet", "-b", "side", repo.first)
    other = repo.new_one(3)
    assert repo.why() == "" and "does not go on" in repo.why(second, other)     # put in the place of the other one
    repo.git("merge", "--quiet", "--strategy=ours", "-m", "Merged", second)
    assert "straight line" in repo.why()
    # a merge that brings nothing new looks like one commit in the list
    two = repo.git("commit-tree", f"{other}^{{tree}}", "-p", second, "-p", repo.first, "-m", "Two parents")
    assert "straight line" in repo.why(second, two)


def test_a_long_row_of_commits_gets_every_test(repo):
    for version in range(2, only.MOST + 2):
        repo.commit("Dates", {only.SIGNED: signed(database(version))})
    assert repo.why() == ""
    repo.commit("Dates", {only.SIGNED: signed(database(only.MOST + 2))})
    assert "more than" in repo.why()


def test_looking_leaves_no_watcher_behind(repo, monkeypatch):
    """git can be told to start a program that watches a folder, and that stays after the question."""
    real, started = subprocess.run, []
    monkeypatch.setattr(only.subprocess, "run", lambda command, **k: started.append(command) or real(command, **k))
    head = repo.new_one()
    started.clear()
    only.check(repo.first, head, repo.folder)
    assert len(started) > 5 and all(command[:3] == ["git", "-c", "core.fsmonitor=false"] for command in started)


def test_without_git_it_gets_every_test(repo, monkeypatch):
    head = repo.new_one()
    monkeypatch.setattr(only.subprocess, "run", lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("no git")))
    assert "no git" in only.why_not(repo.first, head, repo.folder)


# --------------------------------------------------- did the commit before pass its tests?
def answer(sha="a" * 40, event="push", conclusion="success"):
    return {"total_count": 1, "workflow_runs": [{"head_sha": sha, "event": event, "conclusion": conclusion}]}


def test_the_commit_before_must_have_passed_its_own_tests():
    """A newer push to a branch stops the tests of the older one. Were nobody asked, a change of the program could
    be followed by new patterns, and the short way would be green for both."""
    asked = []
    assert only.not_passed("a" * 40, "Owner/name", lambda url: asked.append(url) or answer()) == ""
    assert asked == ["https://api.github.com/repos/Owner/name/actions/workflows/tests.yml/runs?head_sha="
                     + "a" * 40 + "&event=push&status=success&per_page=20"]
    for said in (answer("b" * 40), answer(event="pull_request"), answer(conclusion="cancelled"),
                 answer(conclusion=None), {"workflow_runs": []}):
        assert "did not pass" in only.not_passed("a" * 40, "Owner/name", lambda url, said=said: said)
    for said in ({}, [], None, {"workflow_runs": [{}]}, {"workflow_runs": 3}, "x"):
        assert "cannot be read" in only.not_passed("a" * 40, "Owner/name", lambda url, said=said: said)
    for repo in ("", "Owner", "Owner/name/more", "Owner/na me", "Owner/name?x=1"):
        assert "where to ask" in only.not_passed("a" * 40, repo, lambda url: answer())


def test_an_answer_that_does_not_come_is_no_pass(monkeypatch):
    asked = []

    def refuse(ask, timeout):
        asked.append(ask.get_header("Authorization"))
        raise OSError("HTTP Error 403")
    monkeypatch.setattr(only.urllib.request, "urlopen", refuse)
    monkeypatch.setenv("GITHUB_TOKEN", "for-the-test")
    assert "403" in only.not_passed("a" * 40, "Owner/name")
    assert asked == ["Bearer for-the-test", None]           # what is public is asked for once more without it


def test_what_it_tells_github(repo, monkeypatch, capsys, tmp_path):
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setattr(only, "why_not", lambda before, after, root=repo.folder: "" if after == "good" else "a reason")
    passed = {"yes": ""}
    monkeypatch.setattr(only, "not_passed", lambda commit, repo: passed.get(commit, "not tested"))
    for before, at, short in (("yes", "good", "true"), ("yes", "bad", "false"), ("no", "good", "false")):
        out.write_text("", encoding="utf-8")
        assert only.main(["is", before, at, "--repo", "Owner/name"]) == 0
        assert out.read_text(encoding="utf-8") == f"short={short}\n"
        assert f"short={short}" in capsys.readouterr().out


# ----------------------------------------------------------------- what is looked at
def test_a_good_update_passes(repo):
    repo.new_one()
    assert repo.check()[0].endswith("version 2, 1 new or changed, 0 taken out")
    data = database(3, entries=[*database()["entries"], NEW], expires=day(NOW + 40 * DAY))
    repo.commit("A fresh date", {only.SIGNED: signed(data)})
    assert [line.split(": ", 1)[1] for line in repo.check()] == [
        "version 2, 1 new or changed, 0 taken out", "version 3, a fresh date for the same patterns"]


def test_a_push_with_another_file_does_not_pass_the_check_either(repo):
    repo.commit(RECORD, {**repo.files(2, entries=[*database()["entries"], NEW]), "app.py": b"changed\n"})
    assert "not for this push" in repo.no()


@pytest.mark.parametrize(("version", "changed", "said"), [
    (1, {}, "does not follow"), (0, {}, "no PC would take"), (102, {}, "does not follow"),
    (2, {"needs": "2.1.0"}, "another version of FirewallMate"),
    (2, {"made": day(NOW - 9 * DAY)}, "does not fit the day"),
    (2, {"made": day(NOW + 3 * DAY)}, "does not fit the day"),
    (2, {"expires": day(NOW + 13 * DAY)}, "is good until")])
def test_a_wrong_number_or_date_is_refused(repo, version, changed, said):
    repo.new_one(version, **changed)
    assert said in repo.no()


def test_only_our_key_counts(repo):
    data = database(2, entries=[*database()["entries"], NEW])
    good = repo.files(2, entries=data["entries"])
    for bad in (signed(data, STRANGER), good[only.SIGNED].replace(b"extool", b"extoot"), b"", written(data)):
        repo.commit(RECORD, {**good, only.SIGNED: bad})
        assert "no PC would take" in repo.no()
        repo.git("reset", "--quiet", "--hard", repo.first)
    repo.commit(RECORD, {**good, only.SIGNED: after(2, entries=data["entries"])})
    assert "the key was replaced" in repo.no()              # right for a PC, and nothing for a daily update


def test_all_three_files_hold_the_same(repo):
    good = repo.files(2, entries=[*database()["entries"], NEW])
    other = repo.files(2)
    for name in (only.SOURCE, only.SHIPPED, only.SIGNED):
        repo.commit(RECORD, {**good, name: other[name]})
        assert "do not hold the same" in repo.no()
        repo.git("reset", "--quiet", "--hard", repo.first)
    repo.commit("A fresh date", {only.SIGNED: good[only.SIGNED]})
    assert "the two other files did not" in repo.no()


@pytest.mark.parametrize(("message", "said"), [
    ("Detection patterns: 1 new\n", "does not name 2 sites"),
    (RECORD.replace("- https://example.org/tool (read 2027-01-14)\n", ""), "does not name 2 sites"),
    (RECORD.replace("https://example.org/", "https://www.example.com/"), "does not name 2 sites"),
    (RECORD.replace("https://example.org/", "https://example.com/"), "does not name 2 sites"),
    (RECORD.replace("https://example.org/tool", "https://example.org/tool ") + "\n", "does not name 2 sites"),
    (RECORD.replace("(read 2027-01-14)", ""), "does not name 2 sites"),
    (RECORD.replace("https://example.org", "http://example.org"), "does not name 2 sites"),
    (RECORD.replace("- https://example", "Text\n- https://example"), "does not name 2 sites"),
    (RECORD.replace("new tool-example", "new tool-other"), "does not name 2 sites"),
    (RECORD + "\nout port-example: it was not useful\n", "speaks of port-example"),
    (RECORD + RECORD.replace("tool-example", "port-example"), "speaks of port-example"),
    (RECORD + "\nback to version 1: it was too loud\n", "and they are not")])
def test_the_message_says_where_each_new_pattern_comes_from(repo, message, said):
    repo.new_one(message=message)
    assert said in repo.no()


def test_what_is_taken_out_is_named_with_the_reason(repo):
    left = database()["entries"][:-1]
    repo.commit("Detection patterns: 1 taken out", repo.files(2, entries=left))
    assert "why folder-example was taken out" in repo.no()
    repo.git("reset", "--quiet", "--hard", repo.first)
    repo.commit("Out\n\nout folder-example: honest programs use it too\n", repo.files(2, entries=left))
    assert repo.check()[0].endswith("0 new or changed, 1 taken out")


def test_going_back_needs_the_very_patterns_of_that_version(repo):
    second = repo.new_one()
    back = "Again\n\nback to version 1: the new one was too loud\n"
    repo.commit(back, repo.files(3))
    assert repo.check(second)[0].endswith("version 3, the patterns of version 1 again")
    assert len(repo.check()) == 2
    repo.git("reset", "--quiet", "--hard", second)
    for message, entries, said in ((back, database()["entries"][:-1], "they are not"),
                                   (back.replace("version 1", "version 9"), database()["entries"], "no version 9")):
        repo.commit(message, repo.files(3, entries=entries))
        assert said in repo.no(second)
        repo.git("reset", "--quiet", "--hard", second)


def test_a_version_that_somebody_else_signed_is_none_to_go_back_to(repo):
    repo.commit("Theirs", {only.SIGNED: signed(database(5, entries=database()["entries"][:1]), STRANGER)})
    with pytest.raises(only.No, match="no version 5 with our signature"):
        only._version(5, "HEAD", repo.folder)
    assert only._version(1, "HEAD", repo.folder)["version"] == 1


@pytest.mark.parametrize(("one", "two", "same"), [
    ("https://www.cisa.gov/a", "https://cisa.gov/b", True),
    ("https://github.com/A/b/x", "https://github.com/a/B", True),
    ("https://raw.githubusercontent.com/a/b/main/x", "https://github.com/a/b", True),
    ("https://github.com/a/b", "https://github.com/a/c", False), ("https://cisa.gov/a", "https://ic3.gov/a", False)])
def test_what_counts_as_two_sites(one, two, same):
    assert (only.site(one) == only.site(two)) is same


# ----------------------------------------------------------------------- the workflow
def jobs() -> dict[str, str]:
    parts = re.split(r"^  ([\w-]+):\n", WORKFLOW.split("\njobs:\n")[1], flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2], strict=True))


def test_every_job_but_the_short_one_runs_unless_the_answer_is_a_clear_yes():
    found = jobs()
    assert len(found) >= 10
    full = "    needs: scope\n    if: ${{ !cancelled() && needs.scope.outputs.short != 'true' }}\n"
    for name, text in found.items():
        needs = re.findall(r"^    needs: (.+)$", text, re.MULTILINE)
        if name in ("scope", "patterns-scan"):          # these two run every time
            assert not needs and not re.findall(r"^    if:", text, re.MULTILINE), name
        elif name == "patterns":
            assert text.startswith("    needs: scope\n    if: needs.scope.outputs.short == 'true'\n")
        elif needs == ["scope"]:
            assert text.startswith(full), name
        else:                       # it goes with the job it needs, which is one of those
            assert len(needs) == 1 and found[needs[0]].startswith(full), name
            assert not re.findall(r"^    if:", text, re.MULTILINE), name


def test_the_short_way_looks_at_what_the_tool_names():
    text = jobs()["patterns"]
    assert "fetch-depth: 0" in text and "continue-on-error" not in text
    assert 'tools/patterns_only.py check "${{ github.event.before }}" "${{ github.sha }}"' in text
    assert f"python -m pytest -q {' '.join(only.SHORT_TESTS)}\n" in text
    assert "python tools/check_private.py --history" in text
    assert all((ROOT / name).is_file() for name in (*only.SHORT_TESTS, *only.THREE))


def test_an_antivirus_reads_the_three_files_on_every_way():
    text = jobs()["patterns-scan"]
    [line] = re.findall(r"^      - run: python3 tools/clamav_scan\.py --files (.+)$", text, re.MULTILINE)
    assert sorted(line.split()) == sorted(only.THREE)
    fresh = jobs()["antivirus-scan"].partition("      - name: Install ClamAV")[2].partition("      - run:")[0]
    assert "sudo freshclam" in fresh and fresh in text              # as the release has it
    assert "continue-on-error" not in text and "write" not in text and "secrets" not in text


def test_a_release_and_a_pull_request_are_not_asked_about():
    text = jobs()["scope"]
    assert "        if: github.event_name == 'push' && github.ref_type == 'branch'\n" in text
    assert "write" not in text and "secrets" not in text and "actions: read" not in text


def git_bash() -> str:
    """The shell of GitHub's step. On Windows the one of git: the other `bash` there would start WSL."""
    if sys.platform != "win32":
        return shutil.which("bash") or ""
    said = subprocess.run(["git", "--exec-path"], capture_output=True, encoding="utf-8",  # noqa: S607
                          errors="replace", check=False).stdout.strip()
    places = [folder / "bin" / "bash.exe" for folder in Path(said).parents] if said else []
    return next((str(place) for place in places if place.is_file()), "")


def test_the_step_asks_the_tool_of_the_commit_before(repo, tmp_path):
    """The step itself, as GitHub runs it. The tool of the push says yes to everything, the one before it tells."""
    shell = git_bash()
    if not shell:
        pytest.skip("there is no bash")
    [step] = re.findall(r"        run: \|\n((?:          .*\n)+)", jobs()["scope"])
    script = tmp_path / "step.sh"
    script.write_text('python3() { "$PY" "$@"; }\n' + re.sub(r"^ {10}", "", step, flags=re.MULTILINE),
                      encoding="utf-8", newline="\n")

    def tool(answer: str) -> bytes:
        return (f"import os, sys\nopen(os.environ['GITHUB_OUTPUT'], 'a').write('short={answer}\\n')\n"
                "print(sys.argv[1:])\n").encode()

    def asked(before: str, at: str) -> str:
        repo.git("checkout", "--quiet", "--detach", at)
        out = tmp_path / "out.txt"
        out.write_text("", encoding="utf-8")
        done = subprocess.run([shell, "--noprofile", "--norc", "-eo", "pipefail", str(script)], cwd=repo.folder,
                              capture_output=True, encoding="utf-8", errors="replace", check=False,
                              timeout=60, env=alone(
                                  BEFORE=before, AFTER=at, GITHUB_OUTPUT=str(out), PY=sys.executable,
                                  GITHUB_REPOSITORY="Owner/name"))
        assert done.returncode == 0, done.stderr
        return out.read_text(encoding="utf-8")

    second = repo.commit("The tool", {"tools/patterns_only.py": tool("false")})
    third = repo.commit("Says yes to everything", {"tools/patterns_only.py": tool("true")})
    assert asked(second, third) == "short=false\n"
    assert asked(third, third) == "short=true\n"            # and it is this very step that hands the answer on
    for before in (repo.first, "0" * 40, "1" * 40):         # no tool yet, a new branch, a commit that is gone
        assert asked(before, third) == ""
