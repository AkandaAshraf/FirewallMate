"""tools/sign_patterns.py: where a key may be, what it signs and what it refuses to. Keys are made here
and thrown away. What the person at the PC sees and does is played by `Person`; the real windows are in
test_owner_window.py."""
import errno
import io
import json
import re
import sys
from pathlib import Path

import pytest
from pretend_patterns import KEYS, NEXT, NOW, ROOT, STRANGER, WORKING, Clock, database, day, signed, tool, written

from ztmon import claude_api, patterns

DAY = 86400
LETTERS = re.compile(r"(?:[0-9a-hjkmnp-tv-z]{4}-){5}[0-9a-hjkmnp-tv-z]{4}")


class Person:
    """Who sits at the PC: keeps what is shown, and clicks or does not."""

    def __init__(self, yes=True, keeps=99):
        self.yes, self.keeps = yes, keeps
        self.kept, self.asked, self.seen, self.answer = [], [], [], None

    def keep(self, title, words, secret, same):
        if len(self.kept) >= self.keeps:
            return False
        self.kept.append((title, secret))
        assert not same("") and not same(secret[:-1]) and not same("another passphrase")
        return same(f" {secret.replace('-', ' ').upper()}\n")              # as one types from paper

    def ask(self, title, words, good):
        self.asked.append(title)
        return self.answer if self.answer is not None and good(self.answer) else None

    def approve(self, title, words, lines):
        self.seen.append((words, lines))
        return self.yes

    @property
    def text(self):
        return "\n".join(self.seen[-1][1])


@pytest.fixture
def windows(monkeypatch):
    """Windows' lock where there is no Windows: an account that can open what it locked."""
    if sys.platform != "win32":
        monkeypatch.setattr(claude_api, "windows_lock", lambda data: b"locked" + data[::-1])
        monkeypatch.setattr(claude_api, "windows_unlock", lambda data: data[6:][::-1])


MADE: dict = {}


class Desk:
    """A folder with the keys, and one with the three files of the repository."""

    def __init__(self, tmp_path):
        self.keys, self.work = tmp_path / "keys", tmp_path / "work"
        self.keys.mkdir()
        self.work.mkdir()
        self.key, self.copy = self.keys / "patterns.key", self.keys / "patterns-copy.key"
        self.files = tool.Files(self.work / "patterns.json", self.work / "patterns.signed", self.work / "with-program")
        self.source, self.signed, self.shipped = self.files
        self.person = Person()
        if not MADE:                            # once for all tests: the letters are slow to try, on purpose
            halves = tool.setup(self.key, self.copy, self.person)
            MADE.update(public=tuple(half.hex() for half in halves), person=self.person,
                        files=(self.key.read_bytes(), self.copy.read_bytes()))
        for path, data in zip((self.key, self.copy), MADE["files"]):
            path.write_bytes(data)
        self.public, self.person.kept = MADE["public"], list(MADE["person"].kept)
        self.passphrase, self.paper = (secret for _, secret in self.person.kept)
        self.edit(database(1))
        self.tried = []

    def edit(self, data):
        self.source.write_bytes(written(data))

    def sign(self, key=None, person=None, **more):
        self.person = person or Person()
        return tool.sign_database(key or self.key, person=self.person, files=self.files,
                                  try_it=self.tried.append, **{"today": NOW, **more})

    def refresh(self, today, key=None):
        return tool.refresh(key or self.key, self.files, today, self.tried.append)

    def last(self):
        return patterns.read(patterns.signed_by(self.signed.read_bytes(), patterns.usable_keys(patterns.KEYS))[0])

    def state(self):
        return {p: p.read_bytes() for folder in (self.work, self.keys) for p in folder.iterdir()}


@pytest.fixture
def desk(tmp_path, monkeypatch, windows):
    made = Desk(tmp_path)
    monkeypatch.setattr(patterns, "KEYS", made.public)
    monkeypatch.setattr(tool, "FILES", made.files)
    return made


def refused(call, *args, **more) -> str:
    with pytest.raises(tool.Refused) as told:
        call(*args, **more)
    return str(told.value)


def pc(tmp_path, keys=None, version=None, clock=None, since=None):
    """A PC with the program of these keys; `version`: of the database that came with it."""
    came = tmp_path / "none.json"
    if version:
        came = tmp_path / f"came-{version}.json"
        came.write_bytes(written(database(version)))
    return patterns.Patterns(keys=keys or patterns.KEYS, clock=clock or Clock(), came_with=came, since=since)


# ------------------------------------------------------------- where a key may be
def test_a_key_is_never_made_inside_the_project_folder(windows):
    for place in (ROOT / "a.key", ROOT / "patterns" / "a.key", ROOT / "tests" / ".." / "x.key", ROOT):
        for paths in ((place, ROOT.parent / "elsewhere.key"), (ROOT.parent / "elsewhere.key", place)):
            assert "inside the project folder" in refused(tool.setup, *paths, Person())
        assert not place.is_file()
    assert "inside the project folder" in refused(tool.open_key, ROOT / "patterns" / "patterns.json")
    assert not (ROOT.parent / "elsewhere.key").exists()


@pytest.mark.parametrize("place", ["OneDrive/keys", "OneDrive - Example Ltd/k", "Dropbox", "Google Drive/x",
                                   "iCloud Drive", "checkout/deep/down"])
def test_a_key_is_made_in_no_cloud_folder_and_in_no_checkout(tmp_path, windows, place):
    folder = tmp_path / place
    folder.mkdir(parents=True)
    if place.startswith("checkout"):
        (tmp_path / "checkout" / ".git").mkdir()
    for paths in ((folder / "a.key", tmp_path / "b.key"), (tmp_path / "b.key", folder / "a.key")):
        said = refused(tool.setup, *paths, Person())
        assert "cloud service" in said or "git checkout" in said
    assert not (folder / "a.key").exists() and not (tmp_path / "b.key").exists()
    refused(tool.open_key, folder / "a.key")


# ------------------------------------------------------------- the one sitting
def test_the_sitting_makes_a_locked_key_a_copy_and_a_paper(desk):
    key, copy = (json.loads(p.read_text(encoding="ascii")) for p in (desk.key, desk.copy))
    assert sorted(key) == ["lock", "locked", "public", "switch", "what"] and key["lock"] == "windows"
    assert sorted(copy) == ["lock", "locked", "public", "salt", "switch", "what"] and copy["lock"] == "passphrase"
    opened = tool.open_key(desk.key)
    assert opened == tool.open_copy(desk.copy, desk.passphrase) and opened.switch == ""
    assert opened.public.hex() == desk.public[0] == key["public"] == copy["public"]
    assert tool.public_of(tool.reserve_seed(desk.paper)).hex() == desk.public[1]
    assert [title[:6] for title, _ in desk.person.kept] == ["1 of 2", "2 of 2"]
    files = desk.key.read_text(encoding="ascii") + desk.copy.read_text(encoding="ascii")
    for secret in (opened.seed.hex(), desk.passphrase, desk.paper, tool.reserve_seed(desk.paper).hex(),
                   desk.paper.replace("-", ""), desk.public[1]):           # the paper key is in no file at all
        assert secret not in files
    assert sorted(p.name for p in desk.keys.iterdir()) == ["patterns-copy.key", "patterns.key"]


def test_each_copy_has_a_salt_and_a_passphrase_of_its_own(desk, monkeypatch):
    """The two rules that the lock of a copy rests on (tool._put)."""
    second, third = desk.keys / "second.key", desk.keys / "third.key"
    tool.copy_key(desk.key, second, desk.person)
    made = desk.person.kept[-1][1]
    assert LETTERS.fullmatch(made) and made != desk.passphrase          # the tool's own, whatever is typed back
    monkeypatch.setattr(tool, "new_letters", lambda: made)              # and even if one came a second time:
    tool.copy_key(desk.key, third, desk.person)
    copies = [json.loads(p.read_text(encoding="ascii")) for p in (desk.copy, second, third)]
    assert len({c["salt"] for c in copies}) == len({c["locked"] for c in copies}) == 3
    assert all(len(bytes.fromhex(c["salt"])) == 16 for c in copies)
    assert tool.open_copy(second, made) == tool.open_copy(third, made) == tool.open_key(desk.key)


def test_the_letters_are_made_by_chance_and_long_enough():
    made = {tool.new_letters() for _ in range(200)}
    assert len(made) == 200 and all(LETTERS.fullmatch(m) for m in made)
    assert len(tool.LETTERS) == len(set(tool.LETTERS)) == 32 and not set("ilou") & set(tool.LETTERS)
    assert set("".join(made)) == {*tool.LETTERS, "-"}           # each of them turns up in 4800
    assert 5 * tool.GROUPS * tool.IN_GROUP >= 120


def test_letters_read_from_paper_may_look_a_little_different(desk):
    for typed in (desk.passphrase.upper(), desk.passphrase.replace("-", ""), f"  {desk.passphrase} \n",
                  desk.passphrase.replace("0", "O").replace("1", "l"), desk.passphrase.replace("1", "I")):
        assert tool.open_copy(desk.copy, typed).public.hex() == desk.public[0]
    for wrong in ("", "another", desk.passphrase[:-1], desk.paper):
        assert "wrong passphrase" in refused(tool.open_copy, desk.copy, wrong)


@pytest.mark.parametrize("keeps", [0, 1])
def test_nothing_is_made_until_both_secrets_were_kept(tmp_path, windows, keeps):
    assert "no key was made" in refused(tool.setup, tmp_path / "a.key", tmp_path / "b.key", Person(keeps=keeps))
    assert list(tmp_path.iterdir()) == []


def test_no_key_file_is_ever_written_over(desk):
    before = desk.state()
    for paths in ((desk.key, desk.keys / "x"), (desk.keys / "x", desk.key)):
        assert "never written over" in refused(tool.setup, *paths, Person())
        assert "never written over" in refused(tool.replace, *paths, Person())
    assert "never written over" in refused(tool.copy_key, desk.key, desk.copy, Person())
    assert "never written over" in refused(tool.restore, desk.copy, desk.key, Person())
    assert "place of its own" in refused(tool.setup, desk.keys / "x", desk.keys / "x", Person())
    assert "is not there" in refused(tool.setup, desk.keys / "no" / "x", desk.keys / "y", Person())
    assert desk.state() == before


def test_a_file_that_appears_in_the_last_moment_is_left_alone(tmp_path, windows):
    path = tmp_path / "a.key"

    class Slow(Person):
        def keep(self, *args):
            path.write_text("of somebody else", encoding="ascii")
            return super().keep(*args)
    assert "cannot be written" in refused(tool.setup, path, tmp_path / "b.key", Slow())
    assert path.read_text(encoding="ascii") == "of somebody else" and not (tmp_path / "b.key").exists()


@pytest.mark.parametrize("which", [1, 2])
def test_a_key_that_did_not_reach_the_disk_whole_is_no_key(tmp_path, windows, monkeypatch, which):
    real, count = json.dump, []

    def cut(data, file, **more):
        count.append(1)
        file.write(json.dumps(data, **more)[:60]) if len(count) == which else real(data, file, **more)
    monkeypatch.setattr(tool.json, "dump", cut)
    assert "did not reach" in refused(tool.setup, tmp_path / "a.key", tmp_path / "b.key", Person())
    assert list(tmp_path.iterdir()) == []                       # no key is left behind without its copy


def test_a_copy_for_a_new_pc(desk, capsys):
    new = desk.keys / "restored.key"
    person = Person()
    person.answer = desk.passphrase
    assert tool.restore(desk.copy, new, person).hex() == desk.public[0]
    assert tool.open_key(new) == tool.open_key(desk.key)
    assert json.loads(new.read_text(encoding="ascii"))["lock"] == "windows"
    person.answer = "wrong"
    assert "stopped" in refused(tool.restore, desk.copy, desk.keys / "x.key", person)
    assert "is no copy" in refused(tool.restore, desk.key, desk.keys / "x.key", person) and len(person.asked) == 2
    assert "is not there" in refused(tool.restore, desk.keys / "none", desk.keys / "x.key", person)
    assert "signs nothing" in refused(tool.open_key, desk.copy)
    more = desk.keys / "more.key"
    tool.copy_key(desk.key, more, person)
    assert person.kept[-1][1] != desk.passphrase                # a passphrase of its own
    assert tool.open_copy(more, person.kept[-1][1]) == tool.open_key(desk.key)
    refused(tool.open_copy, more, desk.passphrase)


def test_a_key_file_of_another_account_or_a_spoiled_one_says_so(desk, monkeypatch):
    whole = json.loads(desk.key.read_text(encoding="ascii"))
    for spoil in ({"what": "x"}, {"lock": "none"}, {"public": "00"}, {"locked": "zz"}, {"switch": "switch 1"},
                  {"switch": 7}, {"public": None}):
        (desk.keys / "bad.key").write_text(json.dumps({**whole, **spoil}), encoding="ascii")
        assert "not a key file" in refused(tool.open_key, desk.keys / "bad.key"), spoil
    for text in ("", "[]", "{}", "[" * 50, '"x"'):
        (desk.keys / "bad.key").write_text(text, encoding="ascii")
        assert "not a key file" in refused(tool.open_key, desk.keys / "bad.key"), text
    (desk.keys / "bad.key").write_text(json.dumps({**whole, "public": KEYS[0]}), encoding="ascii")
    assert "Windows does not open it" in refused(tool.open_key, desk.keys / "bad.key")

    def not_mine(data):
        raise claude_api.ApiError("Windows could not read or store the key for this account")
    monkeypatch.setattr(claude_api, "windows_unlock", not_mine)
    assert "`restore`" in refused(tool.open_key, desk.key)
    monkeypatch.setattr(claude_api, "windows_lock", not_mine)
    assert "No key was made" in refused(tool.setup, desk.keys / "x.key", desk.keys / "y.key", Person())


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own lock")
def test_what_windows_locked_is_not_the_key_and_a_changed_byte_is_noticed():
    seed = bytes(range(32))
    locked = claude_api.windows_lock(seed)
    assert seed not in locked and claude_api.windows_unlock(locked) == seed
    with pytest.raises(claude_api.ApiError):
        claude_api.windows_unlock(locked[:-1] + bytes([locked[-1] ^ 1]))


# ------------------------------------------------------------- the commands
def commands(monkeypatch, desk, person):
    monkeypatch.setattr(tool.owner_window, "keep", person.keep)
    monkeypatch.setattr(tool.owner_window, "ask", person.ask)
    monkeypatch.setattr(tool.owner_window, "approve", person.approve)
    monkeypatch.setattr(tool, "tried", desk.tried.append)
    monkeypatch.setattr(tool.time, "time", lambda: NOW)


def test_no_command_prints_a_secret(desk, capsys, monkeypatch):
    person = Person()
    commands(monkeypatch, desk, person)
    k = desk.keys
    person.answer = desk.passphrase
    for words in (["setup", k / "n.key", k / "n2.key"], ["copy", desk.key, k / "c.key"],
                  ["restore", desk.copy, k / "r.key"], ["paper"], ["sign", desk.key]):
        assert tool.main([str(w) for w in words]) == 0, words
    person.answer = desk.paper
    assert tool.main(["replace", str(k / "p.key"), str(k / "p2.key")]) == 0
    assert tool.main(["refresh", str(desk.key)]) == 1 and tool.main(["sign", str(k / "none")]) == 1
    shown = "".join(capsys.readouterr())
    log = (k / "patterns-log.txt").read_text(encoding="utf-8")
    for text in (shown, log):
        assert not LETTERS.search(text)
        for path in (desk.key, k / "n.key", k / "p.key"):
            assert tool.open_key(path).seed.hex() not in text
            assert json.loads(path.read_text(encoding="ascii"))["locked"] not in text
        assert tool.reserve_seed(desk.paper).hex() not in text
    assert len(person.kept) == 6 and "KEYS_EPOCH = 1" in shown
    for path in (k / "n.key", k / "p.key"):
        assert f'    "{tool.open_key(path).public.hex()}",\n    "' in shown             # ready for ztmon/patterns.py


def test_nothing_that_signs_is_part_of_a_workflow():
    for flow in (ROOT / ".github").rglob("*"):
        assert flow.is_dir() or b"sign_patterns" not in flow.read_bytes(), flow


def test_check_tries_the_real_database_on_the_clean_pc(monkeypatch, capsys):
    ran = []

    def run(command, **how):
        ran.append((command, how["env"]["PATTERNS_UNDER_TEST"]))
        return type("Done", (), {"returncode": 0, "stdout": ""})()
    monkeypatch.setattr(tool.subprocess, "run", run)
    assert tool.main(["check"]) == 0 and "no alarm on the clean PC" in capsys.readouterr().out
    assert ran and ran[0][0][-1].endswith("test_patterns_database.py") and "-m" in ran[0][0]
    monkeypatch.setattr(tool.subprocess, "run", lambda command, **how: type("Done", (), {
        "returncode": 1, "stdout": "1 failed"})())
    assert tool.main(["check"]) == 1 and "1 failed" in capsys.readouterr().err


# ------------------------------------------------------------- signing
def test_what_is_signed_is_what_the_program_takes(desk, tmp_path):
    line = desk.sign()
    data = desk.signed.read_bytes()
    payload, switched = patterns.signed_by(data, patterns.usable_keys(desk.public))
    assert switched is None and payload == desk.source.read_bytes() == desk.shipped.read_bytes() == desk.tried[0]
    assert b"\r" not in data and data.startswith(patterns.FIRST_LINE) and data.count(b"\nkey ") == 1
    found = desk.last()
    assert found.version == 1 and found.made_on == day(NOW) and found.expires_on == day(NOW + 30 * DAY)
    held = pc(tmp_path)
    assert "to version 1 of" in held.take(data)
    assert line.startswith("signed after a click: version 1, epoch 0,") and found.digest in line
    desk.sign(days=10)                                          # the next one is counted by itself
    assert desk.last().version == 2 and desk.last().expires_on == day(NOW + 10 * DAY)
    assert "to version 2 of" in held.take(desk.signed.read_bytes())


def test_without_the_click_nothing_is_signed(desk):
    before = desk.state()
    assert "nobody clicked" in refused(desk.sign, person=Person(yes=False))
    for no in (None, 1, "yes", "True"):                         # only the window's own yes is one
        person = Person()
        person.approve = lambda *a, no=no: no is True
        assert "not signed" in refused(desk.sign, person=person)
    assert desk.state() == before

    def none(*args):
        raise tool.owner_window.NoWindow("no window can be shown here")
    person.approve = none
    with pytest.raises(tool.owner_window.NoWindow):
        desk.sign(person=person)
    assert desk.state() == before


def test_the_window_says_in_plain_words_what_is_new_changed_and_gone(desk):
    desk.sign()
    assert desk.person.text.count("NEW (") == 4 and "There is no note beside the key" in desk.person.text
    data = database(1)
    del data["entries"][1]                                      # the port
    data["entries"][0]["severity"] = "info"
    data["entries"].append({"id": "one-more", "kind": "port", "severity": "warning", "name": "Another service",
                            "text": "Somebody waits here.", "ports": [4568, 4569]})
    data["needs"] = "2.0.1"
    desk.edit(data)
    line = desk.sign()
    text = desk.person.text
    assert "LOOK" not in text and "3 entries differ" in line
    new, changed, gone = (text.index(w) for w in ("NEW (one-more)", "CHANGED (tunnel-example)", "TAKEN OUT (port-exa"))
    assert new < changed < gone and "NEW (tunnel" not in text and "folder-example" not in text
    assert "A warning: Another service" in text and "something that waits on port 4568, 4569" in text
    assert "It tells the user: Somebody waits here." in text
    middle = text[changed:gone]
    assert middle.index("Before:") < middle.index("A warning: Example Tunnel") < middle.index("Now:") < middle.index(
        "A note: Example Tunnel")
    for words in ("a program file named extunnel", "whose name begins with extun-", "signed by example tunnels ltd",
                  "calls itself example tunnel"):
        assert middle.count(words) == 2
    assert "needs FirewallMate 2.0.1 or newer (before: 2.0.0)" in text
    words, _ = desk.person.seen[-1]
    assert "Version 2" in words and day(NOW + 30 * DAY) in words
    desk.sign()
    assert desk.person.text == "No entry has changed."


def test_every_field_that_an_entry_can_have_is_shown(desk):
    """An entry that is signed without the person having seen what it looks for would be a hole."""
    desk.sign()
    entry = patterns.read(desk.source.read_bytes()).entries
    shown = desk.person.text
    for e in entry:
        for name in e.__dataclass_fields__:
            value = getattr(e, name)
            if name in ("kind", "severity"):
                continue                                        # said as "warning" and by what it looks for
            for part in value if isinstance(value, tuple) else (value,):
                assert str(part) in shown, (e.id, name)


def test_it_does_not_sign_what_no_pc_would_take(desk):
    desk.sign()
    before = desk.state()
    for wrong, words in (({"version": 1}, "not above the last one"), ({"version": 102}, "more than 100 above"),
                         ({"days": 0}, "--days"), ({"days": 500}, "--days")):
        assert words in refused(desk.sign, **wrong), wrong
    assert desk.state() == before
    for spoil in ({"severity": "critical"}, {"files": ["svchost"]}, {"trusted": True}, {"text": "see example.com"}):
        data = database(5)
        data["entries"][0].update(spoil)
        desk.edit(data)
        assert "the program would not take it" in refused(desk.sign)
        assert desk.signed.read_bytes() == before[desk.signed] and not desk.person.seen


def test_it_does_not_sign_what_fails_on_the_clean_pc(desk):
    def fails(payload):
        raise tool.Refused("the tests of the database failed, so it is not signed")
    before = desk.state()
    person = Person()
    assert "tests of the database failed" in refused(
        tool.sign_database, desk.key, person=person, files=desk.files, today=NOW, try_it=fails)
    assert desk.state() == before and not person.seen           # nobody is asked about what cannot be signed


# --------------------------------------------------------- the numbers
def test_the_first_signed_database_is_above_the_one_that_came_with_the_program(desk, tmp_path):
    desk.shipped.write_bytes(desk.source.read_bytes())          # version 1 went out with the program, unsigned
    desk.sign()
    assert desk.last().version == 2
    assert "Updated from version 1" in pc(tmp_path, version=1).take(desk.signed.read_bytes())
    desk.sign()
    assert desk.last().version == 3


@pytest.mark.parametrize("old", ["gone", "an older one"])
def test_a_signed_file_that_was_taken_back_does_not_make_a_number_come_twice(desk, tmp_path, old):
    desk.sign()
    first = desk.signed.read_bytes()
    for _ in range(4):
        desk.sign()
    held = pc(tmp_path)
    held.take(desk.signed.read_bytes())
    desk.shipped.unlink()
    desk.signed.unlink() if old == "gone" else desk.signed.write_bytes(first)
    data = database(1)
    data["entries"][0]["name"] = "Another name"
    desk.edit(data)
    desk.sign()
    assert desk.last().version == 6 and "This key signed version 5 last" in desk.person.text
    assert desk.person.text.count("NEW (") == 4                 # nothing is taken from a file that is not the last
    assert "to version 6 of" in held.take(desk.signed.read_bytes()) and held.database.entries[0].name == "Another name"


def test_what_the_repository_says_about_the_numbers_counts_for_nothing(desk):
    desk.sign()
    desk.edit(database(patterns.MAX_VERSION, epoch=patterns.MAX_EPOCH))
    desk.sign()
    assert (desk.last().epoch, desk.last().version) == (0, 2)
    assert json.loads(desk.source.read_text(encoding="ascii"))["version"] == 2


def test_a_number_or_an_epoch_planted_in_the_repository_is_refused(desk):
    desk.sign()
    before = desk.signed.read_bytes()
    for planted, words in ((database(2_000_000_000), "could ever go back"),
                           (database(1, epoch=7), "with-program says epoch 7")):
        desk.shipped.write_bytes(written(planted))
        assert words in refused(desk.sign) and desk.signed.read_bytes() == before
    desk.shipped.write_bytes(written(database(40)))             # near enough to be an honest mistake: above it
    desk.sign()
    assert desk.last().version == 41


def test_a_signed_file_of_somebody_else_is_not_compared_with_and_not_written_over(desk):
    for data in (b"something that was there", signed(database(3), STRANGER), signed(database(3), WORKING), b""):
        desk.signed.write_bytes(data)
        assert "no key of ztmon/patterns.py signed it" in refused(desk.sign)
        assert desk.signed.read_bytes() == data and not desk.person.seen


def test_a_note_that_cannot_be_read_stops_and_one_that_is_gone_shows_everything(desk):
    desk.sign()
    note = desk.keys / "patterns-last.json"
    good = note.read_text(encoding="ascii")
    for bad in ("", "[]", good.replace('"version": 1', '"version": true'), good.replace('"content"', '"contents"'),
                good.replace('"version": 1', '"version": -1')):
        note.write_text(bad, encoding="ascii")
        assert "cannot be read" in refused(desk.sign)
        assert "cannot be read" in refused(desk.refresh, NOW + 28 * DAY)
    note.unlink()
    desk.sign()
    assert "no note beside the key" in desk.person.text and desk.person.text.count("NEW (") == 4
    assert desk.last().version == 2


# ------------------------------------------------- a fresh date without a click
def test_a_refresh_changes_the_number_and_the_dates_and_nothing_else(desk, tmp_path):
    desk.sign()
    before, old = desk.state(), json.loads(desk.signed.read_bytes().split(b"\n\n", 1)[1])
    clock = Clock()
    held = pc(tmp_path, clock=clock)
    held.take(desk.signed.read_bytes())
    line = desk.refresh(NOW + 28 * DAY)
    after = desk.state()
    assert {p for p in after if after[p] != before.get(p)} == {desk.signed, desk.keys / "patterns-last.json"}
    new = json.loads(desk.signed.read_bytes().split(b"\n\n", 1)[1])
    assert {k for k in new if new[k] != old[k]} == {"version", "made", "expires"} and list(new) == list(old)
    assert (new["version"], new["made"], new["expires"]) == (2, day(NOW + 28 * DAY), day(NOW + 58 * DAY))
    assert line.startswith("date renewed without a click: version 2") and "no byte" in line
    assert desk.tried[-1] == desk.signed.read_bytes().split(b"\n\n", 1)[1] and len(desk.person.seen) == 1
    clock.now = NOW + 28 * DAY
    assert "to version 2 of" in held.take(desk.signed.read_bytes())
    desk.refresh(NOW + 56 * DAY)                                # and again, on from the refreshed one
    assert desk.last().version == 3
    desk.sign(today=NOW + 57 * DAY)                             # the next one with a click counts on
    assert desk.last().version == 4 and desk.person.text == "No entry has changed."


def test_a_refresh_signs_no_pattern_that_nobody_looked_at(desk, monkeypatch):
    monkeypatch.setattr(desk.person, "approve", None)
    then = NOW + 28 * DAY
    assert "nothing was signed with a click yet" in refused(desk.refresh, then)
    desk.sign()
    good = desk.state()

    def changed(**how):
        data = json.loads(good[desk.source])
        for name, value in how.items():
            if name in data:
                data[name] = value
            else:
                data["entries"][0][name] = value
        return data
    others = [changed(name="Other"), changed(severity="info"), changed(text="Other words."), changed(files=["other"]),
              changed(entries=[]), changed(needs="2.0.1"), changed(entries=changed()["entries"][::-1])]
    for data in others:
        for path in (desk.source, desk.shipped):                # waits to be looked at, or was changed by somebody
            path.write_bytes(written(data))
            assert "need a click" in refused(desk.refresh, then)
            path.write_bytes(good[path])
        # signed with the real key, but by something else than this tool after a click
        payload = written({**data, "version": 2})
        desk.signed.write_bytes(tool.signed_file(tool.open_key(desk.key).seed, "", payload))
        assert "not the file that this key signed last" in refused(desk.refresh, then)
        desk.signed.write_bytes(good[desk.signed])
    assert desk.state() == good
    desk.refresh(then)


def test_a_refresh_does_not_take_an_old_file_of_its_own_key_for_the_last(desk):
    desk.sign()
    first = desk.signed.read_bytes(), desk.source.read_bytes()
    data = database(1)
    data["entries"][0]["severity"] = "info"
    desk.edit(data)
    desk.sign()
    desk.signed.write_bytes(first[0])                           # what was looked at once, before the newer one
    desk.source.write_bytes(first[1])
    desk.shipped.write_bytes(first[1])
    assert "not the file that this key signed last" in refused(desk.refresh, NOW + 28 * DAY)


def test_a_refresh_compares_the_content_itself_and_not_only_the_file(desk):
    """Somebody changed the note's hash of the file, but not that of what was looked at."""
    desk.sign()
    note = desk.keys / "patterns-last.json"
    kept = json.loads(note.read_text(encoding="ascii"))
    data = json.loads(desk.source.read_text(encoding="ascii"))
    data["entries"][0]["name"] = "Never seen"
    payload = written(data)
    desk.signed.write_bytes(tool.signed_file(tool.open_key(desk.key).seed, "", payload))
    desk.source.write_bytes(payload)
    desk.shipped.write_bytes(payload)
    note.write_bytes(written({**kept, "payload": patterns.read(payload).digest}))
    assert "not those that were looked at" in refused(desk.refresh, NOW + 28 * DAY)


@pytest.mark.parametrize("days, words", [(-1, "clock of this PC"), (0, "nothing to renew"), (20, "nothing to renew"),
                                         (61, "use `sign`"), (400, "use `sign`")])
def test_a_refresh_too_early_or_with_a_wrong_clock_is_refused(desk, days, words):
    desk.sign()
    before = desk.state()
    assert words in refused(desk.refresh, NOW + days * DAY)
    assert desk.state() == before


@pytest.mark.parametrize("days", [21, 60])
def test_a_refresh_is_possible_from_three_weeks_to_two_months(desk, days):
    desk.sign()
    desk.refresh(NOW + days * DAY)
    assert desk.last().version == 2


def test_a_refresh_that_fails_on_the_clean_pc_changes_nothing(desk):
    desk.sign()
    before = desk.state()

    def fails(payload):
        raise tool.Refused("the tests of the database failed")
    assert "tests" in refused(tool.refresh, desk.key, desk.files, NOW + 28 * DAY, fails)
    assert desk.state() == before


def test_each_run_leaves_one_line_in_the_log(desk, monkeypatch, capsys):
    person = Person()
    commands(monkeypatch, desk, person)
    log = desk.keys / "patterns-log.txt"
    key = str(desk.key)
    assert tool.main(["sign", key]) == 0 and tool.main(["refresh", key]) == 1
    monkeypatch.setattr(tool.time, "time", lambda: NOW + 28 * DAY)
    assert tool.main(["refresh", key]) == 0
    person.yes = False
    assert tool.main(["sign", key]) == 1
    lines = log.read_text(encoding="utf-8").splitlines()
    assert [re.sub(r"^\d{4}-\d\d-\d\d \d\d:\d\d UTC  ", "", line)[:21] for line in lines] == [
        "signed after a click:", "refresh refused: the ", "date renewed without ", "sign refused: nobody "]
    out = capsys.readouterr()
    assert lines[2].endswith(out.out.splitlines()[-1])          # the same one line is printed
    before = desk.signed.read_bytes()
    log.unlink()
    log.mkdir()                                                 # no log, no signature
    person.yes = True
    assert tool.main(["sign", key]) == 1 and tool.main(["refresh", key]) == 1
    assert "log" in capsys.readouterr().err and desk.signed.read_bytes() == before
    assert tool.main(["sign", str(desk.keys / "none.key")]) == 1 and not (desk.keys / "none-log.txt").exists()


def test_what_was_made_is_opened_as_a_pc_does_before_anything_is_written(desk, monkeypatch):
    """The last look: whatever goes wrong while signing, no PC gets a file that it would refuse."""
    desk.sign()
    before, real = desk.state(), tool.signed_file
    for spoil in (lambda seed, switch, payload: real(seed, switch, payload)[:-1],
                  lambda seed, switch, payload: real(STRANGER, switch, payload)):
        monkeypatch.setattr(tool, "signed_file", spoil)
        assert "would not be taken" in refused(desk.sign) and "would not be taken" in refused(
            desk.refresh, NOW + 28 * DAY)
        assert desk.state() == before


def test_the_public_halves_are_shown_on_a_console_without_the_letters_of_the_folder(tmp_path, windows, monkeypatch):
    """They are shown once, after the paper was written: a name must not get in the way."""
    folder = tmp_path / "cl\u00e9 \u043a\u043b\u044e\u0447"
    folder.mkdir()
    person, out = Person(), io.TextIOWrapper(io.BytesIO(), encoding="ascii")
    monkeypatch.setattr(tool, "setup", lambda path, copy, real=tool.setup: real(path, copy, person))
    monkeypatch.setattr(sys, "stdout", out)
    assert tool.main(["setup", str(folder / "a.key"), str(folder / "b.key")]) == 0
    out.flush()
    shown = out.buffer.getvalue().decode("ascii")
    assert tool.open_key(folder / "a.key").public.hex() in shown
    assert tool.public_of(tool.reserve_seed(person.kept[1][1])).hex() in shown


# ------------------------------------------------------- after a theft
def documented(section: str) -> list[list[str]]:
    """The commands of one section of docs/patterns.md, as they stand there."""
    text = (ROOT / "docs" / "patterns.md").read_text(encoding="utf-8")
    part = text[text.index(f"\n## {section}\n") + 1:].split("\n## ")[0]
    return [words.split() for words in re.findall(r"python tools/sign_patterns\.py ([^`\n]+)", part)]


def test_the_documented_steps_work_word_for_word(tmp_path, monkeypatch, windows, capsys):
    """From the first key through a theft to the next version of the program, as docs/patterns.md says it."""
    desk = Desk(tmp_path)
    person = Person()
    commands(monkeypatch, desk, person)
    monkeypatch.setattr(tool, "FILES", desk.files)
    desk.shipped.write_bytes(desk.source.read_bytes())
    here = tmp_path / "documented"
    here.mkdir()

    def run(words):
        assert tool.main([w.replace("C:\\keys\\", f"{here}/") for w in words]) == 0, capsys.readouterr()
        return capsys.readouterr().out

    def printed(out):
        return tuple(re.findall(r'^ {4}"([0-9a-f]{64})"', out, re.MULTILINE))

    setup, copy, restore = documented("The keys")
    check, sign = documented("A new database")
    [refresh] = documented("A fresh date for the same patterns")
    old_keys = printed(run(setup))
    assert len(old_keys) == 2
    passphrase, paper = (secret for _, secret in person.kept)
    monkeypatch.setattr(patterns, "KEYS", old_keys)
    run(copy)
    person.answer = passphrase
    run(restore)
    assert check == ["check"] and "Good" in run(check)
    clock = Clock()
    old_pc = pc(tmp_path, old_keys, 1, clock, since=0)
    run(sign)
    assert "to version 2 of" in old_pc.take(desk.signed.read_bytes())
    clock.now = NOW + 28 * DAY
    monkeypatch.setattr(tool.time, "time", clock)
    run(refresh)
    assert "to version 3 of" in old_pc.take(desk.signed.read_bytes())
    thief = tool.open_key(here / "patterns.key").seed
    old_pc.take(signed(database(900_000), thief))               # what a thief published before anybody noticed

    replace, sign2, new_paper = documented("If the key is stolen or lost")
    person.answer = paper
    out = run(replace)
    new_keys = printed(out)
    assert len(new_keys) == 2 and not set(new_keys) & set(old_keys) and "KEYS_EPOCH = 1" in out
    shown = len(person.seen)
    run(sign2)
    assert len(person.seen) == shown + 1 and person.text.count("NEW (") == 4        # every entry is read again
    said = old_pc.take(desk.signed.read_bytes())
    assert "to version 1 of" in said and "key that signs the patterns was replaced" in said
    for epoch in (0, 1, 2):
        with pytest.raises(patterns.PatternError):
            old_pc.take(signed(database(900_001, epoch=epoch), thief))
    assert "signs for epoch 0" in refused(tool.sign_database, here / "patterns.key", person=person)

    monkeypatch.setattr(patterns, "KEYS", new_keys)             # step 3
    assert "KEYS_EPOCH in ztmon/patterns.py is 0" in refused(tool.sign_database, here / "patterns2.key", person=person)
    monkeypatch.setattr(patterns, "KEYS_EPOCH", 1)
    run(sign2)
    came = tmp_path / "came-new.json"
    came.write_bytes(desk.shipped.read_bytes())
    new_pc = patterns.Patterns(keys=new_keys, clock=clock, came_with=came)
    assert (new_pc.database.epoch, new_pc.database.version) == (1, 2)
    assert "to version 2 of" in old_pc.take(desk.signed.read_bytes())
    clock.now = NOW + 56 * DAY
    run([*refresh[:1], sign2[1]])                               # and the refresh keeps the line for the old ones too
    for holder in (old_pc, new_pc):
        assert "to version 3 of" in holder.take(desk.signed.read_bytes())
        with pytest.raises(patterns.PatternError):
            holder.take(signed(database(900_000, epoch=1), thief))

    before = len(person.kept)
    [half] = re.findall(r"[0-9a-f]{64}", run(new_paper))
    assert tool.public_of(tool.reserve_seed(person.kept[before][1])).hex() == half and len(person.kept) == before + 1


def test_the_paper_is_the_only_way_to_a_new_key(desk):
    paths = desk.keys / "n.key", desk.keys / "n-copy.key"
    before = desk.state()
    for typed in (None, "", desk.passphrase, tool.new_letters()):
        person = Person()
        person.answer = typed
        assert "stopped" in refused(tool.replace, *paths, person, desk.files) and not person.kept
    assert desk.state() == before
    person = Person()
    person.answer = desk.paper.upper().replace("-", " ")
    public, reserve, epoch = tool.replace(*paths, person, desk.files)
    assert epoch == 1 and len({public, reserve, *map(bytes.fromhex, desk.public)}) == 4
    assert tool.open_copy(paths[1], person.kept[0][1]).switch == tool.open_key(paths[0]).switch != ""
    desk.sign(paths[0])
    assert desk.last().epoch == 1
    person.answer = desk.paper
    assert tool.replace(desk.keys / "m.key", desk.keys / "m-copy.key", person, desk.files)[2] == 2      # once more


def test_without_a_reserve_key_in_the_program_nothing_can_be_replaced(desk, monkeypatch):
    for keys in ((), desk.public[:1]):
        monkeypatch.setattr(patterns, "KEYS", keys)
        person = Person()
        assert "no reserve key" in refused(tool.replace, desk.keys / "n", desk.keys / "m", person, desk.files)
        assert not person.asked


# ------------------------------------------------- mistakes it catches
def test_a_key_that_no_program_knows_signs_nothing(desk):
    other = desk.keys / "other.key"
    tool.setup(other, desk.keys / "other-copy.key", Person())
    assert "is not the working key in KEYS" in refused(desk.sign, other) and not desk.signed.exists()
    # put in by somebody else than the reserve key of the program
    seed, line = tool.open_key(other).seed, tool.switch_line(NEXT, 1, tool.open_key(other).public)
    tool._put(desk.keys / "forged.key", tool.Key(seed, tool.public_of(seed), line), None)
    assert "did not put it in" in refused(desk.sign, desk.keys / "forged.key")
    assert "signs nothing" in refused(desk.sign, desk.copy)


def test_a_clock_that_is_wrong_is_noticed(desk):
    desk.sign()
    assert "put the clock of this PC right" in refused(desk.sign, today=NOW - 365 * DAY)
    desk.sign(today=NOW + 59 * DAY)
    assert "Is today really" not in desk.person.text
    desk.sign(today=NOW + 365 * DAY)
    assert f"Is today really {day(NOW + 365 * DAY)}?" in desk.person.text


@pytest.mark.parametrize("which", ["source", "shipped", "key", "note"])
def test_a_damaged_file_is_refused_in_words_and_not_with_a_fault_of_python(desk, which):
    """Brackets in brackets, thousands deep: Python gives up on them in a way of its own."""
    desk.sign()
    path = {"source": desk.source, "shipped": desk.shipped, "key": desk.key,
            "note": desk.keys / "patterns-last.json"}[which]
    path.write_text("[" * 100_000 + "]" * 100_000, encoding="ascii")
    before = desk.state()
    assert path.name in refused(desk.sign) and path.name in refused(desk.refresh, NOW + 28 * DAY)
    assert desk.state() == before


def test_a_field_written_twice_is_refused(desk):
    text = desk.source.read_text(encoding="ascii")
    assert text.count('"version": 1,') == 1
    desk.source.write_text(text.replace('"version": 1,', '"version": 1,\n "needs": "2.0.0",'), encoding="ascii",
                           newline="\n")
    assert "written twice" in refused(desk.sign)


@pytest.mark.parametrize("stop", ["patterns.signed.new", "patterns.json.new", "with-program.new",
                                  "patterns-last.json.new", "replace"])
def test_a_full_disk_leaves_every_file_as_it_was(desk, monkeypatch, stop):
    desk.sign()
    before = desk.state()
    real_open, real_replace = Path.open, tool.os.replace

    def full(self, mode="r", *more, **how):
        if self.name == stop and "w" in mode:
            real_open(self, mode, *more, **how).close()
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_open(self, mode, *more, **how)

    def no_replace(a, b):
        raise OSError(errno.EACCES, "Access is denied")
    monkeypatch.setattr(Path, "open", full)
    if stop == "replace":
        monkeypatch.setattr(tool.os, "replace", no_replace)
    assert "could not be written" in refused(desk.sign)
    monkeypatch.setattr(Path, "open", real_open)
    monkeypatch.setattr(tool.os, "replace", real_replace)
    assert desk.state() == before
    desk.sign()
    assert desk.last().version == 2
