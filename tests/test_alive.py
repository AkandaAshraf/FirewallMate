"""The sign of life, and the guard that starts FirewallMate again (ztmon/alive.py)."""
import contextlib
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from ztmon import alive

if sys.platform == "win32":
    import winreg

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
ROOT = Path(__file__).resolve().parent.parent
OURS = "D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;OW)"       # so that a test without administrator rights can write
NOW = 1_800_000_000.0


@pytest.fixture
def board():
    """The real thing, in a key of this account that no FirewallMate looks at. Other files take it from here."""
    if sys.platform != "win32":
        pytest.skip("only Windows has a registry")
    one = alive.Board(winreg.HKEY_CURRENT_USER, rf"SOFTWARE\FirewallMate test {uuid.uuid4()}", OURS)
    yield one
    with contextlib.suppress(OSError):              # there only if a test found that the key is not one in memory
        winreg.DeleteKey(one.root, one.path + r"\below")
    one.remove()
    assert one.read() == {}


@pytest.fixture
def program():
    """Another program that runs until the test is over."""
    one = subprocess.Popen([sys.executable, "-c", "import time; print(1, flush=True); time.sleep(600)"],
                           stdout=subprocess.PIPE)
    one.stdout.readline()
    yield one
    one.kill()
    one.wait()
    one.stdout.close()


def ended() -> dict[str, str]:
    one = subprocess.Popen([sys.executable, "-c", "pass"])
    words = {"pid": str(one.pid), "started": str(alive.began(one.pid))}
    one.wait()
    return words


def words_of(program, seen=NOW, **other) -> dict[str, str]:
    return {"pid": str(program.pid), "started": str(alive.began(program.pid)), "signedIn": str(alive.signed_in()),
            "seen": str(seen), **other}


# ------------------------------------------------------------------ the key
def test_only_administrators_can_write_to_the_key():
    """Else any program could say that FirewallMate lives, or that it was ended on purpose."""
    given = re.findall(r"\(A;;(\w+);;;(\w+)\)", alive.RIGHTS)
    assert alive.RIGHTS.startswith("D:P(") and alive.Board().root == winreg.HKEY_LOCAL_MACHINE
    assert {who for right, who in given if right != "KR"} == {"SY", "BA"}
    assert ("KR", "OW") in given                    # who made the key could change its rights otherwise


def test_what_is_written_down_is_read_and_goes_when_the_pc_restarts(board):
    assert board.read() == {}
    with pytest.raises(OSError):
        board.write(seen="1")
    board.make()
    board.make()                                    # there already
    board.write(seen="1", why="setup")
    board.write(why=None, stood=None)
    assert board.read() == {"seen": "1"}
    with pytest.raises(OSError) as problem:         # only a key in memory refuses one that would stay on the disk
        winreg.CreateKey(board.root, board.path + r"\below")
    assert problem.value.winerror == 1021


def test_a_key_that_cannot_be_made_is_said(board):
    with pytest.raises(OSError, match="could not be prepared"):
        alive.Board(board.root, board.path, "nonsense").make()
    with pytest.raises(OSError, match="could not be made"):
        alive.Board(board.root, "x" * 300, OURS).make()


def test_a_program_that_has_ended_does_not_run_also_while_somebody_has_hold_of_it(program):
    assert alive.began(program.pid) and alive.began(os.getpid())
    pid = program.pid                               # Popen has a handle, as any other program could
    program.kill()
    program.wait()
    assert alive.began(pid) == 0


def test_when_the_account_signed_in():
    at = alive.signed_in()
    assert at == alive.signed_in() and (at == 0 or 1_500_000_000 < at <= time.time())


# ------------------------------------------------------------- the dashboard
def sign_of(board, at=NOW):
    return alive.Sign(board, lambda: at)


@pytest.fixture
def new_here(monkeypatch):
    """It was put here after the owner signed in, also where the files of this test run are older than that."""
    monkeypatch.setattr(alive, "put_here", lambda: alive.signed_in() + 60)


def test_the_first_start_has_nothing_to_tell(board, new_here):
    sign = sign_of(board)
    assert sign.begin() == []
    assert board.read() == {**sign._mine(), "seen": str(NOW)}
    sign.end()


def test_a_start_after_it_was_ended_says_from_when_to_when(board):
    board.make()
    board.write(**{**ended(), "signedIn": str(alive.signed_in()), "seen": str(NOW - 260)})
    sign = sign_of(board)
    assert sign.begin() == [alive.Gap(NOW - 260, NOW, False)]
    sign.told()
    sign.end()
    board.write(**{**ended(), "seen": str(NOW - 700), "stood": "yes"})
    sign = sign_of(board)
    assert sign.begin() == [alive.Gap(NOW - 700, NOW, True)] and "stood" not in board.read()
    sign.end()


def test_a_clock_that_was_set_back_gives_no_time_that_ends_before_it_begins(board):
    board.make()
    board.write(**{**ended(), "signedIn": str(alive.signed_in()), "seen": str(NOW + 3600)})
    sign = sign_of(board)
    assert sign.begin() == [alive.Gap(NOW + 3600, NOW + 3600, False)]
    sign.end()


def where_it_stands(file):
    """What Python wrote into it. It writes in small pieces, so a file that is no longer empty can lack the rest."""
    limit, text = time.monotonic() + 60, ""
    while "Thread 0x" not in text and time.monotonic() < limit:
        time.sleep(0.02)
        text = file.read_text(encoding="utf-8")
    return text


def test_the_file_for_a_standstill_can_come_after_the_first_sign(board, tmp_path, monkeypatch):
    monkeypatch.setattr(alive, "STILL", alive.BEAT + 0.3)
    file = tmp_path / "still.txt"
    file.write_text("of the last time", encoding="utf-8")
    with file.open("a+", encoding="utf-8") as where:
        sign = sign_of(board)
        sign.begin()
        sign.write_where(where)
        assert "last time" not in file.read_text(encoding="utf-8")
        assert "Thread 0x" in where_it_stands(file)
        sign.end()
        then = file.stat().st_size
        sign.write_where(where)                 # it ended before the file was there
        time.sleep(0.6)
        assert file.stat().st_size == then


CAME_HERE = NOW - 400


@pytest.mark.parametrize("words, told", [
    ({"tried": NOW - 5}, True),
    ({"tried": NOW - 5, "signedIn": "5.0", "seen": NOW - 90_000}, True),        # words of an earlier sign-in
    ({"tried": NOW - 5, "signedIn": "5.0", "seen": NOW - 90_000, "why": "owner", "stopped": NOW - 80_000}, True),
    ({"tried": NOW - 5, "why": "setup", "stopped": NOW - 300}, False),          # an update since then
    ({"tried": NOW - 90_000}, True), ({"tried": "x"}, True), ({}, True),        # somebody else started it, and late
    ({"tried": NOW - 5, "seen": NOW - 90, "signedIn": CAME_HERE}, False)])      # it gave a sign: told from that one on
def test_a_late_start_with_no_sign_since_the_sign_in_is_told(board, monkeypatch, words, told):
    monkeypatch.setattr(alive, "signed_in", lambda: CAME_HERE)
    monkeypatch.setattr(alive, "put_here", lambda: NOW - 1_000_000)
    board.make()
    board.write(**{name: str(word) for name, word in words.items()})
    sign = sign_of(board)
    gaps = sign.begin()
    sign.end()
    assert gaps == ([alive.Gap(CAME_HERE, NOW, False, True)] if told else
                    [alive.Gap(NOW - 90, NOW, False)] if "seen" in words else [])


def test_the_start_by_windows_itself_is_no_gap(board, monkeypatch):
    monkeypatch.setattr(alive, "put_here", lambda: NOW - 1_000_000)
    for ago, told in ((1, 0), (alive.SIGN_IN - 1, 0), (alive.SIGN_IN, 1)):
        monkeypatch.setattr(alive, "signed_in", lambda ago=ago: NOW - ago)
        sign = sign_of(board)
        assert len(sign.begin()) == told, ago
        sign.end()
        board.remove()


def test_who_ends_it_again_before_it_was_told_does_not_make_a_long_time_short(board):
    board.make()
    came = str(alive.signed_in())
    board.write(**ended(), signedIn=came, seen=str(NOW - 14_400))
    first = sign_of(board)
    assert first.begin() == [alive.Gap(NOW - 14_400, NOW, False)]
    first.end()
    board.write(**ended())                                          # a second later, before anything was shown
    second = sign_of(board, NOW + 3)
    assert second.begin() == [alive.Gap(NOW - 14_400, NOW + 3, False)]
    second.told()
    second.end()
    assert "untold" not in board.read()
    board.write(**ended(), why="owner", stopped=str(NOW + 4))
    third = sign_of(board, NOW + 5)
    assert third.begin() == []
    third.end()


def test_what_was_not_told_is_told_later_and_apart_from_the_next_time(board, program):
    """Also after it was stopped on purpose, but not after another sign-in, and a second copy leaves it alone."""
    board.make()
    came, gap = str(alive.signed_in()), alive.Gap(NOW - 9000, NOW - 8000, True)
    board.write(**ended(), signedIn=came, seen=str(NOW - 500), untold=str(gap))
    sign = sign_of(board)
    both = [gap, alive.Gap(NOW - 500, NOW, False)]
    assert sign.begin() == both
    sign.end()
    board.write(**ended(), why="setup", stopped=str(NOW))
    sign = sign_of(board, NOW + 30)
    assert sign.begin() == both
    sign.end()
    before = board.read()["untold"]
    board.write(pid=str(program.pid), started=str(alive.began(program.pid)))
    sign = sign_of(board)
    assert sign.begin() == [] and board.read()["untold"] == before
    sign.end()
    board.write(**ended(), signedIn="5.0")
    sign = sign_of(board)
    assert alive.Gap(NOW - 9000, NOW - 8000, True) not in sign.begin() and before not in str(board.read())
    sign.end()
    assert alive._untold({"untold": f"x;1 2;{gap};1 2 3 4 5"}) == [gap]


def test_an_update_covers_no_longer_time_than_one_takes(board):
    board.make()
    for after, told in ((alive.BY_SETUP - 1, 0), (alive.BY_SETUP, 1)):
        board.write(**ended(), signedIn=str(alive.signed_in()), seen=str(NOW - 20), untold=None)
        alive.say_stopped("setup", board, NOW)
        sign = sign_of(board, NOW + after)
        assert sign.begin() == [alive.Gap(NOW - 20, NOW + after, False)] * told
        sign.end()


@pytest.mark.parametrize("came, put", [(CAME_HERE, CAME_HERE + 60), (0.0, NOW - 1_000_000)])
def test_the_first_start_after_the_install_is_no_gap(board, monkeypatch, came, put):
    """The guard can come between its own registration and the first sign. And Windows may not say when it was."""
    monkeypatch.setattr(alive, "signed_in", lambda: came)
    monkeypatch.setattr(alive, "put_here", lambda: put)
    board.make()
    board.write(tried=str(NOW - 5))
    sign = sign_of(board)
    assert sign.begin() == []
    sign.end()


def test_when_the_program_was_put_here(monkeypatch):
    assert 1_500_000_000 < alive.put_here() <= time.time()
    monkeypatch.setattr(alive, "__file__", str(ROOT / "not-there.py"))
    assert alive.put_here() == 0.0


def test_after_the_end_nothing_is_written_down_as_a_standstill(board, tmp_path, monkeypatch):
    monkeypatch.setattr(alive, "STILL", alive.BEAT + 0.3)
    with (tmp_path / "still.txt").open("a+", encoding="utf-8") as where:
        sign = sign_of(board)
        sign.begin(where)
        assert "Thread 0x" in where_it_stands(tmp_path / "still.txt")       # it does write
        sign._where_it_stands()
        sign.end()
        then = (tmp_path / "still.txt").read_text(encoding="utf-8")
        time.sleep(0.6)
        assert (tmp_path / "still.txt").read_text(encoding="utf-8") == then


@pytest.mark.parametrize("why", ["setup", "owner", "another sign-in", "a second copy", "damaged"])
def test_a_start_that_has_a_reason_says_nothing(board, program, new_here, why):
    board.make()
    board.write(**{**ended(), "signedIn": str(alive.signed_in()), "seen": str(NOW - 260)})
    if why in ("setup", "owner"):
        alive.say_stopped(why, board, NOW - 250)
    elif why == "another sign-in":
        board.write(signedIn="5.0")
    elif why == "a second copy":
        board.write(**words_of(program, NOW - 5))
    else:
        board.write(seen="yesterday")
    sign = sign_of(board)
    assert sign.begin() == [] and "why" not in board.read()
    sign.end()


def test_who_ends_the_first_start_after_an_update_does_not_go_unnoticed(board):
    """The update has said that it is over, so what comes after it is no part of it any more."""
    for ago, told in ((5, False), (alive.SIGN_IN - 1, False), (alive.SIGN_IN, True), (400, True), (90_000, True)):
        board.make()
        board.write(**{**ended(), "signedIn": str(alive.signed_in()), "seen": str(NOW - ago - 60)})
        alive.say_stopped(alive.SETUP, board, NOW - ago - 50)
        alive.say_stopped(alive.STARTED, board, NOW - ago)
        sign = sign_of(board)
        assert sign.begin() == ([alive.Gap(NOW - ago - 60, NOW, False)] if told else []), ago
        assert "why" not in board.read() and "stopped" not in board.read()
        sign.end()
        board.remove()


def test_without_administrator_rights_it_does_without(monkeypatch, board):
    def refused():
        raise PermissionError(13, "Access is denied")
    monkeypatch.setattr(board, "make", refused)
    sign = sign_of(board)
    assert sign.begin() == [] and sign._thread is None
    sign.end(on_purpose=True)
    assert board.read() == {}


def test_the_sign_is_given_again_and_again(board, monkeypatch):
    monkeypatch.setattr(alive, "BEAT", 0.02)
    clock = iter(range(1_800_000_000, 1_900_000_000))
    sign = alive.Sign(board, lambda: float(next(clock)))
    sign.begin()
    first, limit = board.read()["seen"], time.monotonic() + 60
    while board.read()["seen"] == first and time.monotonic() < limit:
        time.sleep(0.01)
    assert float(board.read()["seen"]) > float(first)
    board.remove()                                          # and what is lost is made again
    while "pid" not in board.read() and time.monotonic() < limit:
        time.sleep(0.01)
    assert board.read()["pid"] == str(os.getpid())
    monkeypatch.setattr(alive, "BEAT", 30.0)
    sign.end(on_purpose=True)
    assert board.read()["why"] == "owner"


def test_no_fault_ends_the_signs(board, monkeypatch):
    monkeypatch.setattr(alive, "BEAT", 0.02)
    sign, tries, limit = sign_of(board), [], time.monotonic() + 60

    def fails(mine):
        tries.append(mine)
        raise [ValueError, MemoryError, OSError][len(tries) % 3]
    monkeypatch.setattr(sign, "beat", fails)
    sign.begin()
    while len(tries) < 4 and time.monotonic() < limit:
        time.sleep(0.01)
    sign.end()
    assert len(tries) >= 4


def test_whether_it_watches_is_said_only_as_far_as_it_is_known(board, program):
    def living():
        return alive.living(board, lambda: NOW)
    assert living() == ""                                   # an account without administrator rights writes nothing
    board.make()
    board.write(tried=str(NOW))
    assert living() == ""
    # "still" too if the clock was set back: nothing is promised until the next sign
    for ago, said in ((0, "watching"), (3 * alive.BEAT, "watching"), (3 * alive.BEAT + 1, "still"),
                      (alive.STILL + 1, "still"), (-3600, "still")):
        board.write(**words_of(program, NOW - ago))
        assert living() == said, ago
    board.write(**ended(), seen=str(NOW))
    assert living() == "ended"


def test_an_update_begins_the_guards_notes_anew(board):
    """What could not be started before the update says nothing about what comes after it."""
    board.make()
    board.write(tried=str(NOW - 50), told=str(NOW - 50))
    alive.say_stopped("setup", board, NOW)
    assert board.read() == {"why": "setup", "stopped": str(NOW)}


def test_what_was_to_be_stopped_and_still_runs_is_watched_over_again(board):
    sign = sign_of(board)
    sign.begin()
    alive.say_stopped("owner", board, NOW - 10)
    sign.beat(sign._mine())
    assert board.read()["why"] == "owner"                   # it may be about to end
    alive.say_stopped("owner", board, NOW - 1000)
    sign.beat(sign._mine())
    assert "why" not in board.read() and "stopped" not in board.read()
    board.write(pid="5")                                    # a second copy began here and has left
    sign.beat(sign._mine())
    assert board.read()["pid"] == str(os.getpid())
    sign.end()


# ----------------------------------------------------------------- the guard
CAME = NOW - 9000


@pytest.mark.parametrize("words, came, what", [
    ({}, CAME, "start"), ({}, NOW - 60, ""),                                    # Windows is about to start it
    ({"pid": "x", "started": "1"}, CAME, "start"), ({"pid": "-4"}, CAME, "start"),
    ({"why": "setup", "stopped": str(NOW - 100)}, CAME, ""),
    ({"why": "setup", "stopped": str(NOW - 1000)}, CAME, "start"),
    ({"why": "setup", "stopped": str(NOW + 1000)}, CAME, "start"), ({"why": "setup"}, CAME, "start"),
    ({"why": "started", "stopped": str(NOW - alive.SIGN_IN + 1)}, CAME, ""),     # an update has just started it
    ({"why": "started", "stopped": str(NOW - alive.SIGN_IN)}, CAME, "start"),
    ({"why": "owner", "stopped": str(NOW - 5000), "signedIn": str(CAME)}, CAME, ""),
    ({"why": "owner", "stopped": str(NOW - 5000), "signedIn": "5.0"}, CAME, "start"),
    ({"why": "nonsense", "stopped": str(NOW)}, CAME, "start")])
def test_when_it_is_started_again(words, came, what):
    assert alive.needed(words, NOW, came) == what


def test_one_that_runs_is_left_alone_while_it_gives_signs(program):
    assert alive.needed(words_of(program, NOW - 40), NOW, CAME) == ""
    assert alive.needed(words_of(program, NOW + 4000), NOW, CAME) == ""         # the clock was put back
    assert alive.needed(words_of(program, NOW - 400), NOW, CAME) == "still"
    assert alive.needed(words_of(program, NOW - 40, started="7"), NOW, CAME) == "start"     # its number is used again


class Around:
    """What the guard has around it: a clock that only moves when it waits, and a start that is only counted."""

    def __init__(self, board, meanwhile=lambda: None, now=NOW, shown=True):
        self.now, self.starts, self.meanwhile = now, 0, meanwhile
        self.said, self.shown = 0, shown
        self.what = alive.guard(self.say, board, lambda: self.now, self.wait, self.start)

    def say(self):
        self.said += 1
        return self.shown

    def wait(self, seconds):
        self.now += seconds
        self.meanwhile()

    def start(self):
        self.starts += 1
        return True


def test_the_guard_starts_what_does_not_run_and_leaves_what_runs(board, program):
    one = Around(board)
    assert (one.what, one.starts) == ("start", 1)
    board.make()
    board.write(**words_of(program, NOW - 3))
    one = Around(board)
    assert (one.what, one.starts, one.now) == ("", 0, NOW)
    assert program.poll() is None


def test_the_guard_says_when_its_start_came_to_nothing(board, program):
    def looks(after, **how):
        one = Around(board, now=NOW + after, **how)
        assert one.starts == 1                          # it goes on trying
        return one.what, one.said
    assert looks(0) == ("start", 0)
    assert looks(300, shown=False) == ("in vain", 1)
    assert looks(600) == ("in vain", 1)                 # Windows did not show it: once more
    assert looks(900) == ("in vain", 0)
    assert looks(600 + alive.AGAIN - 1) == ("in vain", 0) and looks(601 + alive.AGAIN) == ("in vain", 1)
    assert looks(300) == ("in vain", 1)                 # the clock was put back
    sign = alive.Sign(board, lambda: NOW)
    sign.begin()                                        # it starts, and ends again at once
    sign.end()
    board.write(started="7")
    assert looks(600) == ("in vain", 0)
    sign.begin()
    sign.beat(sign._mine())                             # and now it runs
    sign.end()
    assert not {"tried", "told"} & set(board.read())
    board.write(started="7")
    assert looks(900) == ("start", 0)


def test_the_guard_makes_its_note_before_it_starts_another(board):
    """After it the note would stay, if the other one was quicker, and be read as a start that came to nothing."""
    seen = []
    assert alive.guard(lambda: True, board, lambda: NOW, run=lambda: seen.append(board.read()) or True) == "start"
    assert "tried" in seen[0]


def test_without_the_right_to_write_it_down_the_guard_claims_nothing(board, monkeypatch):
    """It cannot know then whether FirewallMate runs, and would say so every five minutes."""
    def refused(*_, **__):
        raise PermissionError
    monkeypatch.setattr(alive.Board, "make", refused)
    for _ in range(3):
        one = Around(board)
        assert (one.what, one.starts, one.said) == ("start", 1, 0)


def test_what_the_guard_says(monkeypatch):
    import guard
    from ztmon import confirm, threat
    said = []
    monkeypatch.setattr(threat, "toast", lambda title, text: said.append((title, text)) or True)
    assert guard.tell()
    [(title, text)] = said
    assert "FirewallMate does not run" in title and "Nobody watches this PC" in text and "Restart the PC" in text
    # where Windows shows none, a window, and it is over before Windows ends the guard
    windows = []
    monkeypatch.setattr(threat, "toast", lambda title, text: False)
    for read in (True, False):
        monkeypatch.setattr(confirm, "tell", lambda *said, read=read: windows.append(said) or read)
        assert guard.tell() is read
    assert windows == [("FirewallMate does not run", text, 45)] * 2 and alive.GRACE + 60 + 20 + 45 < 240


def test_the_guard_ends_one_that_stands_still(board, program):
    board.make()
    board.write(**words_of(program, NOW - 3600))
    one = Around(board)
    assert (one.what, one.starts) == ("still", 1) and one.now == NOW + alive.GRACE
    assert program.wait(30) == 1 and board.read()["stood"] == "yes"


@pytest.mark.parametrize("then", ["a sign", "another one", "an update"])
def test_the_guard_gives_a_pc_that_slept_a_moment(board, program, then):
    board.make()
    board.write(**words_of(program, NOW - 3600))
    change = {"a sign": {"seen": str(NOW + 5)}, "another one": {"started": "7"},
              "an update": {"why": "setup", "stopped": str(NOW)}}[then]
    one = Around(board, lambda: board.write(**change))
    assert (one.what, one.starts) == ("", 0) and program.poll() is None and "stood" not in board.read()


def test_only_the_program_that_was_meant_is_ended(program):
    """Between the look and the end its number can have gone to another program."""
    assert alive.began(program.pid, end=True, started=12345) and program.poll() is None
    assert alive.began(0, end=True) == 0


@pytest.mark.parametrize("code, went", [(0, True), (1, False)])
def test_the_start_is_left_to_windows(monkeypatch, code, went):
    ran = []
    monkeypatch.setattr(alive.subprocess, "run",
                        lambda command, **how: ran.append(command) or subprocess.CompletedProcess(command, code))
    assert alive.start() is went
    [[path, *rest]] = ran
    assert path.lower().endswith(r"\system32\schtasks.exe") and rest == ["/Run", "/TN", r"\FirewallMate"]


@pytest.mark.parametrize("problem", [subprocess.TimeoutExpired("schtasks", 60), PermissionError()])
def test_a_start_that_fails_does_not_end_the_guard(monkeypatch, problem):
    def fails(*_, **__):
        raise problem
    monkeypatch.setattr(alive.subprocess, "run", fails)
    assert alive.start() is False


# --------------------------------------------------------- all of it together
STANDS = """
import re, sys, winreg
from pathlib import Path
sys.path.insert(0, {root!r})
from ztmon import alive
alive.BEAT, alive.STILL = 0.2, 2.0
sign = alive.Sign(alive.Board(winreg.HKEY_CURRENT_USER, {path!r}, {rights!r}))
where = open({file!r}, "a+", encoding="utf-8")
sign.begin(where)
print("runs", flush=True)
sys.stdin.readline()
re.match(r"(a|aa)+$", "a" * 90 + "b")       # nothing else in this program runs any more
"""


def test_a_program_in_which_nothing_runs_any_more_is_noticed_and_ended(board, tmp_path, monkeypatch):
    monkeypatch.setattr(alive, "SIGN_IN", 0.0)      # the guard waits after a sign-in, and a test PC can be a minute old
    file = tmp_path / "stands-still.txt"
    code = STANDS.format(root=str(ROOT), path=board.path, rights=OURS, file=str(file))
    with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as one:
        try:
            assert one.stdout.readline().strip() == b"runs"
            one.stdin.write(b"\n")
            one.stdin.flush()
            # On a slow PC it writes where it stands also before that, and then goes on: so wait until it really stands
            limit, seen, since = time.monotonic() + 120, "", time.monotonic()
            while time.monotonic() < limit and not (file.stat().st_size and time.monotonic() - since > 5):
                if (sign := board.read()["seen"]) != seen:
                    seen, since = sign, time.monotonic()
                time.sleep(0.1)
            starts = []
            what = alive.guard(lambda: False, board, clock=lambda: float(seen) + alive.STILL + 1,
                               wait=lambda seconds: time.sleep(2), run=lambda: starts.append(1) or True)
            assert what == "still" and starts == [1] and one.wait(30) == 1
            assert board.read()["seen"] == seen and board.read()["stood"] == "yes"
        finally:
            one.kill()
    said = file.read_text(encoding="utf-8")
    assert "Thread 0x" in said and re.search(r'"<string>", line [0-9]+ in <module>', said)
