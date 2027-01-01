"""Whose program answers at the port of a dashboard: compared before a page is opened. That it knows the access key does
not show it, because every program of the account can read that."""
import ctypes
import os
import socket
import subprocess
import sys
import types
import uuid
from pathlib import Path

import pytest

from ztmon import again, alive, core, loopback, remote, web
from ztmon import open as opener

if sys.platform == "win32":
    import winreg

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
HERE, EVERYWHERE = socket.inet_aton("127.0.0.1"), bytes(4)


@pytest.fixture
def board():
    """The real thing, in a key of this account that no FirewallMate looks at."""
    one = alive.Board(winreg.HKEY_CURRENT_USER, rf"SOFTWARE\FirewallMate test {uuid.uuid4()}",
                      "D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;OW)")
    yield one
    one.remove()


@pytest.fixture
def door():
    with again.ask(lambda: socket.create_server(("127.0.0.1", 0))) as one:
        yield one


@pytest.fixture
def stranger():
    """Another program that listens. Gives its number and its port."""
    one = subprocess.Popen([sys.executable, "-c", "import os, socket, time; s = socket.create_server(('127.0.0.1', 0));"
                            "print(os.getpid(), s.getsockname()[1], flush=True); time.sleep(600)"],
                           stdout=subprocess.PIPE)
    yield tuple(map(int, one.stdout.readline().split()))    # in a venv the one that was started only starts another
    one.kill()
    one.wait()
    one.stdout.close()


def test_the_process_that_wrote_itself_down_is_known_again(board):
    alive.holds(5055, board)
    assert alive.holder(5055, board) == os.getpid() and alive.holder(5056, board) == 0
    began = alive.began(os.getpid())
    # the number was given out again, to a program that began at another time; and what is damaged
    for said in (f"{os.getpid()} {began + 1}", f"{os.getpid()} 0", f"{os.getpid()}", f"-1 {began}", "", "x y",
                 f"{'9' * 30} {began}", f"\u00b2 {began}"):
        board.write(**{"port 5055": said})
        assert alive.holder(5055, board) == 0, said


def test_one_that_has_ended_holds_nothing(board):
    one = subprocess.Popen([sys.executable, "-c", "pass"])
    board.make()
    board.write(**{"port 5055": f"{one.pid} {alive.began(one.pid)}"})
    one.wait()
    assert alive.holder(5055, board) == 0       # though this test still has hold of it
    board.write(**{"port 5055": f"{one.pid} 0"})
    assert alive.holder(5055, board) == 0


def test_only_an_administrator_can_write_it_down(monkeypatch, board):
    def refused():
        raise PermissionError(13, "Access is denied")
    monkeypatch.setattr(board, "make", refused)
    alive.holds(5055, board)
    assert board.read() == {} and alive.holder(5055, board) == 0


def test_the_one_that_listens_has_to_be_the_one_written_down(board, door, stranger):
    port = door.getsockname()[1]
    me = f"{Path(remote.Windows().where(os.getpid())[0])} (process {os.getpid()})"
    assert loopback.other_at(port, board) == me             # nobody wrote anything down
    alive.holds(port, board)
    assert loopback.other_at(port, board) is None
    its_number, its_port = stranger
    alive.holds(its_port, board)                            # FirewallMate still runs, and somebody else has its port
    assert loopback.other_at(its_port, board).endswith(f" (process {its_number})")


def listening(monkeypatch, *who):
    monkeypatch.setattr(loopback, "rows", lambda family: [
        loopback.Row(state, (address, port), (bytes(4), 0), pid, 1) for state, address, port, pid in who])
    monkeypatch.setattr(loopback, "_name", lambda pid: f"p{pid}.exe")
    monkeypatch.setattr(alive, "holder", lambda port, board: 7)


@pytest.mark.parametrize("who, other", [
    ([(2, HERE, 5055, 7)], None),
    ([(2, HERE, 5055, 7), (2, EVERYWHERE, 5055, 8)], None),         # Windows gives 127.0.0.1 to the first
    ([(2, HERE, 5055, 7), (5, HERE, 5055, 8), (2, HERE, 5056, 9)], None),       # a connection, and another port
    ([(2, HERE, 5055, 7), (2, HERE, 5055, 8)], "p8.exe (process 8)"),
    ([(2, EVERYWHERE, 5055, 8)], "p8.exe (process 8)"),
    ([(2, EVERYWHERE, 5055, 7)], ""),                               # FirewallMate never listens there
    ([], ""),                                                       # it listens by IPv6, which this list has not
])
def test_who_counts_as_the_one_that_answers(monkeypatch, who, other):
    listening(monkeypatch, *who)
    assert loopback.other_at(5055) == other


def test_without_an_answer_of_windows_nobody_is_taken_for_firewallmate(monkeypatch):
    def refused(family):
        raise OSError("no")
    monkeypatch.setattr(loopback, "rows", refused)
    assert loopback.other_at(5055) == ""
    monkeypatch.setattr(remote.Windows, "where", lambda self, pid: None)
    assert loopback._name(4) == "a program that Windows does not name"


# -------------------------------------------------------------- the shortcut
@pytest.fixture
def shortcut(monkeypatch):
    shown = []
    monkeypatch.setattr(opener, "listening", lambda port, key: web.OURS)
    monkeypatch.setattr(opener, "read_key", lambda: "k" * 43)
    monkeypatch.setattr(opener, "show", lambda url, folder: shown.append(url))
    monkeypatch.setattr(opener, "lent", lambda: False)
    monkeypatch.setattr(opener, "elevated", lambda: False)
    monkeypatch.setattr(opener, "find_browser", lambda: None)
    monkeypatch.setattr(opener, "administrator", lambda: True)
    monkeypatch.setattr(core, "installed", lambda: True)
    monkeypatch.setattr(alive, "living", lambda: "")
    return shown


@pytest.mark.parametrize("name, port", [("sentinel", 5055), ("sessions", 5056)])
def test_no_page_of_another_program_is_opened_also_if_it_knows_the_key(monkeypatch, shortcut, name, port):
    asked = []
    monkeypatch.setattr(loopback, "other_at", lambda port: asked.append(port) or "C:\\x\\p.exe (process 8)")
    said = opener.open_board(name)
    assert not shortcut and asked == [port]
    assert f"on port {port}" in said and "It is: C:\\x\\p.exe (process 8)" in said and "nothing was opened" in said
    monkeypatch.setattr(loopback, "other_at", lambda port: "")
    assert "It is: not known" in opener.open_board(name) and not shortcut
    monkeypatch.setattr(loopback, "other_at", lambda port: None)
    assert opener.open_board(name) == "" and len(shortcut) == 1


@pytest.mark.parametrize("name, says", [("sentinel", "FirewallMate has port 5055"),
                                        ("sessions", "FirewallMate Active Sessions has port 5056")])
def test_firewallmate_that_does_not_answer_is_not_called_another_program(monkeypatch, shortcut, name, says):
    monkeypatch.setattr(opener, "listening", lambda port, key: web.STRANGER)
    monkeypatch.setattr(loopback, "other_at", lambda port: None)
    monkeypatch.setattr(alive, "living", lambda: "still")
    said = opener.open_board(name)
    assert said.startswith(f"{says}, but does not answer now") and "within twelve minutes" in said
    assert "Another program" not in said and "lose that program" not in said and not shortcut
    # Windows does not say who has the port, or FirewallMate could not write it down: neither is claimed
    asked = []
    monkeypatch.setattr(loopback, "other_at", lambda port: asked.append(port) or "")
    unsure = opener.open_board(name)
    assert "itself has it and does not answer now" in unsure and len(asked) == 1
    monkeypatch.setattr(opener, "administrator", lambda: False)
    assert opener.open_board(name) == unsure and len(asked) == 1 and not shortcut


@pytest.mark.parametrize("state", [web.OURS, web.STRANGER])
@pytest.mark.parametrize("living, says, never", [
    ("watching", "its alerts are not affected", "nobody watches"),
    ("still", "within twelve minutes", "not affected"),
    ("ended", "does not run now, so nobody watches this PC", "not affected"),
    ("", "then use this shortcut again.", "alerts"),        # not known, so nothing is said about it
])
def test_alerts_are_promised_only_while_firewallmate_watches(monkeypatch, shortcut, state, living, says, never):
    monkeypatch.setattr(opener, "listening", lambda port, key: state)
    monkeypatch.setattr(loopback, "other_at", lambda port: "C:\\x\\p.exe (process 8)")
    monkeypatch.setattr(alive, "living", lambda: living)
    said = " ".join(opener.open_board("sentinel").split())
    assert says in said and never not in said
    assert not shortcut


@pytest.mark.parametrize("missing", ["installed", "administrator"])
def test_where_nobody_can_write_it_down_the_key_has_to_do(monkeypatch, shortcut, missing):
    """A checkout, and a standard account, whose FirewallMate has no administrator rights."""
    monkeypatch.setattr(core if missing == "installed" else opener, missing, lambda: False)
    monkeypatch.setattr(loopback, "other_at", lambda port: "somebody")
    assert opener.open_board("sentinel") == "" and len(shortcut) == 1


@pytest.mark.parametrize("kind, elevated, administrator, lent", [
    (1, False, False, False),           # a standard account
    (1, True, True, False),             # Windows' question is switched off
    (2, True, True, True), (3, False, True, False),
    (0, False, True, False), (0, True, True, True)])        # Windows does not say
def test_who_can_be_an_administrator(monkeypatch, kind, elevated, administrator, lent):
    monkeypatch.setattr(opener, "_token_kind", lambda: kind)
    monkeypatch.setattr(opener, "elevated", lambda: elevated)
    assert (opener.administrator(), opener.lent()) == (administrator, lent)


def test_windows_says_what_kind_of_account_this_is():
    assert opener._token_kind() in (1, 2, 3)
    assert (opener._token_kind() == 2) <= bool(ctypes.windll.shell32.IsUserAnAdmin())


@pytest.mark.parametrize("installed", [True, False])
def test_both_dashboards_write_it_down_before_they_answer(monkeypatch, installed):
    did = []
    monkeypatch.setattr(core, "installed", lambda: installed)
    monkeypatch.setattr(alive, "holds", did.append)
    server = types.SimpleNamespace(run=lambda: did.append("answers"))
    monkeypatch.setattr("waitress.create_server", lambda app, **how: server)
    web.serve(None, 5056, "a socket")
    assert did == [5056] * installed + ["answers"]
