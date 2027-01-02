"""The real server on a real socket, and what happens when the program on
the port is not the dashboard at all.

A stand-in listener plays the other program. It records every byte it is
sent, so the tests can show that the key never reaches it.
"""
import contextlib
import json
import os
import re
import socket
import tempfile
import threading
import time
import urllib.error
import urllib.request

import pytest
from flask import Flask, jsonify
from patience import says
from stand_in import HELPER_KEY, IMPOSTORS, KEY, Stranger, assert_nothing_secret_reached, http, nonce_of

import advisor
from ztmon import again, web


@pytest.fixture
def stranger():
    made = []

    def start(respond):
        made.append(Stranger(respond))
        return made[-1]
    yield start
    for one in made:
        one.close()


@pytest.fixture
def key_on_disk():
    web.key_path().write_text(KEY, encoding="ascii")
    web.helper_key_path().write_text(HELPER_KEY, encoding="ascii")
    yield KEY
    for path in (web.key_path(), web.helper_key_path()):
        path.unlink(missing_ok=True)


@pytest.mark.parametrize("name", sorted(IMPOSTORS))
def test_a_program_that_cannot_prove_it_holds_the_key_is_a_stranger(stranger, key_on_disk, name):
    listener = stranger(IMPOSTORS[name])
    assert web.challenge(listener.port, KEY, timeout=0.5) == web.STRANGER
    if name != "silence":
        assert web.already_serving(listener.port) == web.STRANGER
    listener.wait_for(1)
    assert_nothing_secret_reached(listener)


def test_the_stand_in_would_pass_if_it_had_the_key(stranger):
    """The check on the check: the same stand-in, given the key, is accepted."""
    listener = stranger(lambda req: http("200 OK", web.hello_answer(KEY, listener.port, nonce_of(req))))
    assert says(listener.port, KEY) == web.OURS
    assert web.challenge(listener.port, "another-key-" + "x" * 31) == web.STRANGER


@pytest.mark.parametrize("name", ["a fixed answer", "a login page", "a refusal", "the right key for another port",
                                  "the helper's key for another port"])
def test_the_advisor_sends_a_stranger_nothing(stranger, key_on_disk, name):
    listener = stranger(IMPOSTORS[name])
    with pytest.raises(advisor.AdvisorError, match="was not sent"):
        advisor._api(listener.port, "/api/state")
    with pytest.raises(advisor.AdvisorError, match="something other than FirewallMate"):
        advisor._api(listener.port, "/api/advice", {"text": "PRIVATE-NOTE-FOR-THE-DASHBOARD"})
    with pytest.raises(advisor.AdvisorError):
        advisor._api(listener.port, "/api/advice", method="DELETE")
    listener.wait_for(3)
    assert len(listener.received) == 3
    assert_nothing_secret_reached(listener, b"PRIVATE-NOTE", b"/api/")


def test_the_advisor_takes_only_the_proof_made_with_its_own_key(stranger, key_on_disk):
    """The check on the check, and the right key used for another purpose."""
    right = stranger(lambda req: http("200 OK", web.hello_answer(HELPER_KEY, right.port, nonce_of(req), helper=True)
                                      if b"/hello" in req else "{}"))
    assert advisor._api(right.port, "/api/state") == {}
    wrong = stranger(lambda req: http("200 OK", web.hello_answer(KEY, wrong.port, nonce_of(req))))
    with pytest.raises(advisor.AdvisorError, match="was not sent"):
        advisor._api(wrong.port, "/api/state")
    assert_nothing_secret_reached(wrong)


@pytest.mark.parametrize("payload", [None, {"text": "PRIVATE-NOTE-FOR-THE-DASHBOARD"}], ids=["reading", "telling"])
@pytest.mark.parametrize("status", ["301 Moved", "302 Found", "303 See Other", "307 Again", "308 For Good"])
def test_the_advisor_follows_nobody_to_another_address(stranger, key_on_disk, status, payload):
    """Its key goes to the port that has just proved itself, and what another one says is not the dashboard's word."""
    elsewhere = stranger(lambda req: http("200 OK", '{"events": []}'))

    def respond(req):
        if b"/hello?" in req:
            return http("200 OK", web.hello_answer(HELPER_KEY, right.port, nonce_of(req), helper=True))
        return (f"HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:{elsewhere.port}/api/state\r\n"
                "Content-Length: 0\r\nConnection: close\r\n\r\n").encode()
    right = stranger(respond)
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor._api(right.port, "/api/advice" if payload else "/api/state", payload)
    assert elsewhere.received == []
    assert right.everything.count(HELPER_KEY.encode()) == 1


def test_the_advisor_says_so_when_nothing_is_listening(key_on_disk):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        again.ask(lambda: sock.bind(("127.0.0.1", 0)))
        port = sock.getsockname()[1]
    with pytest.raises(advisor.AdvisorError, match="nothing is listening"):
        advisor._api(port, "/api/state")


# --------------------------------------------------------- the real server
class Live:
    def __init__(self):
        app = Flask("live")
        self.asked = 0

        @app.route("/")
        def index():
            return "dashboard"

        @app.route("/api/state")
        def state():
            self.asked += 1
            return jsonify({"ok": True})

        @app.route("/api/events")
        def events():
            return jsonify({"events": ["x" * 1000] * 5000})

        @app.route("/api/page")
        def page():
            return jsonify({"page": "x" * 130_000})     # as large as our largest file

        @app.route("/api/echo", methods=["POST"])
        def echo():
            return jsonify({"ok": True})

        self.sock = web.listen_socket(0)
        self.port = self.sock.getsockname()[1]
        self.base = f"http://127.0.0.1:{self.port}"
        web.protect(app, self.port, key=KEY)
        threading.Thread(target=web.serve, args=(app, self.port, self.sock), daemon=True).start()
        deadline = time.time() + 20
        while web.challenge(self.port, KEY) != web.OURS:
            assert time.time() < deadline, "the server never came up"
            time.sleep(0.1)

    def request(self, path, headers=None, timeout=10):
        req = urllib.request.Request(self.base + path, headers=headers or {})
        opener = again.opener(urllib.request.ProxyHandler({}), _NoRedirect())
        try:
            with opener.open(req, timeout=timeout) as resp:
                return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, err.headers, err.read().decode()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@pytest.fixture(scope="module")
def live():
    return Live()       # a daemon thread: it ends with the test run


def test_the_real_server_answers_the_challenge_and_only_for_its_own_port_and_key(live):
    assert says(live.port, KEY) == web.OURS
    assert web.challenge(live.port, "k" * 43) == web.STRANGER
    status, _, body = live.request(f"/hello?n={'ab' * 16}")
    assert status == 200 and body == web.hello_answer(KEY, live.port, "ab" * 16)
    assert body != web.hello_answer(KEY, live.port + 1, "ab" * 16)
    assert live.request("/hello?n=short")[0] == 400
    assert live.request("/")[0] == 401 and live.request("/api/state")[0] == 401


def test_a_ticket_signs_in_over_real_http_once(live):
    status, headers, _ = live.request(f"/?t={web.make_ticket(KEY, live.port)}")
    assert status == 302 and re.match(r"/[0-9a-f]{32}/#page=", headers["Location"])
    page = {web.PAGE_HEADER: headers["Location"].partition("=")[2]}
    cookie = headers["Set-Cookie"].split(";")[0]
    assert KEY not in headers["Set-Cookie"]
    assert live.request("/api/state", headers={"Cookie": cookie, **page})[0] == 200
    assert live.request("/api/state", headers={"Cookie": f"zts_{live.port}=planted; {cookie}", **page})[0] == 200
    assert live.request("/api/state", headers={web.HEADER: KEY})[0] == 200
    assert live.request(f"/?k={KEY}")[0] == 401


def test_a_ticket_made_before_the_server_took_the_port_is_refused_over_real_http(live):
    since = time.monotonic() - web._bound_at[live.port][1]
    assert since >= 0
    stale = web.make_ticket(KEY, live.port, now=time.time() - since - 0.5)
    assert live.request(f"/?t={stale}")[0] == 401


def test_a_large_answer_is_not_put_into_a_file(live, monkeypatch):
    """The dashboard has administrator rights, and the folder for temporary files is one that others can choose."""
    made, real = [], tempfile.TemporaryFile
    monkeypatch.setattr(tempfile, "TemporaryFile", lambda *args, **more: made.append(args) or real(*args, **more))
    status, _, body = live.request("/api/events", headers={web.HEADER: KEY}, timeout=60)
    assert status == 200 and len(body) > 4 * 2**20 and json.loads(body)["events"][-1] == "x" * 1000
    assert made == []


def test_nothing_else_can_bind_the_port_while_it_is_served(live):
    """The usual server setting lets a second socket join the same address
    and take the port over. Ours must not."""
    for reuse in (True, False):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as second:
            if reuse:
                second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError):
                second.bind(("127.0.0.1", live.port))
    with pytest.raises(OSError):
        web.listen_socket(live.port)
    assert says(live.port, KEY) == web.OURS              # and it is still ours


@pytest.mark.skipif(os.name != "nt", reason="SO_EXCLUSIVEADDRUSE is a Windows option")
def test_the_listening_socket_stays_exclusive_after_the_server_has_it(live):
    # waitress asks for address sharing on every socket it is handed; on an
    # exclusively bound one that request must have changed nothing
    assert live.sock.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE) == 1
    assert live.sock.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR) == 0


@pytest.mark.skipif(os.name != "nt", reason="shows the Windows behaviour the exclusive socket prevents")
def test_the_usual_server_socket_really_can_be_joined():
    """Why the test above matters: without the exclusive option the second
    bind succeeds. If Windows ever changes this, the comment in web.py is stale."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as first, \
            socket.socket(socket.AF_INET, socket.SOCK_STREAM) as second:
        first.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        again.ask(lambda: first.bind(("127.0.0.1", 0)))
        first.listen(1)
        second.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        second.bind(("127.0.0.1", first.getsockname()[1]))


def test_many_questions_at_once_on_a_connection_get_one_answer(live):
    """Else a program that asks for page files and never fetches them holds hundreds of files open for each
    connection, until this process can open none, and then nothing is watched any more."""
    before = live.asked
    one = f"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1:{live.port}\r\n{web.HEADER}: {KEY}\r\n\r\n".encode()
    with again.connection(("127.0.0.1", live.port), timeout=10) as sock:
        sock.sendall(one * 40)
        came = b""
        with contextlib.suppress(ConnectionError):          # it is closed with questions still unread
            while part := sock.recv(65536):
                came += part
    assert live.asked - before == came.count(b"HTTP/1.1 200") == 1
    # one after the other on the same connection is what browsers do, and goes on
    with again.connection(("127.0.0.1", live.port), timeout=10) as sock:
        for _ in range(5):
            sock.sendall(one)
            came = b""
            while not came.endswith(b"}\n"):
                came += sock.recv(65536)
            assert came.startswith(b"HTTP/1.1 200")
    assert live.asked - before == 6


# ------------------------------------------------- who closes after a large answer
@pytest.fixture(scope="module")
def ending():
    """A server of its own, and what it has open."""
    import waitress
    made, real = [], waitress.create_server
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(waitress, "create_server", lambda *args, **more: made.append(real(*args, **more)) or made[0])
        here = Live()
    here.server = made[0]
    return here


SOON = 10       # seconds. Less than after which the server drops any silent connection, which would hide a fault here


def soon(true) -> bool:
    assert SOON < web.CHANNEL_SECONDS
    until = time.monotonic() + SOON
    while not true() and time.monotonic() < until:
        time.sleep(0.02)
    return true()


def settled(ending, connections: int) -> bool:
    """So many connections are open now, or soon."""
    return soon(lambda: len(ending.server.active_channels) == connections)


def question(ending, path: str, last: bool = True) -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{ending.port}\r\n{web.HEADER}: {KEY}\r\n"
            + "Connection: close\r\n" * last + "\r\n").encode()


def the_answer(sock) -> int:
    """Reads one whole answer, and not further. How long it was."""
    came = b""
    while b"\r\n\r\n" not in came:
        part = sock.recv(65536)
        assert part, "closed before there was an answer"
        came += part
    head, _, body = came.partition(b"\r\n\r\n")
    size = int(re.search(rb"Content-Length: (\d+)", head)[1])
    left = size - len(body)
    while left:
        part = sock.recv(left)
        assert part, f"closed with {left} bytes of the answer missing"
        left -= len(part)
    return size


def asked(ending, path: str):
    """A connection that has its whole answer, after which the server was to close it."""
    sock = again.connection(("127.0.0.1", ending.port), timeout=SOON)
    sock.sendall(question(ending, path))
    the_answer(sock)
    return sock


def keep_asking(sock, what: bytes, seconds: float) -> None:
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        sock.sendall(what)
        time.sleep(0.01)


def test_after_a_large_answer_the_other_side_closes_first(ending, monkeypatch):
    """Closed by us at once, its last part never arrives on a PC whose security program passes it on late."""
    monkeypatch.setattr(web, "GOODBYE_SECONDS", 600)
    assert settled(ending, 0)
    with asked(ending, "/api/page") as sock:
        sock.settimeout(1.5)
        with pytest.raises(TimeoutError):           # nothing more, and not closed either
            sock.recv(1)
        assert len(ending.server.active_channels) == 1
    assert settled(ending, 0), "the other side has closed, and the server has not noticed"


def test_the_server_rests_while_it_waits(ending, monkeypatch):
    """Else it would use a whole processor core for as long."""
    monkeypatch.setattr(web, "GOODBYE_SECONDS", 600)
    with asked(ending, "/api/page"):
        assert settled(ending, 1)
        [waiting] = ending.server.active_channels.values()
        assert soon(lambda: waiting.until)
        rounds, kind = [], type(waiting)
        looked, wrote = kind.readable, kind.handle_write
        monkeypatch.setattr(kind, "readable", lambda self: rounds.append("readable") or looked(self))
        monkeypatch.setattr(kind, "handle_write", lambda self: rounds.append("handle_write") or wrote(self))
        time.sleep(1.5)
        assert 1 <= rounds.count("readable") <= 20 and rounds.count("handle_write") <= 1, len(rounds)


def test_it_waits_also_if_the_end_is_marked_while_the_last_part_is_sent():
    """Two threads: one answers and then marks the connection as one to close, the other sends."""
    kind = web._one_request_at_a_time()
    one, closed = kind.__new__(kind), []
    one.requests, one.connected, one.will_close, one.total_outbufs_len = [], True, False, 1

    def last_part(do_close=True) -> bool:
        one.total_outbufs_len, one.close_when_flushed = 0, True
        return True
    one._flush_some, one.handle_close = last_part, lambda: closed.append(True)
    one.said = web.LARGE_ANSWER + 1
    one.handle_write()
    assert not closed and one.until > time.monotonic() and one.readable() and not one.writable()
    one.until = time.monotonic() - 1
    assert one.writable()
    one.handle_write()
    assert closed == [True]
    one.said, one.until, one.will_close, one.total_outbufs_len = web.LARGE_ANSWER, 0.0, False, 1
    one.handle_write()
    assert closed == [True, True]               # a small one at once


def test_a_small_answer_is_closed_at_once(ending, monkeypatch):
    """Our own question to a port reads until the other side closes: the shortcuts and the start of the watch wait
    for it. Also on a connection that has had a large answer before."""
    monkeypatch.setattr(web, "GOODBYE_SECONDS", 600)
    with asked(ending, "/api/state") as sock:
        assert sock.recv(1) == b""
    with again.connection(("127.0.0.1", ending.port), timeout=SOON) as sock:
        sock.sendall(question(ending, "/api/page", last=False))
        assert the_answer(sock) > web.LARGE_ANSWER
        sock.sendall(question(ending, "/api/state"))
        the_answer(sock)
        assert sock.recv(1) == b""
    assert web.REPLY_LIMIT <= web.LARGE_ANSWER      # the longest answer that our own question reads


def test_nobody_can_make_the_server_wait_longer(ending, monkeypatch):
    """Neither by staying silent nor by sending more, and what is sent gets no answer."""
    assert 1 <= web.GOODBYE_SECONDS <= 3 < web.CHANNEL_SECONDS
    monkeypatch.setattr(web, "GOODBYE_SECONDS", 0.3)
    with asked(ending, "/api/page") as sock:
        assert sock.recv(1) == b""
    before = ending.asked
    with asked(ending, "/api/page") as sock, pytest.raises(ConnectionError):
        keep_asking(sock, question(ending, "/api/state"), 20)
    assert ending.asked == before


def test_connections_that_wait_for_the_other_side_count_as_open_ones(ending, monkeypatch):
    """So they cannot pile up beyond the limit there is. Below it nobody waits for them."""
    monkeypatch.setattr(web, "GOODBYE_SECONDS", 600)
    assert settled(ending, 0)
    waiting = [asked(ending, "/api/page") for _ in range(20)]
    try:
        assert settled(ending, 20)
        assert ending.request("/api/state", headers={web.HEADER: KEY}, timeout=30)[0] == 200
        assert settled(ending, 20)
        monkeypatch.setattr(ending.server.adj, "connection_limit", len(ending.server._map))
        assert soon(lambda: ending.server.in_connection_overflow), "20 that wait do not fill a limit of 20"
        with again.connection(("127.0.0.1", ending.port), timeout=30) as late:
            late.sendall(question(ending, "/api/state"))
            late.settimeout(2.5)
            with pytest.raises(TimeoutError):
                late.recv(1)
            waiting.pop().close()
            late.settimeout(30)
            the_answer(late)
    finally:
        for sock in waiting:
            sock.close()
    assert settled(ending, 0)


def test_idle_connections_do_not_stop_a_signed_in_request(ending, monkeypatch):
    """More silent connections than the server used to allow in total, some
    having sent half a request. A request with the key is still answered, and
    not only once they are dropped: here they never are."""
    held = []
    monkeypatch.setattr(ending.server.adj, "channel_timeout", 3600)
    try:
        for n in range(150):
            sock = again.connection(("127.0.0.1", ending.port), timeout=60)
            if n % 3 == 0:
                sock.sendall(b"GET /api/state HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")
            held.append(sock)
        assert len(held) + 50 < web.CONNECTION_LIMIT
        for _ in range(3):
            status, _, body = ending.request("/api/state", headers={web.HEADER: KEY}, timeout=30)
            assert status == 200 and json.loads(body) == {"ok": True}
        assert says(ending.port, KEY) == web.OURS
        assert len(ending.server.active_channels) >= len(held)
    finally:
        for sock in held:
            sock.close()
