"""Windows says no to one request for a port now and then, although thousands are free. The program asks again, and
nothing it has already sent is sent a second time (ztmon/again.py)."""
import errno
import http.client
import os
import socket
import ssl
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest
from patience import says
from stand_in import HELPER_KEY, KEY, Stranger, nonce_of
from stand_in import http as reply
from test_claude_api import folder, service  # noqa: F401 - fixtures

import advisor
import fetch_lists
from ztmon import again, claude_api, prove, respond, web

NO_PORT = [errno.EADDRINUSE, errno.ENOBUFS]


@pytest.fixture(autouse=True)
def at_once(monkeypatch):
    """No test waits. What would have been waited is kept."""
    waited = []
    monkeypatch.setattr(again, "time", SimpleNamespace(sleep=waited.append))
    return waited


@pytest.fixture
def refuse(monkeypatch):
    """refuse("connect", 2) lets Windows say no to the next two. Returns how often it was asked."""
    def start(what, times, code=errno.EADDRINUSE):
        asked, real = [], getattr(socket.socket, what)

        def one(sock, address):
            asked.append(address)
            if len(asked) <= times:
                raise OSError(code, "as Windows says it")
            return real(sock, address)
        monkeypatch.setattr(socket.socket, what, one)
        return asked
    return start


@pytest.fixture
def listener():
    made = []

    def start(respond_with):
        made.append(Stranger(respond_with))
        return made[-1]
    yield start
    for one in made:
        one.close()


@pytest.fixture
def keys():
    paths = {web.helper_key_path(): HELPER_KEY, web.lists_key_path(): KEY}
    for path, key in paths.items():
        path.write_text(key, encoding="ascii")
    yield
    for path in paths:
        path.unlink(missing_ok=True)


# ------------------------------------------------------------------------ asking
@pytest.mark.parametrize("code", NO_PORT)
def test_who_was_refused_asks_again_and_waits_a_little_longer_each_time(at_once, code):
    answers = [OSError(code, "no")] * len(again.PAUSES) + ["a port"]

    def get():
        if isinstance(answers[0], OSError):
            raise answers.pop(0)
        return answers[0]
    assert again.ask(get) == "a port"
    assert at_once == list(again.PAUSES) == sorted(again.PAUSES) and at_once[0] == 0 and sum(at_once) < 2


def test_a_pc_that_really_has_no_port_left_is_not_asked_for_ever():
    asked = []

    def get():
        asked.append(1)
        raise OSError(errno.ENOBUFS, "no")
    with pytest.raises(OSError) as got:
        again.ask(get)
    assert got.value.errno == errno.ENOBUFS and len(asked) == len(again.PAUSES) + 1


@pytest.mark.parametrize("error", [ConnectionRefusedError(errno.ECONNREFUSED, "no"), TimeoutError("late"),
                                   socket.gaierror(11001, "no such name"), ValueError("no")],
                         ids=lambda e: type(e).__name__)
def test_any_other_error_is_told_at_once(at_once, error):
    asked = []

    def get():
        asked.append(1)
        raise error
    with pytest.raises(type(error)):
        again.ask(get)
    assert len(asked) == 1 and at_once == []


@pytest.mark.parametrize("order", [(errno.EADDRINUSE, errno.ENETUNREACH), (errno.ENETUNREACH, errno.EADDRINUSE)])
def test_a_name_with_two_addresses_is_asked_again_if_one_of_them_had_no_port(monkeypatch, listener, order):
    there = listener(lambda req: b"")
    two = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", there.port))] * 2
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: two)
    codes, real = list(order), socket.socket.connect

    def connect(sock, address):
        if codes:
            raise OSError(codes.pop(0), "no")
        return real(sock, address)
    monkeypatch.setattr(socket.socket, "connect", connect)
    again.connection(("example.test", 443), timeout=60).close()
    assert codes == []


def test_what_is_told_of_several_addresses_is_what_python_tells(monkeypatch):
    two = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", n)) for n in (1, 2)]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: two)

    def connect(sock, address):
        raise OSError({1: errno.ENETUNREACH, 2: errno.ECONNREFUSED}[address[1]], "no")
    monkeypatch.setattr(socket.socket, "connect", connect)
    told = []
    for way in (socket.create_connection, again.connection):
        with pytest.raises(OSError) as got:
            way(("example.test", 443))
        told.append(got.value.errno)
    assert told == [errno.ECONNREFUSED] * 2


# -------------------------------------------------------------- where the program connects
def proves(key, answer="{}", **kind):
    """A dashboard that holds `key` and says `answer` to everything else."""
    def respond_with(req):
        there = req.split(b"Host: 127.0.0.1:", 1)[1].split(b"\r\n", 1)[0]
        if b"/hello?" in req:
            return reply("200 OK", web.hello_answer(key, int(there), nonce_of(req), **kind))
        return reply("200 OK", answer)
    return respond_with


@pytest.mark.parametrize("code", NO_PORT)
def test_our_dashboard_is_not_taken_for_a_port_where_nobody_listens(listener, refuse, code):
    there = listener(proves(KEY))
    asked = refuse("connect", 1, code)
    assert says(there.port, KEY) == web.OURS
    assert len(asked) >= 2                              # more often if this Windows had no port itself


def test_a_port_where_nobody_listens_is_still_free(at_once):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert web.challenge(port, KEY) == web.FREE and at_once == []


@pytest.mark.parametrize("first", [1, 2], ids=["the greeting", "the message"])
def test_the_ai_helper_reaches_the_dashboard(monkeypatch, listener, keys, first):
    there = listener(proves(HELPER_KEY, '{"events": []}', helper=True))
    nth(monkeypatch, first)
    assert advisor._api(there.port, "/api/advice", {"text": "once"}) == {"events": []}
    assert there.everything.count(b"POST /api/advice") == 1


@pytest.mark.parametrize("first", [1, 2], ids=["the greeting", "the message"])
def test_the_downloader_reaches_the_dashboard(monkeypatch, listener, keys, first):
    there = listener(proves(KEY, '{"run": "1"}', lists=True))
    nth(monkeypatch, first)
    assert fetch_lists.Dashboard(there.port).tell("/api/lists/begin", {"n": 1}) == {"run": "1"}
    assert there.everything.count(b"POST /api/lists/begin") == 1


def nth(monkeypatch, number):
    """Windows says no to connection `number` of those that are made, and to no other."""
    asked, real = [], socket.socket.connect

    def connect(sock, address):
        asked.append(address)
        if len(asked) == number:
            raise OSError(errno.EADDRINUSE, "no")
        return real(sock, address)
    monkeypatch.setattr(socket.socket, "connect", connect)


def test_a_list_is_asked_for_although_windows_had_no_port_at_first(listener, refuse):
    """The server here cannot prove who it is, so nothing is taken from it. But it was reached."""
    there = listener(lambda req: b"no TLS here\r\n\r\n")
    refuse("connect", 1)
    with pytest.raises(fetch_lists.FetchError) as got:
        fetch_lists.fetch(f"https://127.0.0.1:{there.port}/drop.json", 1000)
    assert got.value.reason == "proof" and there.received[0][:1] == b"\x16"          # how TLS begins


def test_ollama_is_asked_once_although_windows_had_no_port_at_first(real_ollama, listener, refuse):
    there = listener(lambda req: reply("200 OK", '{"response": "fine"}'))
    refuse("connect", 1)
    assert advisor._ollama(f"http://127.0.0.1:{there.port}/api/generate", 10, {"prompt": "x"}) == {"response": "fine"}
    assert there.everything.count(b"POST /api/generate") == 1


@pytest.mark.skipif(os.name != "nt", reason="the key is kept by Windows")
def test_a_question_that_costs_money_is_sent_once(service, refuse):  # noqa: F811
    refuse("connect", 1)
    assert claude_api.ask("a question")
    assert len(service.seen) == 1


def test_a_server_still_has_to_prove_who_it_is(monkeypatch):
    """The rules that are given are used, also for the lists. Without any it is those of Python, which ask for proof."""
    used, ours = [], ssl.create_default_context()

    def connect(connection):
        used.append(connection._context)
        raise ConnectionRefusedError(errno.ECONNREFUSED, "no")
    monkeypatch.setattr(again.Https, "connect", connect)
    monkeypatch.setattr(ssl, "create_default_context", lambda: ours)
    direct = urllib.request.ProxyHandler({})
    for asked in (lambda: again.opener(direct, context=ours).open("https://example.test/"),
                  lambda: again.opener(direct).open("https://example.test/"),
                  lambda: fetch_lists.fetch("https://example.test/", 1000)):
        with pytest.raises((urllib.error.URLError, fetch_lists.FetchError)):
            asked()
    assert used[0] is ours and used[2] is ours and used[1] is not ours
    assert all(context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname for context in used)


def test_what_was_sent_is_never_sent_again(monkeypatch, listener):
    """Windows can also run out of room after the connection was made. Then nobody knows what has arrived."""
    there = listener(lambda req: reply("200 OK", "{}"))
    sent, real = [], socket.socket.sendall

    def sendall(sock, data, *more):
        if bytes(data).startswith(b"POST"):
            sent.append(real(sock, data, *more))
            raise OSError(errno.ENOBUFS, "no")
        return real(sock, data, *more)
    monkeypatch.setattr(socket.socket, "sendall", sendall)
    with pytest.raises(urllib.error.URLError):
        again.opener(urllib.request.ProxyHandler({})).open(f"http://127.0.0.1:{there.port}/", data=b"{}", timeout=60)
    assert len(sent) == 1


def test_the_connections_of_python_still_ask_where_we_look():
    """http.client makes its connection through a name that is not promised to stay. If it goes, this fails."""
    for kind in (again.Http, again.Https):
        assert kind("127.0.0.1", 1)._create_connection is again.connection
    assert "_create_connection" in http.client.HTTPConnection("127.0.0.1", 1).__dict__


# --------------------------------------------------------------- where the program listens
def test_a_listener_asks_again_for_room_but_not_for_a_port_that_is_taken(refuse, at_once):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    asked = refuse("bind", 1, errno.ENOBUFS)
    web.listen_socket(port).close()
    assert len(asked) >= 2                              # more often if this Windows has no room itself
    asked = refuse("bind", 1, errno.EADDRINUSE)
    with pytest.raises(OSError) as got:
        web.listen_socket(port)
    assert got.value.errno == errno.EADDRINUSE and len(asked) == 1
    asked = refuse("bind", 1, errno.EADDRINUSE)         # any port will do: then another one is asked for
    web.listen_socket(0).close()
    assert len(asked) >= 2


def test_the_page_of_the_block_test_opens_although_windows_had_no_port_at_first(monkeypatch):
    real, refused = socket.create_server, [OSError(errno.EADDRINUSE, "no")]

    def create_server(*args, **kwargs):
        if refused:
            raise refused.pop()
        return real(*args, **kwargs)
    monkeypatch.setattr(prove.socket, "create_server", create_server)
    monkeypatch.setattr(prove.Proof, "_run", lambda self, door: door.close())
    assert prove.Proof(respond.Blocks(), lambda ip: "", lambda held: None).start("127.0.0.1").startswith("http://127")
    assert refused == []
