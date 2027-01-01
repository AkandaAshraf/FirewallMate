"""The dashboards answer to their own name and on this PC alone, and their two helpers let nobody in.

A hostile web page can give its own name the address 127.0.0.1. The browser then sends that page's requests here, and
takes them for requests of one and the same site. What it cannot change is the name in them. So every other name is
refused, before anything else is looked at.

Here the requests go through the real server, byte by byte, because what that makes of an odd one is part of the
answer. It listens on a free port; the dashboards still think it is theirs, and the names say so.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from stand_in import Stranger, http, nonce_of
from test_every_route import APPS, PORTS, door  # noqa: F401 - door is a fixture

from conftest import SENTINEL_KEY
from ztmon import again, web

ROOT = Path(__file__).resolve().parent.parent
KEY = f"{web.HEADER}: {SENTINEL_KEY}\r\n"


@pytest.fixture(scope="module")
def served():
    """board -> the free port it is served on for this test. The threads end with the test run."""
    ports = {}
    for board, app in APPS.items():
        sock = web.listen_socket(0)
        ports[board] = sock.getsockname()[1]
        threading.Thread(target=web.serve, args=(app, ports[board], sock), daemon=True).start()
        wait_for(ports[board])
    return ports


def wait_for(port: int) -> None:
    until = time.monotonic() + 20
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=1).close()
        except OSError:
            assert time.monotonic() < until, "nothing listens on 127.0.0.1"
            time.sleep(0.1)


def say(port: int, request: str) -> tuple[int, str]:
    """(status, the whole answer) to exactly these characters."""
    with again.connection(("127.0.0.1", port), timeout=10) as sock:
        sock.sendall(request.encode("latin-1"))
        sock.settimeout(10)
        answer = b""
        while part := sock.recv(65536):
            answer += part
    text = answer.decode("latin-1")
    return int(text.split(" ", 2)[1]), text


def things(board: str, hosts: str, start: str = "") -> dict[str, str]:
    """A request for one of each kind of thing, each with all it needs but the right name."""
    port, end = PORTS[board], "Connection: close\r\n\r\n"
    ticket, nonce = web.make_ticket(SENTINEL_KEY, port), "ab" * 16
    asked = {"page": f"GET {start}/ HTTP/1.1\r\n{hosts}{KEY}",
             "style sheet": f"GET {start}/static/app.css HTTP/1.1\r\n{hosts}",
             "question who it is": f"GET {start}/hello?n={nonce} HTTP/1.1\r\n{hosts}",
             "sign-in": f"GET {start}/?t={ticket} HTTP/1.1\r\n{hosts}",
             "data": f"GET {start}/api/{'state' if port == 5055 else 'sessions'} HTTP/1.1\r\n{hosts}{KEY}"}
    if port == 5055:
        asked["change"] = (f"POST {start}/api/acknowledge HTTP/1.1\r\n{hosts}{KEY}Content-Type: application/json\r\n"
                           "Content-Length: 2\r\n")
    return {what: head + end + ("{}" if what == "change" else "") for what, head in asked.items()}


def all_refused(dash, port: int, requests: dict[str, str]) -> None:
    proof = web.hello_answer(SENTINEL_KEY, PORTS[dash.board], "ab" * 16)
    for what, request in requests.items():
        status, answer = say(port, request)
        assert status in (400, 403), (what, status)
        assert "set-cookie" not in answer.lower() and proof not in answer, what
    assert dash.reached == []
    # nor did it spend the ticket: with the right name it still signs in
    ticket = requests["sign-in"].split("?t=")[1].split(" ")[0]
    assert say(port, f"GET /?t={ticket} HTTP/1.1\r\nHost: {dash.host}\r\nConnection: close\r\n\r\n")[0] == 302


@pytest.mark.parametrize("board", APPS)
@pytest.mark.parametrize("name", ["127.0.0.1:{0}", "  127.0.0.1:{0}\t", "127.0.0.1:{0}:80"])
def test_its_own_name_is_answered(door, served, board, name):  # noqa: F811
    """So that the refusals below say something. The last one is odd: the library takes ":80" off the end of any name.
    No browser can send it, and who writes a request by hand can write the right name as well."""
    dash = door(board)
    requests = things(board, f"Host: {name.format(PORTS[board])}\r\n")
    assert {what: say(served[board], request)[0] for what, request in requests.items()} == {
        what: 302 if what == "sign-in" else 200 for what in requests}
    assert len(dash.reached) == len(requests) - 2             # who it is and the sign-in are answered before that


OTHER_NAMES = [
    "attacker.example:{0}", "attacker.example", "127.0.0.1.nip.io:{0}", "localhost.attacker.example:{0}",
    "attacker.example:80", "attacker.example/127.0.0.1:{0}",
    # A browser may take this for [::1] too, where another account can listen. What it was given here under
    # that name, the sign-in cookie for example, it would hand over there.
    "localhost:{0}", "LOCALHOST:{0}", "LocalHost:{0}", "  localhost:{0}\t", "localhost:{0}:80",
    # the same place, spelt another way: nothing of ours asks like that
    "127.0.0.1.:{0}", "localhost.:{0}", "[::1]:{0}", "[::ffff:127.0.0.1]:{0}", "[::ffff:7f00:1]:{0}", "::1:{0}",
    "0.0.0.0:{0}", "[::]:{0}", "127.0.0.2:{0}", "127.1:{0}", "127.0.1:{0}", "2130706433:{0}", "0x7f000001:{0}",
    "0177.0.0.1:{0}", "127.0.0.001:{0}", "localhost.localdomain:{0}", "ip6-localhost:{0}", "this-pc:{0}",
    # the port left out, wrong, or not one
    "127.0.0.1", "localhost", "127.0.0.1:", "127.0.0.1:0{0}", "127.0.0.1:{0}0", "127.0.0.1:80", "127.0.0.1:{1}",
    "localhost:{1}", "127.0.0.1:{0}:{0}", "127.0.0.1:80:{0}", "127.0.0.1:+{0}", "127.0.0.1 :{0}", "127.0.0.1: {0}",
    # more than a name
    "x@127.0.0.1:{0}", "127.0.0.1:{0}@attacker.example", "http://127.0.0.1:{0}", "127.0.0.1:{0}/", "127.0.0.1:{0}#",
    "127.0.0.1:{0}?", "127.0.0.1:{0}, attacker.example", "attacker.example, 127.0.0.1:{0}",
    "127.0.0.1:{0};attacker.example", "127.0.0.1:{0} attacker.example", "127.0.0.1:{0}\xa0", "127.0.0.1:{0}\x85",
    "127.0.0.1\x00:{0}", "127.0.0.1:{0}\x00", "\xef\xbc\x91\xef\xbc\x92\xef\xbc\x97.0.0.1:{0}", "%31127.0.0.1:{0}",
    "loc\xc4\xb1lhost:{0}", "*", "*:{0}", ""]


@pytest.mark.parametrize("board", APPS)
@pytest.mark.parametrize("name", OTHER_NAMES, ids=ascii)
def test_any_other_name_is_refused_for_everything(door, served, board, name):  # noqa: F811
    """The page, its style sheet, the sign-in and the question who it is too, and with the owner's key as well."""
    port = PORTS[board]
    host = name.format(port, 5055 + 5056 - port)
    all_refused(door(board), served[board], things(board, f"Host: {host}\r\n"))


OWN, FOREIGN = "Host: 127.0.0.1:{0}\r\n", "Host: attacker.example:{0}\r\n"


@pytest.mark.parametrize("board", APPS)
@pytest.mark.parametrize("hosts", [
    OWN + FOREIGN, FOREIGN + OWN, OWN + OWN, OWN + "Host:\r\n", "Host:\r\n" + OWN, OWN + "hOST: attacker.example\r\n",
    "", "Host : 127.0.0.1:{0}\r\n", " " + OWN, "Host: attacker.example\r\n 127.0.0.1:{0}\r\n",
    "Host: 127.0.0.1:{0}\r\n .attacker.example\r\n", "H_ost: 127.0.0.1:{0}\r\n", "X-Host: 127.0.0.1:{0}\r\n",
    FOREIGN + "X-Forwarded-Host: 127.0.0.1:{0}\r\nX-Forwarded-Server: 127.0.0.1\r\nX-Real-Host: 127.0.0.1:{0}\r\n",
    FOREIGN + "Forwarded: host=127.0.0.1:{0}\r\nX-Original-Host: 127.0.0.1:{0}\r\n",
], ids=ascii)
def test_two_names_no_name_or_one_somewhere_else_is_refused_too(door, served, board, hosts):  # noqa: F811
    all_refused(door(board), served[board], things(board, hosts.format(PORTS[board])))


@pytest.mark.parametrize("board", APPS)
def test_an_old_request_without_a_name_is_refused(door, served, board):  # noqa: F811
    old = {what: text.replace(" HTTP/1.1\r\n", " HTTP/1.0\r\n") for what, text in things(board, "").items()}
    all_refused(door(board), served[board], old)


@pytest.mark.parametrize("board", APPS)
def test_a_whole_address_in_the_request_does_not_stand_in_for_the_name(door, served, board):  # noqa: F811
    """A browser that was told to use this port as its proxy asks like this. It names the page's own site in both
    places, and then what counts is refused. The other way round only a program can ask, and it needs a key."""
    dash, port = door(board), PORTS[board]
    for start in (f"http://127.0.0.1:{port}", "http://attacker.example", f"http://attacker.example:{port}"):
        all_refused(dash, served[board], things(board, FOREIGN.format(port), start))
    for start in ("http://attacker.example", "//attacker.example", f"http://127.0.0.1:{port}@attacker.example"):
        for what, request in things(board, OWN.format(port), start).items():
            if what in ("page", "data", "change"):
                status, _ = say(served[board], request.replace(KEY, ""))
                assert status == 401, (start, what, status)
    # this port passes nothing on
    for line in ("CONNECT 127.0.0.1:22", f"CONNECT 127.0.0.1:{port}", "GET http://127.0.0.1:22/"):
        assert say(served[board], f"{line} HTTP/1.1\r\n{OWN.format(port)}Connection: close\r\n\r\n")[0] == 401
    assert dash.reached == []


# ------------------------------------------------------------------------ who listens where
def listening(port: int) -> set[tuple[str, str]]:
    """Everything the program that has this port of 127.0.0.1 listens on, as Windows says."""
    from ztmon import core
    said = subprocess.run([str(core._system_directory() / "netstat.exe"), "-ano"], capture_output=True, timeout=60)
    rows = [line.split() for line in said.stdout.decode("ascii", "replace").splitlines()]
    open_ = [(r[0], r[1], r[-1]) for r in rows if (len(r) == 5 and r[0] == "TCP" and r[2] in ("0.0.0.0:0", "[::]:0"))
             or (len(r) == 4 and r[0] == "UDP")]
    [pid] = {pid for kind, address, pid in open_ if (kind, address) == ("TCP", f"127.0.0.1:{port}")}
    return {(kind, address) for kind, address, owner in open_ if owner == pid}


SESSIONS = """
import sys
sys.path.insert(0, sys.argv[1])
from ztmon import core
def nothing(*args, **more):
    raise OSError("no look at this PC in this test")
core._run = nothing
import sessions_app
sys.argv = ["sessions_app.py", "--port", sys.argv[2]]
sys.exit(sessions_app.main())
"""


@pytest.mark.integration
@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_a_dashboard_listens_on_its_one_port_of_this_pc_and_on_nothing_else(start, tmp_path):
    dash = start()
    dash.ready()
    assert dash.state()["ok"] is True and dash.request("/")[0] == 401
    assert listening(dash.port) == {("TCP", f"127.0.0.1:{dash.port}")}
    with again.ask(lambda: socket.create_server(("127.0.0.1", 0))) as free:
        port = free.getsockname()[1]
    sessions = subprocess.Popen([sys.executable, "-c", SESSIONS, str(ROOT), str(port)], stdout=subprocess.DEVNULL,
                                env=dict(os.environ, ZTSENTINEL_DATA=str(tmp_path / "state")),
                                creationflags=0x08000000)
    try:
        wait_for(port)
        assert listening(port) == {("TCP", f"127.0.0.1:{port}")}
    finally:
        sessions.kill()
        sessions.wait(15)


# A helper from its start to its end, in a process that writes down what it does with the network.
HELPER = """
import json, socket, sys, time
root, notes, port = sys.argv[1], open(sys.argv[2], "w", encoding="utf-8"), sys.argv[3]
def watch(event, args):
    if event in ("socket.bind", "socket.connect", "socket.sendto", "socket.sendmsg", "socket.getaddrinfo",
                 "socket.gethostbyname", "socket.gethostbyaddr"):
        notes.write(json.dumps([event, [a for a in args if not isinstance(a, socket.socket)]], default=str) + chr(10))
        notes.flush()
sys.addaudithook(watch)
real = socket.socket.listen
def listen(self, *args):
    notes.write(json.dumps(["listen", []]) + chr(10))
    return real(self, *args)
socket.socket.listen = listen
sys.path.insert(0, root)
"""
FETCH = HELPER + """
import fetch_lists
from ztmon import lists
sys.argv = ["fetch_lists.py", "--port", port]
def get(url, limit):            # what would come from the internet
    return '{"tag_name": "v9.9.9"}' if url == lists.RELEASE_URL else open(notes.name + ".list").read()
sys.exit(fetch_lists.main(get=get))
"""
ADVISE = HELPER + """
import advisor
advisor._ollama_models = lambda: None
sys.argv = ["advisor.py", "--config", notes.name + ".json", "--preview"]
assert advisor.main() == 0
loop = advisor.Loop(advisor.load_config())
loop.tick(time.time())
sys.exit(1 if loop.error else 0)
"""


def helped(tmp_path, code: str, answers: dict, mark: str, key_path) -> list[bytes]:
    """Run one helper against a program that holds its key. Returns what that was sent."""
    key = "key-of-this-helper-" + "z" * 30
    key_path.write_text(key, encoding="ascii")

    def respond(request):
        if request.startswith(b"GET /hello?n="):
            return http("200 OK", web.hello_answer(key, dash.port, nonce_of(request), **{mark: True}))
        path = request.split(b" ", 2)[1].decode().partition("?")[0]
        return http("200 OK", json.dumps(answers.get(path, {"ok": True})))
    dash, proxy = Stranger(respond), Stranger(lambda request: http("200 OK", "{}"))
    notes = tmp_path / "notes"
    env = {k: v for k, v in os.environ.items() if k.lower() != "no_proxy"}
    env.update(dict.fromkeys(("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"), f"http://127.0.0.1:{proxy.port}"))
    try:
        ran = subprocess.run([sys.executable, "-c", code, str(ROOT), str(notes), str(dash.port)], env=env, timeout=90,
                             capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert ran.returncode == 0, ran.stdout + ran.stderr
        time.sleep(0.5)                                             # until the last one is written down
    finally:
        dash.close()
        proxy.close()
    did = [json.loads(line) for line in notes.read_text(encoding="utf-8").splitlines()]
    assert {event for event, _ in did} == {"socket.connect", "socket.getaddrinfo"}      # no bind, no listen
    assert {tuple(args[0]) for event, args in did if event == "socket.connect"} == {("127.0.0.1", dash.port)}
    assert {args[0] for event, args in did if event == "socket.getaddrinfo"} == {"127.0.0.1"}
    assert proxy.received == []
    # it asked who answers before every single message, and only then sent its key
    assert len(dash.received) % 2 == 0
    for question, message in zip(dash.received[::2], dash.received[1::2], strict=True):
        assert question.startswith(b"GET /hello?n=") and key.encode() not in question
        assert message.count(key.encode()) == 1 and f"Host: 127.0.0.1:{dash.port}".encode() in message
    return dash.received[1::2]


def test_the_part_that_downloads_listens_on_nothing_and_talks_to_the_dashboard_alone(tmp_path):
    from test_lists import GOOD, drop
    (tmp_path / "notes.list").write_text(drop(GOOD["drop4"]), encoding="utf-8")
    sent = helped(tmp_path, FETCH, {"/api/lists/job": {"ok": True, "run": "r" * 32, "fetch": ["drop4", "release"]}},
                  "lists", web.lists_key_path())
    paths = [message.split(b" ", 2)[1] for message in sent]
    assert paths[0] == b"/api/lists/job" and paths.count(b"/api/lists/done") == 2


def test_the_ai_helper_listens_on_nothing_and_talks_to_the_dashboard_alone(tmp_path):
    """With no AI chosen. One that is chosen is asked too: Ollama at its port of this PC, or Claude at its address."""
    (tmp_path / "notes.json").write_text(json.dumps({"enabled": False}), encoding="utf-8")
    code = ADVISE.replace("advisor.load_config()", "dict(advisor.load_config(), port=int(port))").replace(
        "assert advisor.main()", "advisor.DEFAULTS['port'] = int(port)\nassert advisor.main()")
    sent = helped(tmp_path, code, {
        "/api/state": {"threatLevel": "ok", "counts": {}, "events": [], "zt": {}},
        "/api/events": {"events": []}, "/api/advisor/poll": {"ok": True, "questions": [{"id": "q", "key": "summary"}]},
    }, "helper", web.helper_key_path())
    assert [message.split(b" ", 2)[1].partition(b"?")[0] for message in sent] == [
        b"/api/state", b"/api/events", b"/api/events", b"/api/advisor/poll", b"/api/advisor/answer"]
