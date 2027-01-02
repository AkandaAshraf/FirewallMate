"""What a hostile list, web server or program on this PC can try against the threat lists, and what comes of it.

Nothing here goes online, also not when the code is broken: a test that asks for another machine fails. Every
server is made up and listens on 127.0.0.1, and the dashboard is the one of the tests. There is no tool here to make
a certificate, so for most tests the one step left out is the proof of the server: HTTPSConnection.connect is
replaced by one that goes to the made-up server without it. The opener, its handlers and the reading are the real
ones. That the proof is asked for is shown apart, at the end of the first part: with a server that has none, and
with the certificate that Python brings for its own tests, where that is installed.
"""
import gzip
import http.client
import itertools
import json
import os
import re
import runpy
import socket
import ssl
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask import Flask
from test_lists import GOOD, Clock, drop, rules

import advisor
import fetch_lists
import sentinel_app as app
from conftest import HELPER_KEY, LISTS_KEY, SENTINEL_KEY
from ztmon import again, core, lists, respond, web
from ztmon.lists import BETWEEN, SOURCES, ListError

URL = SOURCES["drop4"].url
HOSTS = {"www.spamhaus.org", "rules.emergingthreats.net", "api.github.com"}
ROOT = Path(__file__).resolve().parent.parent
ELSEWHERE = "elsewhere.example"
# Words that a thief would like the owner to read. Every sign in them may stand in a note.
WORDS = "Call 0800 123456 now"
# Python's own, where its tests are installed: signed by nobody but itself.
CERTIFICATE = Path(ssl.__file__).parent / "test" / "certdata" / "keycert.pem"


@pytest.fixture(autouse=True)
def only_this_pc(monkeypatch):
    """Whatever a test or a mistake in the code asks for: no name is looked up, and no other machine is reached."""
    look_up, connect = socket.getaddrinfo, socket.socket.connect

    def near(host) -> bool:
        return str(host) in ("127.0.0.1", "localhost", "::1")

    def look_up_here(host, *args, **more):
        assert near(host), f"a test went for {host}"
        return look_up(host, *args, **more)

    def connect_here(self, address):
        assert near(address[0]), f"a test went for {address}"
        return connect(self, address)
    monkeypatch.setattr(socket, "getaddrinfo", look_up_here)
    monkeypatch.setattr(socket.socket, "connect", connect_here)


class Web:
    """A made-up server on 127.0.0.1. Every connection gets `answer`: bytes, or a function that is given the
    connection and what was asked, and returns them or sends by itself. What it was sent is kept."""

    def __init__(self, answer=b"", raw=False, proof=None):
        self.answer, self.raw, self.proof = answer, raw, proof
        self.received: list[bytearray] = []
        self.over = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        again.ask(lambda: self.sock.bind(("127.0.0.1", 0)))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            conn.settimeout(20)
            try:
                if self.proof:
                    conn = self.proof.wrap_socket(conn, server_side=True)
                asked = bytearray(conn.recv(65536))
                self.received.append(asked)
                while asked and not self.raw and not _whole(asked):
                    more = conn.recv(65536)
                    if not more:
                        break
                    asked += more
                answer = self.answer(conn, bytes(asked)) if callable(self.answer) else self.answer
                conn.sendall(answer or b"")
                if len(answer or b"") < 2**16:          # Windows cuts a long answer short if the sender ends it
                    conn.shutdown(socket.SHUT_WR)
                while more := conn.recv(65536):         # until the other side has read it, and whatever it says then
                    asked += more
            except OSError:
                pass

    @property
    def asked(self) -> bytes:
        return b"\n".join(bytes(one) for one in self.received)

    def close(self):
        self.over.set()
        self.sock.close()


def _whole(asked) -> bool:
    head, gap, body = bytes(asked).partition(b"\r\n\r\n")
    size = re.search(rb"(?i)content-length: (\d+)", head)
    return bool(gap) and len(body) >= (int(size[1]) if size else 0)


def page(body=b"", status="200 OK", *headers, announced=None) -> bytes:
    """An answer. `announced`: the length it claims, False for none."""
    body = body.encode() if isinstance(body, str) else body
    lines = [f"HTTP/1.1 {status}", *headers, "Connection: close"]
    if announced is not False:
        lines.append(f"Content-Length: {len(body) if announced is None else announced}")
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + body


@pytest.fixture
def online(monkeypatch):
    """Made-up servers in place of the internet: online(host, answer) puts one there. A name that has none
    cannot be reached, and the test fails."""
    there: dict[str, Web] = {}

    def connect(self):
        assert self.port == 443, self.port
        self.sock = again.connection(("127.0.0.1", there[self.host].port), self.timeout)

    def put(host, answer=b"", **more) -> Web:
        there[host] = Web(answer, **more)
        return there[host]
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", connect)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    # nobody has to prove anything here, and reading the certificates of Windows each time takes long
    monkeypatch.setattr(ssl, "create_default_context", lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
    yield put
    for server in there.values():
        server.close()


@pytest.fixture
def servers():
    """Servers that are reached as what they are, on their port."""
    made = []

    def make(answer=b"", **more) -> Web:
        made.append(Web(answer, **more))
        return made[-1]
    yield make
    for server in made:
        server.close()


def path_of(url: str) -> str:
    return "/" + url.split("/", 3)[3]


def why(call, *args, **more) -> str:
    """Which of lists.REASONS a download failed with."""
    with pytest.raises(fetch_lists.FetchError) as failed:
        call(*args, **more)
    return failed.value.reason


# ------------------------------------------------------- a hostile web server
def test_a_request_says_what_is_wanted_and_nothing_about_this_pc(online):
    wanted = [s.url for s in SOURCES.values()] + [lists.RELEASE_URL]
    assert {url.split("/")[2] for url in wanted} == HOSTS and all(re.fullmatch(r"https://[a-z.]+/[\w./]+", u)
                                                                  for u in wanted)
    for url in wanted:
        host = url.split("/")[2]
        server = online(host, page("some text"))
        assert fetch_lists.fetch(url, 2**20) == "some text"
        first, *rest = server.asked.decode("ascii").split("\r\n")
        assert first == f"GET {path_of(url)} HTTP/1.1"
        assert sorted(line.lower() for line in rest if line) == sorted([
            "accept-encoding: identity", f"host: {host}", "user-agent: firewallmate", "accept: */*",
            "connection: close"])                       # no body, no cookie, no version, no name of this PC


@pytest.mark.parametrize("url", ["http://www.spamhaus.org/drop/drop_v4.json", "file:///C:/Windows/win.ini",
                                 "ftp://www.spamhaus.org/x", "HTTPS://www.spamhaus.org/x", " https://x.example/",
                                 "//www.spamhaus.org/x", ""])
def test_only_https_is_asked(online, url):
    with pytest.raises(ValueError):
        fetch_lists.fetch(url, 2**20)


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_an_answer_that_sends_elsewhere_is_not_followed(online, code):
    other = online(ELSEWHERE, page(drop(GOOD["drop4"])))
    online("www.spamhaus.org", page("", f"{code} Moved", f"Location: https://{ELSEWHERE}/drop/drop_v4.json"))
    assert why(fetch_lists.fetch, URL, 2**20) == "refused" and other.received == []


@pytest.mark.parametrize("status", ["204 No Content", "206 Partial Content", "404 Not Found", "429 Too Many",
                                    "500 Oops", "999 What"])
def test_only_a_plain_yes_is_an_answer(online, status):
    online("www.spamhaus.org", page(drop(GOOD["drop4"]), status))
    assert why(fetch_lists.fetch, URL, 2**20) == "refused"


@pytest.mark.parametrize("announced", [False, 10**12])
def test_what_is_too_large_is_not_read_to_the_end(online, announced):
    def flood(conn, asked):
        conn.sendall(page(b"", announced=announced))
        for _ in range(160):                            # 8 MiB, where one may come
            conn.sendall(b"20.1.2.0/24\n" * 4369)
    online("www.spamhaus.org", flood)
    assert why(fetch_lists.fetch, URL, 2**20) == "large"


def test_one_byte_now_and_then_does_not_hold_it_for_ever(online):
    go, ticks = threading.Semaphore(0), itertools.count()

    def clock():                                        # ten seconds pass for each byte, and then the next one comes
        go.release()
        return next(ticks) * 10.0

    def drip(conn, asked):
        conn.sendall(page(b"", announced=False))
        while go.acquire(timeout=60):
            conn.sendall(b"2")
    online("www.spamhaus.org", drip)
    assert why(fetch_lists.fetch, URL, 2**20, clock) == "slow"
    assert next(ticks) == 8                             # the minute was over with the seventh byte


def why_once_connected() -> str:
    """Why this server was given up. The short time counts for the connection too: a PC that stands still just then is
    asked again."""
    for _ in range(3):
        if (reason := why(fetch_lists.fetch, URL, 2**20)) != "offline":
            break
    return reason


@pytest.mark.parametrize("says", [b"", page(b"20.1.", announced=500), b"HTTP/1.1 200 OK\r\nX-More: "])
def test_a_server_that_says_nothing_more_is_given_up(online, monkeypatch, says):
    hung_up = []

    def silent(conn, asked):
        conn.sendall(says)
        if not server.over.wait(60):
            hung_up.append(1)
    monkeypatch.setattr(fetch_lists, "QUIET_SECONDS", 0.3)
    server = online("www.spamhaus.org", silent)
    assert why_once_connected() == "stopped" and hung_up == []      # we gave up, and not the server


def test_a_header_without_end_is_not_read_to_the_end(online, monkeypatch):
    def endless(conn, asked):
        conn.sendall(b"HTTP/1.1 200 OK\r\nX-More: ")
        for _ in range(4000):                           # 64 MiB, where a line may come
            conn.sendall(b"a" * 2**14)
        server.over.wait(60)
    monkeypatch.setattr(fetch_lists, "QUIET_SECONDS", 1.0)         # an antivirus may hold such an answer back
    server = online("www.spamhaus.org", endless)
    assert why_once_connected() == "stopped"


FILE = drop(GOOD["drop4"]).encode()
ODD = {
    "less than it announced": (page(FILE[:900], announced=len(FILE)), "stopped"),
    "cut in the head": (b"HTTP/1.1 200 OK\r\nContent-Le", "stopped"),
    "cut between two lines of the head": (b"HTTP/1.1 200 OK\r\nConnection: close\r\n", "stopped"),
    "a head and nothing after it": (page(b"", announced=False), "stopped"),      # a program between may end the head
    "cut in the first line": (b"HTTP/1.1 2", "stopped"),
    "nothing at all": (b"", "stopped"),
    "not http": (b"\x00\x01\x02 hello\r\n\r\n", "stopped"),
    "pieces of no length": (page(b"zz\r\n" + FILE, "200 OK", "Transfer-Encoding: chunked", announced=False), "stopped"),
    "pieces, the last one missing": (page(b"400\r\n" + FILE[:900], "200 OK", "Transfer-Encoding: chunked",
                                          announced=False), "stopped"),
    "a piece of a length below nothing": (page(b"-5\r\n" + FILE, "200 OK", "Transfer-Encoding: chunked",
                                               announced=False), "stopped"),
    "headers without end": (b"HTTP/1.1 200 OK\r\n" + b"X-More: a\r\n" * 5000 + b"\r\n" + FILE, "stopped"),
    "packed": (page(gzip.compress(FILE), "200 OK", "Content-Encoding: gzip"), "form"),
    "packed, and large when unpacked": (page(gzip.compress(b"\n" * 50_000_000), "200 OK", "Content-Encoding: gzip"),
                                        "form"),
    "not utf-8": (page(FILE + b"\xff\xfe"), "form"),
    "utf-16": (page(FILE.decode().encode("utf-16")), "form"),
    "half a sign at the end": (page(FILE + "é".encode()[:1]), "form"),
}


@pytest.mark.parametrize("name", ODD)
def test_an_answer_that_is_cut_or_not_what_it_says_is_no_file(online, name):
    answer, reason = ODD[name]
    online("www.spamhaus.org", answer)
    assert why(fetch_lists.fetch, URL, 2**20) == reason


def test_a_shorter_length_than_was_sent_is_only_a_part_and_no_list(online):
    online("www.spamhaus.org", page(FILE, announced=900))
    part = fetch_lists.fetch(URL, 2**20)
    assert part == FILE[:900].decode()
    with pytest.raises(ListError):
        lists.read_drop(part)


def test_a_server_that_cannot_prove_who_it_is_is_asked_nothing(servers, monkeypatch):
    made, real = [], ssl.create_default_context

    def context(*args, **more):
        made.append(real(*args, **more))
        return made[-1]
    monkeypatch.setattr(ssl, "create_default_context", context)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    server = servers(page(drop(GOOD["drop4"])), raw=True)           # answers before it was asked, and without a proof
    assert why(fetch_lists.fetch, f"https://127.0.0.1:{server.port}/drop/drop_v4.json", 2**20) == "proof"
    assert b"GET" not in server.asked and b"FirewallMate" not in server.asked
    assert len(made) == 1 and made[0].verify_mode == ssl.CERT_REQUIRED and made[0].check_hostname is True


@pytest.mark.skipif(not CERTIFICATE.is_file(), reason="this Python came without its test certificates")
def test_a_certificate_that_the_server_signed_itself_is_refused(servers, monkeypatch):
    proof = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    proof.load_cert_chain(CERTIFICATE)
    monkeypatch.setattr(urllib.request, "getproxies", dict)
    server = servers(page(drop(GOOD["drop4"])), proof=proof)
    assert why(fetch_lists.fetch, f"https://127.0.0.1:{server.port}/drop/drop_v4.json", 2**20) == "proof"
    assert server.asked == b""


# ------------------------------------------------------------- a hostile file
LONG = 2**20
RULE = 'alert ip [1.2.3.4] any -> $HOME_NET any (msg:"ET COMPROMISED x"; '
TRAPS = {
    "addresses without end": "alert ip [" + "1," * (LONG // 2),
    "a rule that never closes": RULE + "a)" * (LONG // 2),
    "a name that never closes": RULE[:-4] + "x" * LONG,
    "dates without end": RULE + "updated_at 2026_06_1" * (LONG // 20) + ")",
    "many short rules": (RULE + ")\n") * (LONG // 70),
    "empty lines": "\n" * LONG,
    "odd line ends": "\u2028\x0b\x0c\x1c\x1d\x1e\x85\u2029" * (LONG // 8),
    "brackets": "{" * LONG,
    "a number without end": '{"cidr": "20.1.2.0/24", "n": ' + "9" * LONG + "}",
    "a number beyond all": '{"type": "metadata", "records": 1e999999, "timestamp": 1e999999}',
    "rows of nothing": "{}\n" * (LONG // 3),
    "rows inside rows": '{"cidr": ' * (LONG // 9),
    "a long copyright": drop(GOOD["drop4"], copyright="<" * LONG),
}


@pytest.mark.parametrize("name", TRAPS)
def test_no_file_takes_long_to_refuse(name):
    said: list = []

    def read():
        for reader in (lists.read_drop, lists.read_rules):
            try:
                said.append(reader(TRAPS[name]))
            except ListError:
                said.append(None)
    reading = threading.Thread(target=read, daemon=True)
    reading.start()
    reading.join(30)                                    # it is a fraction of a second
    if name == "a long copyright":                      # a good list, and the copyright is no part of it
        assert said == [(GOOD["drop4"], "2026-06-09", 1_781_000_000), None]
    else:
        assert said == [None, None]


@pytest.mark.parametrize("last", [
    '"records": 300, "records": 299', '"records": 300.0', '"records": NaN', '"records": 1e400', '"records": -0',
    '"records": [300]', '"records": 300, "timestamp": 1781000000.5', '"records": 300, "timestamp": Infinity',
    '"records": 300, "timestamp": -1781000000', '"records": 300, "timestamp": 1781000000, "timestamp": "now"'])
def test_a_drop_file_with_odd_numbers_in_its_last_line_is_not_read(last):
    rows = "".join(json.dumps({"cidr": e}) + "\n" for e in GOOD["drop4"])
    assert lists.read_drop(rows + '{"type": "metadata", "records": 300, "timestamp": 1781000000}')[0] == GOOD["drop4"]
    with pytest.raises(ListError):
        lists.read_drop(rows + '{"type": "metadata", ' + last + "}")


def test_a_row_that_says_two_things_is_read_one_way_and_checked_that_way():
    rows = "".join(f'{{"cidr": "{e}", "cidr": "10.{n % 250}.0.0/16"}}\n' for n, e in enumerate(GOOD["drop4"]))
    entries = lists.read_drop(rows + '{"type": "metadata", "records": 300, "timestamp": 1781000000}')[0]
    assert entries[0] == "10.0.0.0/16"
    with pytest.raises(ListError, match="not on the internet"):
        lists.checked(SOURCES["drop4"], entries)


SIX = ["::ffff:20.1.2.0/120", "::ffff:1401:200/120", "0:0:0:0:0:ffff:1401:200/120", "::20.1.2.0/120", "::1401:200/120",
       "64:ff9b::20.1.2.0/120", "64:ff9b::1401:200/120", "64:ff9b:1::1401:200/120", "2002:1401:200::/48",
       "2001:0:1401:200::/64", "::ffff:0:20.1.2.0/120", "::/24", "::1/128", "100::/64", "fec0::/24", "ff0e::/24",
       "4000::/24", "2a0f:1::20.1.2.0/120"]


@pytest.mark.parametrize("entry", SIX)
def test_an_ipv4_address_inside_an_ipv6_one_is_on_no_list(entry):
    """However it is written: the one that passes is an ordinary network of its owner, and names no IPv4 address."""
    with pytest.raises(ListError, match="wrong kind"):
        lists.checked(SOURCES["drop4"], [*GOOD["drop4"], entry])
    if entry == SIX[-1]:
        taken = lists._Table({"drop6": lists.checked(SOURCES["drop6"], [*GOOD["drop6"], entry])})
        assert taken.find("20.1.2.9") is None and taken.find("::ffff:20.1.2.9") is None
        assert taken.find("2a0f:1::1401:209") == ("drop6", "2a0f:1::1401:200/120")
    else:
        with pytest.raises(ListError, match="not on the internet"):
            lists.checked(SOURCES["drop6"], [*GOOD["drop6"], entry])


# ----------------------------------------------------- the dashboard of the tests
@pytest.fixture
def pc(sentinel, snap, monkeypatch):
    """The dashboard with the lists switched on, and a program that holds lists.key and nothing else."""
    client, owner = sentinel
    clock = Clock()
    held = lists.Lists(app._lists_chosen, "2.0.1", clock)
    told: list[tuple[str, str]] = []
    monkeypatch.setattr(app, "_lists_choice", {"on": True, "at": "12:00"})
    monkeypatch.setattr(app, "_lists_choice_read", True)
    monkeypatch.setattr(app, "threat_lists", held)
    monkeypatch.setattr(app, "hits", lists.Hits(held.find, lambda pid: ("browser", "program folder"), clock))
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    monkeypatch.setattr(app.threat, "_toast_async", lambda title, text: told.append((title, text)))

    def post(path, body=None, key=LISTS_KEY, **more):
        return client.post(path, json=body, headers={**owner, web.HEADER: key}, **more)

    def begin() -> str:
        """A download begins, and the thief asks for the job before fetch_lists.py does."""
        clock.now += BETWEEN
        assert held.begin(by_hand=True)
        return post("/api/lists/job", {}).get_json()["run"]

    def state() -> dict:
        return client.get("/api/state", headers=owner).get_json()
    return SimpleNamespace(client=client, owner=owner, clock=clock, held=held, told=told, post=post, begin=begin,
                           state=state)


def hand(pc, run, ident, entries=None, **more):
    """Hand a list in, as fetch_lists.py does. Returns the last answer."""
    entries = GOOD[ident] if entries is None else entries
    for n in range(0, len(entries), 200):
        got = pc.post("/api/lists/part", {"run": run, "list": ident, "entries": entries[n:n + 200]})
        if got.status_code != 200:
            return got
    return pc.post("/api/lists/done", {"run": run, "list": ident, "count": len(entries),
                                       "made": int(pc.clock.now) - 3600, **more})


class Through:
    """In place of fetch_lists.Dashboard: it hands everything to the dashboard of the tests, with the key for lists."""

    def __init__(self, pc):
        self.pc, self.said = pc, []

    def tell(self, path: str, payload: dict) -> dict:
        got = self.pc.post(path, payload)
        self.said.append((path, payload))
        if got.status_code == 409:
            raise ListError(got.get_json()["error"])
        assert got.status_code == 200, got.get_data(as_text=True)
        return got.get_json()


def download(pc, monkeypatch) -> Through:
    """All of fetch_lists.py, from the job to the last list."""
    through = Through(pc)
    monkeypatch.setattr(fetch_lists, "Dashboard", lambda port: through)
    monkeypatch.setattr(fetch_lists, "elevated", lambda: False)
    monkeypatch.setattr(sys, "argv", ["fetch_lists.py"])
    pc.clock.now += BETWEEN
    assert pc.held.begin(by_hand=True)
    assert fetch_lists.main() == 0
    return through


FILES = {path_of(SOURCES["drop4"].url): drop(GOOD["drop4"]), path_of(SOURCES["drop6"].url): drop(GOOD["drop6"]),
         path_of(SOURCES["hosts"].url): rules([e[:-3] for e in GOOD["hosts"]]),
         path_of(lists.RELEASE_URL): json.dumps({"tag_name": "v2.0.1", "body": WORDS})}


def the_files(change=lambda path, text: page(text)):
    def answer(conn, asked):
        path = asked.split(b" ")[1].decode()
        return change(path, FILES[path])
    return answer


# ----------------------------------------------------------- all of a download
def test_good_files_from_the_three_servers_are_in_use_after_one_run(pc, online, monkeypatch):
    for host in HOSTS:
        online(host, the_files())
    through = download(pc, monkeypatch)
    view = pc.state()["lists"]
    assert [(g["inUse"], g["entries"], g["problem"]) for g in view["groups"]] == [(True, 340, ""), (True, 300, "")]
    assert view["release"] == {"latest": "2.0.1", "newer": False, "problem": ""} and view["running"] is False
    assert pc.held.find("20.5.8.77") and pc.held.find("30.0.7.3") and pc.told == []
    assert all(len(json.dumps(payload)) < web.MAX_BODY for _, payload in through.said)


SPOILED = {
    "sent elsewhere": (lambda path, text: page("", "302 Found", f"Location: https://{ELSEWHERE}{path}"),
                       lists.REASONS["refused"]),
    "a page in its place": (lambda path, text: page(f"<html><script>alert('{WORDS}')</script></html>"),
                            lists.REASONS["form"]),
    "cut": (lambda path, text: page(text[:len(text) // 2], announced=len(text.encode())), lists.REASONS["stopped"]),
    "half of it, as if that were all": (lambda path, text: page(text[:len(text) // 2]), lists.REASONS["form"]),
    "too large": (lambda path, text: page(text + " " * 2**20), lists.REASONS["large"]),
    "one entry more": (lambda path, text: page(text.replace("20.0.8.0/24", "10.0.8.0/24").replace(
        "2a0f:1::/32", "fd00:1::/32").replace("[30.0.7.1,", "[192.168.7.1,30.0.7.1,")), "is not on the internet"),
}


@pytest.mark.parametrize("name", SPOILED)
def test_spoiled_files_leave_the_old_lists_in_use_and_only_our_own_words_on_the_page(pc, online, monkeypatch, name):
    change, problem = SPOILED[name]
    for host in HOSTS:
        online(host, the_files())
    download(pc, monkeypatch)
    other = online(ELSEWHERE, page(drop(GOOD["drop4"])))
    for host in HOSTS:
        online(host, the_files(change))
    download(pc, monkeypatch)
    view, text = pc.state()["lists"], json.dumps(pc.state())
    assert [g["inUse"] for g in view["groups"]] == [True, True] and pc.held.find("20.5.8.77")
    assert all(problem in g["problem"] for g in view["groups"]), view["groups"]
    assert (problem in view["release"]["problem"]) is (name != "one entry more")
    assert other.received == [] and WORDS not in text and "<" not in json.dumps(view) and pc.told == []


@pytest.mark.parametrize("ident", ["drop4", "hosts"])
def test_one_entry_that_is_far_too_long_harms_no_other_list(pc, online, monkeypatch, ident):
    long, mine = "1" * (web.MAX_BODY + 1), path_of(SOURCES[ident].url)
    spoiled = {"drop4": drop([long, *GOOD["drop4"]]), "hosts": rules([long, "30.0.7.1"])}[ident]
    for host in HOSTS:
        online(host, the_files(lambda path, text: page(spoiled if path == mine else text)))
    through = download(pc, monkeypatch)
    view = pc.state()["lists"]
    assert {i for i in SOURCES if i not in pc.held._parts} == {ident} and view["release"]["latest"] == "2.0.1"
    assert [g["problem"] for g in view["groups"] if g["problem"]] == [lists.REASONS["form"]]
    assert view["running"] is False and all(len(json.dumps(p)) < web.MAX_BODY for _, p in through.said)


JOBS = [["drop4", "release"], ["drop4", "http://elsewhere.example/x", "https://elsewhere.example/x", "release"],
        ["DROP4", "drop4 ", "../drop4", "drop5", "", 7, None, ["drop4"], {"drop4": 1}, "drop4", "release", "release\n"]]


@pytest.mark.parametrize("fetch", JOBS)
def test_whatever_the_job_names_only_the_fixed_addresses_are_asked(monkeypatch, fetch):
    asked, said = [], []

    class Dashboard:
        def __init__(self, port):
            self.port = port

        def tell(self, path, payload):
            said.append((path, payload))
            return {"ok": True, "run": "r" * 32, "fetch": fetch}

    def get(url, limit):
        asked.append((url, limit))
        raise fetch_lists.FetchError("offline")
    monkeypatch.setattr(fetch_lists, "Dashboard", Dashboard)
    monkeypatch.setattr(fetch_lists, "elevated", lambda: False)
    monkeypatch.setattr(sys, "argv", ["fetch_lists.py"])
    assert fetch_lists.main(get) == 0
    assert asked == [(URL, 2**20), (lists.RELEASE_URL, 2**20)]
    assert said[1:] == [*(("/api/lists/done", {"run": "r" * 32, "list": ident, "error": "offline"})
                          for ident in ("drop4", "release")), ("/api/lists/job", {})]   # once more: the patterns


def test_as_administrator_it_asks_nobody(pc, monkeypatch):
    through = Through(pc)
    monkeypatch.setattr(fetch_lists, "Dashboard", lambda port: through)
    monkeypatch.setattr(fetch_lists, "elevated", lambda: True)
    monkeypatch.setattr(sys, "argv", ["fetch_lists.py"])
    assert pc.held.begin() and fetch_lists.main(lambda url, limit: pytest.fail("it went for a file")) == 0
    assert [payload.get("error") for _, payload in through.said[1:-1]] == ["administrator"] * 4
    assert through.said[-1] == ("/api/lists/job", {})               # asked once more, for the patterns only
    assert "never runs like that" in pc.state()["lists"]["groups"][0]["problem"]


@pytest.mark.parametrize("answer", [
    '{"tag_name": "v9.9.9<script>"}', '{"tag_name": "v9.9.9 ' + WORDS + '"}', '{"tag_name": "vv9.9.9"}',
    '{"tag_name": "9.9"}', '{"tag_name": ["v9.9.9"]}', '{"tag_name": {"v": "9.9.9"}}', '{"tag_name": 9.9}',
    '{"name": "v9.9.9"}', '["tag_name"]', '"tag_name"', "tag_name: v9.9.9", '{"tag_name": "v\uff19.\uff19.\uff19"}',
    '{"tag_name": "v9.9.9\\n"}', '{"tag_name": "v99999.9.9"}', '{"tag_name": "v0.0.0"}', "[" * 100_000,
    '{"tag_name": ' + "9" * 5000 + "}", ""])
def test_an_answer_about_the_newest_version_that_is_no_version(answer):
    said: list = []
    dashboard = SimpleNamespace(tell=lambda path, payload: said.append((path, payload)))
    fetch_lists.bring(dashboard, "r", "release", lambda url, limit: answer)       # type: ignore[arg-type]
    assert said == [("/api/lists/done", {"run": "r", "list": "release", "error": "form"})]


@pytest.mark.parametrize("odd", ["\x00", "\x1b[2J", "\x7f", "\t", "é"])
def test_a_pattern_file_that_is_not_plain_text_is_not_even_handed_over(odd):
    said: list = []
    dashboard = SimpleNamespace(tell=lambda path, payload: said.append(payload))
    fetch_lists.bring_patterns(dashboard, "r", lambda url, limit: "{}\n" + odd)   # type: ignore[arg-type]
    assert said == [{"run": "r", "error": "form"}]
    fetch_lists.bring_patterns(dashboard, "r", lambda url, limit: "{}\r\n{ }\n")  # type: ignore[arg-type]
    assert said[1:] == [{"run": "r", "text": "{}\r\n{ }\n"}, {"run": "r", "size": 8}]


def test_whatever_is_wrong_with_one_file_the_next_is_still_fetched(monkeypatch):
    said: list = []
    dashboard = SimpleNamespace(tell=lambda path, payload: said.append(payload))

    def odd(text):
        raise OSError(22, "Invalid argument")
    monkeypatch.setitem(lists.READERS, "hosts", odd)
    fetch_lists.bring(dashboard, "r", "hosts", lambda url, limit: "x")            # type: ignore[arg-type]
    assert said == [{"run": "r", "list": "hosts", "error": "form"}]


@pytest.mark.parametrize("ident", ["drop4", "release"])
def test_a_server_that_sends_its_head_for_ever_keeps_nobody_from_the_next_file(ident):
    said, over = [], threading.Event()
    dashboard = SimpleNamespace(tell=lambda path, payload: said.append(payload))
    try:
        fetch_lists.bring(dashboard, "r", ident, lambda url, limit: over.wait(60) and "", 0.1)  # type: ignore[arg-type]
    finally:
        over.set()
    assert said == [{"run": "r", "list": ident, "error": "slow"}]
    # twice the patterns, every list and the release: all of it is over before this process ends itself
    whole = 2 * fetch_lists.PATTERN_SECONDS + (len(lists.SOURCES) + 1) * fetch_lists.LIST_SECONDS
    assert whole < fetch_lists.WHOLE_SECONDS and fetch_lists.LIST_SECONDS > fetch_lists.SECONDS


# -------------------------------------- what answers on the dashboard's port
def holder(then: bytes, key=LISTS_KEY, port=None, **how):
    """A program that holds the key for lists: it proves that, and answers everything else with `then`."""
    def answer(conn, asked):
        if asked.startswith(b"GET /hello?n="):
            nonce = asked.split(b"/hello?n=", 1)[1].split(b" ", 1)[0].split(b"&", 1)[0].decode()
            return page(web.hello_answer(key, port or conn.getsockname()[1], nonce, **(how or {"lists": True})))
        return then
    return answer


@pytest.fixture
def key():
    web.lists_key_path().write_text(LISTS_KEY, encoding="ascii")
    return LISTS_KEY.encode()


WITHOUT_THE_KEY = {
    "a fixed answer": page("0" * 64),
    "a page that asks for the key": page("<html>please send your key</html>"),
    "a refusal": page("locked", "401 Unauthorized"),
    "sends elsewhere": page("", "302 Found", "Location: http://127.0.0.1:9/"),
    "not http": b"\x00\x01\x02 hello\r\n",
    "another key": holder(b"", key="z" * 43),
    "the proof of the dashboard on another port": holder(b"", port=5055),
    "the proof for the owner's key": holder(b"", lists=False),
    "the proof for the helper's key": holder(b"", helper=True),
}


@pytest.mark.parametrize("name", WITHOUT_THE_KEY)
def test_a_program_that_does_not_hold_the_key_is_sent_nothing(servers, key, name):
    server = servers(WITHOUT_THE_KEY[name])
    with pytest.raises(fetch_lists.NoDashboard, match="no FirewallMate answers"):
        fetch_lists.Dashboard(server.port).tell("/api/lists/part", {"run": "r" * 32, "entries": GOOD["drop4"][:5]})
    assert len(server.received) == 1 and re.fullmatch(
        rb"GET /hello\?n=[0-9a-f]{32}&k=lists HTTP/1\.1\r\nHost: 127\.0\.0\.1:\d+\r\nAccept-Encoding: identity\r\n"
        rb"Connection: close\r\n\r\n", server.asked)


def test_without_a_key_of_its_own_it_asks_nobody(servers):
    server = servers(holder(page('{"ok": true}')))
    web.key_path().write_text(SENTINEL_KEY, encoding="ascii")       # the owner's key is not taken in its place
    with pytest.raises(fetch_lists.NoDashboard, match="no key"):
        fetch_lists.Dashboard(server.port)
    assert server.received == []


ANSWERS = {
    "yes": (page('{"ok": true, "run": "abc"}'), {"ok": True, "run": "abc"}),
    "not taken": (page('{"ok": false, "error": "x"}', "409 Conflict"), ListError),
    "not signed in": (page('{"ok": false}', "401 Unauthorized"), fetch_lists.NoDashboard),
    "may not": (page('{"ok": false}', "403 Forbidden"), fetch_lists.NoDashboard),
    "broken": (page("<h1>Internal Server Error</h1>", "500 Oops"), fetch_lists.NoDashboard),
    "sent elsewhere": (page("", "302 Found", "Location: http://127.0.0.1:{other}/api/lists/job"),
                       fetch_lists.NoDashboard),
    "sent elsewhere, to say it again": (page("", "307 Again", "Location: http://127.0.0.1:{other}/api/lists/job"),
                                        fetch_lists.NoDashboard),
    "far too much": (page('{"ok": true, "more": "' + "x" * 200_000 + '"}'), fetch_lists.NoDashboard),
    "no json": (page("<html>"), fetch_lists.NoDashboard),
    "not utf-8": (page(b'{"ok": "\xff"}'), fetch_lists.NoDashboard),
    "brackets": (page("[" * 16_000), fetch_lists.NoDashboard),
    "a list": (page("[1, 2]"), {}),
    "a word": (page('"run"'), {}),
    "cut": (page('{"ok": tr', announced=500), fetch_lists.NoDashboard),
    "nothing": (b"", fetch_lists.NoDashboard),
}


@pytest.mark.parametrize("name", ANSWERS)
def test_whatever_the_dashboard_answers_the_key_goes_nowhere_else(servers, key, name):
    answer, result = ANSWERS[name]
    other = servers(page('{"ok": true}'))
    server = servers(holder(answer.replace(b"{other}", str(other.port).encode())))
    dashboard = fetch_lists.Dashboard(server.port)
    if isinstance(result, dict):
        assert dashboard.tell("/api/lists/job", {}) == result
    else:
        with pytest.raises(result):
            dashboard.tell("/api/lists/job", {})
    assert other.received == [] and server.asked.count(key) == 1


def test_the_key_does_not_go_through_a_proxy(servers, key, monkeypatch):
    proxy = servers(page('{"ok": true}'))
    for name in ("http_proxy", "HTTP_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.port}")
    monkeypatch.delenv("no_proxy", raising=False)
    server = servers(holder(page('{"ok": true}')))
    assert fetch_lists.Dashboard(server.port).tell("/api/lists/job", {}) == {"ok": True}
    assert proxy.received == [] and server.asked.count(key) == 1


# ---------------------------------------- a program that does not hold the key
@pytest.mark.parametrize("path", sorted(path for _, path in web.LISTS_ROUTES))
def test_without_the_key_nothing_is_taken(pc, path):
    run = pc.begin()
    body = {"run": run, "list": "drop4", "entries": GOOD["drop4"], "error": "offline"}
    for headers in ({}, {web.HEADER: ""}, {web.HEADER: "l" * 42}, {web.HEADER: LISTS_KEY + " "},
                    {web.HEADER: LISTS_KEY.upper()}, {"Authorization": f"Bearer {LISTS_KEY}"},
                    {"Cookie": f"zts_5055={LISTS_KEY}"}, {web.PAGE_HEADER: LISTS_KEY}):
        got = pc.client.post(path, json=body, headers={"Host": "127.0.0.1:5055", **headers})
        assert got.status_code == 401, headers
    assert pc.client.post(f"{path}?key={LISTS_KEY}", json=body, headers={"Host": "127.0.0.1:5055"}).status_code == 401
    assert pc.held._run["wanted"] == [*SOURCES, "release"] and pc.held._run["got"] == {}


def test_the_dashboard_proves_that_it_holds_the_key_for_lists_and_a_page_cannot_use_it(pc):
    host, nonce = {"Host": "127.0.0.1:5055"}, "cd" * 16
    said = pc.client.get(f"/hello?n={nonce}&k=lists", headers=host).get_data(as_text=True)
    assert said == web.hello_answer(LISTS_KEY, 5055, nonce, lists=True)
    assert said not in (web.hello_answer(LISTS_KEY, 5055, nonce), web.hello_answer(LISTS_KEY, 5055, nonce, helper=True),
                        web.hello_answer(LISTS_KEY, 5056, nonce, lists=True))
    for more in ({"Origin": f"https://{ELSEWHERE}"}, {"Sec-Fetch-Site": "cross-site"}, {"Host": ELSEWHERE}):
        got = pc.client.post("/api/lists/job", json={}, headers={**pc.owner, web.HEADER: LISTS_KEY, **more})
        assert got.status_code == 403, more


def test_a_dashboard_without_that_key_knows_no_lists():
    other = Flask("other")
    web.protect(other, 5057, key=SENTINEL_KEY, helper_key=HELPER_KEY)
    client, host = other.test_client(), {"Host": "127.0.0.1:5057"}
    assert client.get("/hello?n=" + "ab" * 16 + "&k=lists", headers=host).status_code == 404
    assert client.post("/api/lists/job", json={}, headers={**host, web.HEADER: LISTS_KEY}).status_code == 401
    assert client.post("/api/lists/job", json={}, headers={**host, web.HEADER: ""}).status_code == 401


# ------------------------------------------------- a program that stole lists.key
ROUTES = sorted({(method, rule.rule) for rule in app.app.url_map.iter_rules() if rule.endpoint != "static"
                 for method in rule.methods - {"HEAD", "OPTIONS"}} - {("GET", "/hello"), ("GET", "/logout")})
OPEN = {("POST", "/api/lists/job"), ("POST", "/api/lists/part"), ("POST", "/api/lists/done"),
        ("POST", "/api/patterns/part"), ("POST", "/api/patterns/done")}     # the pattern database comes the same way


def test_the_key_for_lists_opens_these_things_and_no_others():
    assert web.LISTS_ROUTES == OPEN and set(ROUTES) >= OPEN and not OPEN & web.HELPER_ROUTES
    assert {("POST", "/api/lists/choose"), ("POST", "/api/lists/now"), ("POST", "/api/respond"), ("POST", "/api/block"),
            ("POST", "/api/allowlist"), ("GET", "/api/state"), ("GET", "/api/events")} <= set(ROUTES) - OPEN


@pytest.mark.parametrize("method,path", ROUTES)
def test_every_route_with_the_key_for_lists(pc, method, path):
    got = pc.client.open(path, method=method, json={} if method != "GET" else None,
                         headers={**pc.owner, web.HEADER: LISTS_KEY})
    text = got.get_data(as_text=True)
    refused = got.status_code == 403 and ("downloads lists may not" in text or (path == "/" and "locked" in text))
    assert refused is ((method, path) not in OPEN), (got.status_code, text[:200])
    assert got.status_code != 401


@pytest.mark.parametrize("method,path", [
    ("POST", "/api/lists/job/"), ("POST", "//api/lists/job"), ("POST", "/api/lists/Job"), ("POST", "/api/lists/job;x"),
    ("POST", "/api/lists/../lists/now"), ("POST", "/api/lists/job/../now"), ("POST", "/api/lists/job%2f..%2fnow"),
    ("GET", "/api/lists/job"), ("PUT", "/api/lists/done"), ("DELETE", "/api/lists/part"), ("POST", "/api/lists")])
def test_an_address_that_only_looks_like_one_of_the_three_is_refused(pc, method, path):
    got = pc.client.open(path, method=method, json={}, headers={**pc.owner, web.HEADER: LISTS_KEY})
    assert got.status_code in (400, 403, 404, 405)
    assert pc.held.view()["running"] is False and pc.held.wait() == 0


def test_the_thief_cannot_switch_the_lists_on_start_a_download_or_sign_in(pc, monkeypatch):
    monkeypatch.setattr(app, "_lists_choice", {"on": False, "at": "12:00"})
    assert pc.post("/api/lists/choose", {"on": True}).status_code == 403
    assert pc.post("/api/lists/now", {}).status_code == 403
    assert app._lists_chosen() == (False, "12:00") and pc.post("/api/lists/job", {}).get_json() == {"ok": True}
    proof = web.hello_answer(LISTS_KEY, 5055, "ab" * 16, lists=True)
    for ticket in (web.make_ticket(LISTS_KEY, 5055), LISTS_KEY, proof, f"1.{'ab' * 16}.{proof}"):
        got = pc.client.get(f"/?t={ticket}", headers={"Host": "127.0.0.1:5055"})
        assert got.status_code == 401 and "Set-Cookie" not in got.headers
    monkeypatch.setattr(app, "_lists_choice", {"on": True, "at": "12:00"})
    assert pc.post("/api/lists/job", {}).get_json() == {"ok": True}           # and none begins because it asks


def test_a_message_that_is_too_long_is_not_read(pc):
    run = pc.begin()
    long = pc.post("/api/lists/part", {"run": run, "list": "drop4", "entries": GOOD["drop4"] * 4})
    assert long.status_code == 413 and pc.held._run["got"] == {}
    assert max(len(json.dumps(part)) for part in fetch_lists.in_parts(["2a0f:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"]
                                                                        * 20_000)) + 200 < web.MAX_BODY


def taken(pc) -> bool:
    return pc.held.find("20.5.8.77") is not None


@pytest.mark.parametrize("count", [
    "true", "false", "null", "300.0", '"300"', "[300]", '{"n": 300}', "NaN", "Infinity", "1e400", "-300", "299", "301",
    "3e2", "0", "9" * 400, "9" * 5000, '"300", "count": 1'])
def test_a_count_that_is_not_the_count_takes_nothing(pc, count):
    run = pc.begin()
    assert pc.post("/api/lists/part", {"run": run, "list": "drop4", "entries": GOOD["drop4"]}).status_code == 200
    body = f'{{"run": "{run}", "list": "drop4", "made": {int(pc.clock.now) - 60}, "count": {count}}}'
    got = pc.post("/api/lists/done", None, data=body, content_type="application/json")
    # 410 where what is no JSON leaves the number of the download out
    assert got.status_code in (409, 410) and not taken(pc), got.get_data(as_text=True)


@pytest.mark.parametrize("made", ["true", "null", "1781000000.5", '"1781000000"', "[1781000000]", "NaN", "-Infinity",
                                  "0", "-1781000000", "1", "9" * 5000])
def test_a_date_that_is_no_date_takes_nothing(pc, made):
    run = pc.begin()
    assert pc.post("/api/lists/part", {"run": run, "list": "drop4", "entries": GOOD["drop4"]}).status_code == 200
    body = f'{{"run": "{run}", "list": "drop4", "count": 300, "made": {made}}}'
    got = pc.post("/api/lists/done", None, data=body, content_type="application/json")
    # 410 where what is no JSON leaves the number of the download out
    assert got.status_code in (409, 410) and not taken(pc), got.get_data(as_text=True)


@pytest.mark.parametrize("body", [
    "[" * 8000, '{"run": ' * 2000, "[]", "null", '"run"', "7", "", "{", '{"run": {"a": 1}, "list": []}',
    '{"run": "\ud800"}', '{"run": "\\ud800", "list": "\\udfff", "error": "\\ud800"}',
    '{"run": ["x"], "list": {"drop4": 1}, "entries": {"0": "20.1.2.0/24"}, "error": {"offline": 1}}',
    '{"run": null, "list": "release", "version": ["9.9.9"]}', '{"entries": "20.1.2.0/24"}'])
def test_a_message_of_no_form_is_refused_and_breaks_nothing(pc, body):
    run = pc.begin()
    for path in sorted(p for _, p in OPEN):
        got = pc.post(path, None, data=body.encode("utf-8", "surrogatepass"), content_type="application/json")
        assert got.status_code in ((200,) if path.endswith("job") else (400, 409, 410)), (path, got.status_code)
    assert hand(pc, run, "drop4").status_code == 200 and taken(pc)


def too_deep(*_args, **_named):
    """What Python 3.11 to 3.13 say to brackets inside brackets, thousands deep. A newer one only says it to
    more of them than fit into a message."""
    raise RecursionError("maximum recursion depth exceeded while decoding")


def test_brackets_too_deep_to_read_are_refused_on_every_python(pc, monkeypatch):
    run = pc.begin()
    with monkeypatch.context() as patch:
        patch.setattr(app.app.json, "loads", too_deep)
        for path in sorted(p for _, p in OPEN if not p.endswith("job")):
            got = pc.post(path, None, data=b"[[", content_type="application/json")
            assert got.status_code in (400, 409, 410), (path, got.status_code)
    assert hand(pc, run, "drop4").status_code == 200 and taken(pc)


def test_an_answer_too_deep_to_read_is_no_answer_on_every_python(servers, key, monkeypatch):
    dashboard = fetch_lists.Dashboard(servers(holder(page("[["))).port)
    monkeypatch.setattr(fetch_lists.plain, "json",
                        SimpleNamespace(JSONDecodeError=json.JSONDecodeError, loads=too_deep))
    with pytest.raises(fetch_lists.NoDashboard):
        dashboard.tell("/api/lists/job", {})


SCRIPT = "<script>alert(1)</script>"
ENTRIES = [SCRIPT, "<img src=x onerror=alert(1)>", "20.1.2.0/24<b>", "20.1.2.0/24\u202e", "20.1.2.0/24\u200b",
           "\uff12\uff10.1.2.0/24", "20.1.2.0/\uff12\uff14", "20.1.2.0/24\x00", "\x1b[2J20.1.2.0/24",
           "20.1.2.0/24\r\nX-ZTS-Key: x",
           "20.1.2.0/99999999999999999999", "20.1.2.0/-1", "20.1.2.0/ 24", "20.1.2.0/24/24", "20.1.2/24",
           "0x14.1.2.0/24", "335610368/24", "20.1.2.0/255.255.255.0", "20.1.2.0%eth0/24", "[20.1.2.0]/24",
           "20.1.2.0/24 " + WORDS, WORDS, "x" * 49, 7, None, True, 20.1, ["20.1.2.0/24"], {"cidr": "20.1.2.0/24"}]


def test_an_entry_that_is_no_network_spoils_the_list_and_is_not_shown(pc):
    hand(pc, pc.begin(), "drop4")
    for entry in ENTRIES:
        got = hand(pc, pc.begin(), "drop4", [*GOOD["drop4"][1:], entry])
        said, shown = got.get_data(as_text=True), json.dumps(pc.held.view())
        assert got.status_code == 409 and "not an address" in said, entry
        assert pc.held.find("20.0.8.77") and "not an address" in pc.held.view()["groups"][0]["problem"], entry
        if isinstance(entry, str):
            assert entry not in said + shown and json.dumps(entry)[1:-1] not in said + shown, entry
    view = pc.state()["lists"]
    assert "not an address" in view["groups"][0]["problem"] and "<" not in json.dumps(view)


def test_a_network_that_is_named_as_the_reason_is_written_by_this_program(pc):
    got = hand(pc, pc.begin(), "drop4", [*GOOD["drop4"], "010.000.0.0/016"])
    assert got.status_code == 409 and "not an address" in got.get_json()["error"]
    got = hand(pc, pc.begin(), "drop6", [*GOOD["drop6"], "2A0F:0001::/32"])
    assert got.status_code == 409 and "not an address" in got.get_json()["error"]
    got = hand(pc, pc.begin(), "drop6", [*GOOD["drop6"], "fd00:0000:0000::/048"])
    assert got.get_json()["error"] == "it holds a network that is not on the internet (fd00::/48)"


def test_no_words_of_the_thief_are_on_the_page_in_a_notification_or_in_what_an_ai_is_asked(pc, monkeypatch):
    for version in (f"9.9.9 {WORDS}", "9.9.9<b>", "\uff19.\uff19.\uff19", "9.9.9\n", ["9.9.9"], 9.9, None, WORDS):
        got = pc.post("/api/lists/done", {"run": pc.begin(), "list": "release", "version": version})
        assert got.status_code == 409 and "not a version number" in got.get_json()["error"], version
    run = pc.begin()
    for ident in (WORDS, SCRIPT, "release ", ["release"]):
        for path, more in (("/api/lists/part", {"entries": [WORDS]}), ("/api/lists/done", {"error": WORDS}),
                           ("/api/lists/done", {"version": "9.9.9"}), ("/api/lists/done", {"count": 0, "made": 1})):
            assert pc.post(path, {"run": run, "list": ident, **more}).status_code == 410
    assert hand(pc, run, "drop4", note=WORDS).status_code == 200
    assert hand(pc, run, "drop6", note=f"2026-06-15 (c) 2026 The Spamhaus Project SLU. {WORDS}").status_code == 200
    assert pc.post("/api/lists/done", {"run": run, "list": "hosts", "error": WORDS, WORDS: WORDS}).status_code == 200
    assert pc.post("/api/lists/done", {"run": run, "list": "release", "error": [WORDS]}).status_code == 200
    state = pc.state()
    assert pc.told == [] and WORDS not in json.dumps(state) and "<" not in json.dumps(state["lists"])
    drop_row, hosts_row = state["lists"]["groups"]
    assert drop_row["note"] == f"{lists._date(pc.clock.now - 3600)} (c) The Spamhaus Project" and drop_row["inUse"]
    again = lists.Lists(app._lists_chosen, "2.0.1", pc.clock)          # what was kept, read after a restart
    assert again.view()["groups"][0]["note"] == drop_row["note"] and WORDS not in json.dumps(again.view())
    assert hosts_row["problem"] == "it could not be downloaded" and hosts_row["note"] == ""
    assert state["lists"]["release"] == {"latest": None, "newer": False, "problem": "it could not be downloaded"}

    pc.clock.now += 3600
    app.hits.add("tcp", "out", 1, 50000, "20.5.8.77", 443)
    app._on_listed()
    finding, = (e for e in app._latest_events if e["kind"] == "listed")
    monkeypatch.setattr(advisor, "_api", lambda port, path, payload=None, method=None: pc.client.get(
        path, headers={**pc.owner, web.HEADER: HELPER_KEY}).get_json())
    asked = advisor.build_prompt(5055)[0] + advisor.build_question(5055, finding["key"])[0]
    assert '"on_the_list_of": "networks run by criminals"' in asked
    assert WORDS not in asked and "Spamhaus" not in asked and "20.5.8" not in asked and drop_row["note"] not in asked


def test_the_one_thing_the_thief_can_have_said_is_a_version_number_once(pc):
    run = pc.begin()
    assert pc.post("/api/lists/done", {"run": run, "list": "release", "version": "9999.9999.9999"}).status_code == 200
    assert pc.told == [("FirewallMate 9999.9999.9999 is out",
                        f"You have {app.__version__}. Nothing was downloaded: the dashboard has the link to it.")]
    for _ in range(3):
        got = pc.post("/api/lists/done", {"run": pc.begin(), "list": "release", "version": "9999.9999.9999"})
        assert got.status_code == 200
    assert len(pc.told) == 1 and pc.state()["lists"]["release"]["latest"] == "9999.9999.9999"


def decide(event: dict) -> respond.Responder:
    """What the part that can block makes of one finding, with nothing in its way."""
    judge = respond.Responder(blocks=app.responder.blocks)
    judge.consider([event], lambda ip: "")
    return judge


def test_a_stolen_key_makes_this_pc_block_nobody(pc):
    """A list of the thief's own, with the address of somebody who then connects to the remote desktop."""
    run = pc.begin()
    assert hand(pc, run, "drop4").status_code == 200 and hand(pc, run, "hosts").status_code == 200
    pc.clock.now += 3600
    app.hits.add("tcp", "in", 4, 3389, "20.5.8.77", 50000)
    app.hits.add("tcp", "in", 4, 3389, "30.0.7.3", 50000)
    app._on_listed()
    found = [e for e in app._latest_events if e["kind"] == "listed"]
    assert [(e["severity"], e["source"]) for e in found] == [("warning", "20.5.8.77"), ("warning", "30.0.7.3")]
    assert len(pc.told) == 2 and all("Nothing was blocked" in text for _, text in pc.told)
    app.responder.consider(app._latest_events, lambda ip: "")
    assert app.responder._cases == {} and app.responder.blocks.active() == {}
    for event in found:
        assert decide({**event, "severity": "critical"})._cases == {}
        assert len(decide({**event, "kind": "inbound"})._cases) == 1          # the same from what this PC saw itself
    assert pc.state()["response"]["cases"] == [] and pc.state()["blocked"] == []


# ---------------------------------------- a question whose answer can block somebody
STRANGER = {"key": "inbound:198.51.100.7:3389", "severity": "critical", "kind": "inbound", "source": "198.51.100.7",
            "title": "198.51.100.7 connected to Remote Desktop", "detail": "x", "ts": "2026-06-15T11:00:00+0000",
            "meta": {"port": 3389, "proc": "svchost", "via": "other"}}


def test_a_question_that_can_block_somebody_holds_no_finding_from_a_list(pc, monkeypatch):
    def data(prompt: str) -> dict:
        return json.loads(prompt.split("DATA:\n", 1)[1])

    def question(key=STRANGER["key"], head=advisor.DECIDE, past=False) -> dict:
        return data(advisor.build_question(5055, key, head, past)[0])
    monkeypatch.setattr(advisor, "_api", lambda port, path, payload=None, method=None: pc.client.get(
        path, headers={**pc.owner, web.HEADER: HELPER_KEY}).get_json())
    core.append_event(STRANGER)
    monkeypatch.setattr(app, "_latest_events", [dict(STRANGER)])
    before = question()

    run = pc.begin()
    assert hand(pc, run, "drop4").status_code == 200 and hand(pc, run, "hosts").status_code == 200
    pc.clock.now += 3600
    app.hits.add("tcp", "in", 4, 3389, "20.5.8.77", 50000)
    app.hits.add("tcp", "out", 1, 50000, "30.0.7.3", 443)
    app.hits.add("tcp", "in", 4, 3389, STRANGER["source"], 50000)        # not on a list: nothing comes of it
    app._on_listed()
    found = [e for e in app._latest_events if e["kind"] == "listed"]
    assert [e["severity"] for e in found] == ["warning", "info"] and app._latest_events[0] == STRANGER

    with_lists = question(head=advisor.QUESTION)
    assert {"listed"} < {f["kind"] for f in with_lists["context"]["current_findings"]}
    assert "listed" in {row["kind"] for row in with_lists["context"]["alert_history"]}
    after, past = question(), question(past=True)
    assert "listed" not in json.dumps(after) + json.dumps(past) and "on_the_list_of" not in json.dumps(after)
    assert after["context"] == past["context"] == before["context"]           # the counts and the level too
    assert after["finding"] == before["finding"] and after["about_this_kind"] == before["about_this_kind"]
    for event in found:
        assert question(event["key"], advisor.QUESTION)["finding"]["kind"] == "listed"
        for past in (False, True):
            with pytest.raises(advisor.FindingGone):
                advisor.build_question(5055, event["key"], advisor.DECIDE, past)


def test_many_listed_addresses_do_not_weigh_in_on_a_question_that_can_block(pc, monkeypatch):
    """Neither by their number nor by the line that sums them up in the history, nor by a list that is no good."""
    monkeypatch.setattr(advisor, "_api", lambda port, path, payload=None, method=None: pc.client.get(
        path, headers={**pc.owner, web.HEADER: HELPER_KEY}).get_json())
    core.append_event(STRANGER)
    monkeypatch.setattr(app, "_latest_events", [dict(STRANGER)])

    def question(head):
        return json.loads(advisor.build_question(5055, STRANGER["key"], head)[0].split("DATA:\n", 1)[1])
    before = question(advisor.DECIDE)
    many = [{"key": f"listed:{n}", "severity": "warning", "kind": "listed", "title": "t", "detail": "d",
             "source": f"20.5.8.{n}", "ts": STRANGER["ts"], "meta": {}} for n in range(1, 40)]
    monkeypatch.setattr(app, "_latest_events", [dict(STRANGER), *many])
    for kinds in ({"listed": 36}, {"listed": 4, "vpn": 9}):
        core.append_event({"key": "flood:listed:warning", "severity": "warning", "kind": "summary", "title": "36 more",
                           "detail": "d", "source": None, "ts": STRANGER["ts"], "meta": {"count": 36, "kinds": kinds}})
    bad = {"on": True, "running": False, "groups": [{"name": "x", "inUse": False, "problem": "no good"}]}
    monkeypatch.setattr(app, "_lists_view", lambda: bad)
    seen = question(advisor.QUESTION)["context"]
    assert seen["counts"]["warning"] == 39 and "lists" in seen["collector"]["failed_probes"]
    assert "summary" in {row["kind"] for row in seen["alert_history"]}
    assert question(advisor.DECIDE) == before


@pytest.mark.parametrize("made", [0, -1, 2**33, 10**400, 1.5, True, "1", None])
def test_a_date_that_is_none_is_refused_like_any_other_fault(pc, made):
    run = pc.begin()
    assert hand(pc, run, "drop4", made=made).status_code == 409
    assert "does not say how old it is" in json.dumps(pc.state()["lists"])
    assert hand(pc, run, "drop6").status_code == 200            # and the next one is taken


def test_a_list_from_the_future_does_not_keep_the_next_ones_out(pc):
    run = pc.begin()
    late = int(pc.clock.now + 40 * lists.DAY)
    assert hand(pc, run, "drop4", made=late).status_code == 409
    assert "later than this PC's clock" in json.dumps(pc.state()["lists"])
    pc.clock.now += lists.DAY
    run = pc.begin()
    assert hand(pc, run, "drop4", made=int(pc.clock.now - 3600)).status_code == 200


def test_the_process_that_downloads_does_not_stay_whatever_a_server_does():
    code = "import fetch_lists, time; fetch_lists.end_in_time(0.2); time.sleep(50)"
    assert subprocess.run([sys.executable, "-c", code], cwd=ROOT, timeout=40).returncode == 3


def test_that_end_is_set_before_anything_is_asked(monkeypatch):
    order = []

    class Timer:
        def __init__(self, seconds, what, args):
            order.append((seconds, what, args))

        def start(self):
            order.append("started")
    monkeypatch.setattr(threading, "Timer", Timer)
    monkeypatch.setattr(web, "lists_key_path", lambda: order.append("asked") or Path("there is no such file"))
    monkeypatch.setattr(sys, "argv", ["fetch_lists.py"])
    with pytest.raises(SystemExit):
        runpy.run_path(str(ROOT / "fetch_lists.py"), run_name="__main__")
    assert order == [(600.0, os._exit, (3,)), "started", "asked"]
