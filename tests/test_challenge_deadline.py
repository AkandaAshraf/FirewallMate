"""A program on the dashboard's port that never finishes its answer.

FirewallMate asks the port before it starts to watch, so an answer that is
drawn out must not hold it up.
"""
import socket
import threading

import pytest

import sentinel_app
from ztmon import again, web

KEY = "k" * 43
LIMIT = 1.0                 # seconds, for the whole answer
FAR_LESS = 25               # than what is dripping takes, and room for a PC that stands still for a while
STARTS = {"in the headers": b"HTTP/1.1 200 OK\r\nX-Slow: ",
          "in the body": b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n"}


@pytest.fixture(params=sorted(STARTS))
def dripping(request):
    """A listener that sends one more byte every 0.8 seconds for as long as anyone stays: nearly a minute, where it
    announced how many there are. In no read for itself it is silent for as long as LIMIT."""
    door = again.ask(lambda: socket.create_server(("127.0.0.1", 0)))
    over = threading.Event()

    def drip(conn):
        with conn:
            try:
                conn.recv(4096)
                conn.sendall(STARTS[request.param])
                while not over.wait(0.8):
                    conn.sendall(b"a")
            except OSError:
                pass

    def run():
        while True:
            try:
                conn, _ = door.accept()
            except OSError:
                return
            threading.Thread(target=drip, args=(conn,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    yield door.getsockname()[1]
    over.set()
    door.close()


def finishes(work, within: float) -> bool:
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(within)
    return not thread.is_alive()


def test_an_answer_that_never_ends_is_a_stranger_in_time(dripping):
    said = []
    assert finishes(lambda: said.append(web.challenge(dripping, KEY, timeout=LIMIT)), FAR_LESS), "still waiting"
    assert said == [web.STRANGER]


def test_the_watch_starts_whatever_is_on_the_port(dripping, monkeypatch):
    started = []
    real = web.challenge
    monkeypatch.setattr(web, "challenge", lambda port, key: real(port, key, timeout=LIMIT))
    monkeypatch.setattr("sys.argv", ["sentinel_app.py", "--port", str(dripping), "--no-notify"])
    monkeypatch.setattr(web, "protect", lambda app, port, **keys: KEY)
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: started.append("watching"))
    monkeypatch.setattr(sentinel_app.listener, "start", lambda: None)
    monkeypatch.setattr(sentinel_app.listener, "stop", lambda: None)
    monkeypatch.setattr(sentinel_app, "_claim_port", lambda port: None)
    assert finishes(sentinel_app.main, FAR_LESS), "still waiting for the port"
    assert started == ["watching"]


def test_an_endless_answer_is_cut_off(monkeypatch):
    """One that comes fast instead of slowly is not collected without limit."""
    door = again.ask(lambda: socket.create_server(("127.0.0.1", 0)))

    def flood():
        conn, _ = door.accept()
        with conn:
            try:
                while True:
                    conn.sendall(b"x" * 65536)
            except OSError:
                pass
    threading.Thread(target=flood, daemon=True).start()
    try:
        assert web.challenge(door.getsockname()[1], KEY, timeout=5.0) == web.STRANGER
    finally:
        door.close()


@pytest.mark.parametrize("answer", [
    b"HTTP/1.1 200 OK\r\nContent-Length: " + b"9" * 4400 + b"\r\n\r\nx",       # more digits than int() takes
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n",
    b"HTTP/1.1 " + b"9" * 4400 + b" OK\r\n\r\n", b"\x00\xff\r\n\r\n", b"\r\n", b""])
def test_no_answer_from_the_port_ends_the_watch(answer):
    door = again.ask(lambda: socket.create_server(("127.0.0.1", 0)))

    def once():
        conn, _ = door.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(answer)
    threading.Thread(target=once, daemon=True).start()
    try:
        assert web.challenge(door.getsockname()[1], KEY) == web.STRANGER
    finally:
        door.close()


def test_whatever_goes_wrong_in_asking_the_port_it_is_a_stranger(monkeypatch):
    def breaks(port):
        raise ValueError("an answer nobody thought of")
    monkeypatch.setattr(web, "already_serving", breaks)
    assert sentinel_app._on_port(5999) == web.STRANGER
