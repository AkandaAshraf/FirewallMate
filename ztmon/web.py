"""Access control for the local dashboards.

The dashboards run elevated and can change firewall rules, so "it only listens
on 127.0.0.1" is not enough of a boundary. Four things can reach a loopback
port, or sit on it, without being the person at the keyboard:

* another account on the same PC - loopback is shared by every local user;
* a web page open in any browser, which can make the browser send requests
  to 127.0.0.1 (cross-site request forgery);
* a hostile DNS name re-pointed at 127.0.0.1 (DNS rebinding), which turns
  that page's requests into same-origin ones;
* another program listening on the dashboard's port before it starts, hoping
  to be handed whatever the shortcut sends.

So every request must (1) name this server by its loopback address, (2) not
come from another origin, and (3) carry proof of a key that only this Windows
account can read from disk. And before anything is sent to the port, whoever
listens there must prove that it holds the same key.

The key itself never goes into an address or a cookie:

* `GET /hello?n=<nonce>` answers HMAC-SHA256(key, "zts-hello|<port>|<nonce>").
  The shortcut, restart.ps1 and the advisor ask this first and stop if the
  answer is wrong. The port is part of the message, so one dashboard's answer
  is no use against the other.
* The browser is opened with a ticket, `/?t=<ms>.<nonce>.<mac>`, where mac is
  HMAC-SHA256(key, "zts-ticket|<port>|<ms>|<nonce>"). It works once, for a
  minute, on one port, and not on a server that started after it was made.
* The server swaps the ticket for an HttpOnly, SameSite=Strict cookie holding
  a random value made when the process started. It is not the key and says
  nothing about it; restarting the dashboard ends every browser session.
* The page, its scripts and its style stand under an address that is new at
  every start. So nothing that the browser stored of an earlier start, or of
  another program that had the port, is used again.
* Every answer names the start of the dashboard it comes from (X-ZTS-Run, a
  random number that opens nothing). So a window that is signed out knows
  whether there was a restart.
* An answer to a signed-in page, and no other, carries the first 8 digits of
  HMAC-SHA256(key, "zts-window|<port>|<that number>") as X-ZTS-Window. The page
  puts them into its title, unseen, and the shortcut works them out from the
  key. So it knows a window that is still signed in (static/signed-in.js,
  ztmon/window.py).
* Scripts send the key in the X-ZTS-Key header, after the /hello check.
* The AI helper has a second key, which opens only HELPER_ROUTES, and the part
  that downloads the threat lists and the pattern database a third, which opens
  only LISTS_ROUTES.

What this does not stop: software already running as you can read the key
file, exactly as it can read anything else of yours.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import http.client
import io
import mimetypes
import os
import re
import secrets
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from flask import Flask, g, jsonify, make_response, redirect, request
from werkzeug.exceptions import HTTPException, InternalServerError

from . import again, alive, core, faults, statefile

KEY_FILE_NAME = "api.key"
# The AI helper has a key of its own. It opens what the helper needs to do its
# work and nothing else: with it nobody can choose Automatic, approve a
# suggestion, block, trust, or switch a rule.
HELPER_KEY_FILE_NAME = "helper.key"
HELPER_ROUTES = frozenset({
    ("GET", "/api/state"), ("GET", "/api/events"), ("POST", "/api/advice"), ("POST", "/api/advisor/poll"),
    ("POST", "/api/advisor/answer"), ("POST", "/api/advisor/connections"), ("POST", "/api/advisor/decision"),
    ("POST", "/api/advisor/tested")})
# The part that downloads the threat lists (fetch_lists.py) has a key for that and nothing else.
LISTS_KEY_FILE_NAME = "lists.key"
LISTS_ROUTES = frozenset({("POST", "/api/lists/job"), ("POST", "/api/lists/part"), ("POST", "/api/lists/done"),
                          ("POST", "/api/patterns/part"), ("POST", "/api/patterns/done")})
HEADER = "X-ZTS-Key"
PAGE_HEADER = "X-ZTS-Page"
RUN_HEADER = "X-ZTS-Run"
WINDOW_HEADER = "X-ZTS-Window"
MAX_BODY = 16 * 1024

# One prefix per purpose. A MAC made for one can never be presented as the
# other, so the unauthenticated /hello cannot be used to mint a ticket.
HELLO_PREFIX = "zts-hello"
HELPER_PREFIX = "zts-hello-helper"
LISTS_PREFIX = "zts-hello-lists"
TICKET_PREFIX = "zts-ticket"
WINDOW_PREFIX = "zts-window"
TICKET_SECONDS = 60

# What answers on a port, as far as a /hello challenge can tell.
FREE = ""                # nothing accepts connections ("" so it tests false)
OURS = "ours"            # a dashboard holding our key
STRANGER = "stranger"    # something else: it must not be sent anything
REPLY_LIMIT = 16 * 1024  # a dashboard's whole answer is a few hundred bytes

# An idle connection costs the server a slot. The limit stays under what one
# select() call can watch on Windows (512 sockets), and a connection that says
# nothing is dropped after CHANNEL_SECONDS, checked every CLEANUP_SECONDS.
CONNECTION_LIMIT = 400
CHANNEL_SECONDS = 15
CLEANUP_SECONDS = 5
# waitress puts an answer larger than this into a temporary file, and the folder for that is one the account's
# programs can choose (TEMP). So it is more than any answer has: they are made in memory, and stay there.
KEPT_IN_MEMORY = sys.maxsize
# After an answer larger than this the server lets the other side close the connection first, for so many seconds and
# up to one more, since it looks once a second (Connection, below). A small one is closed at once: our own question to
# a port reads until then (_ask).
LARGE_ANSWER = 32 * 1024
GOODBYE_SECONDS = 2.0

_NONCE = re.compile(r"[0-9a-f]{32,64}")
_TICKET = re.compile(r"([0-9]{1,15})\.([0-9a-f]{32,64})\.([0-9a-f]{64})")
_RUN = re.compile(r"[0-9a-f]{8}")

# When this process took each port, by time.time() and by time.monotonic(). A ticket
# made before that was made for whatever held the port earlier, and is refused.
_bound_at: dict[int, tuple[float, float]] = {}

_CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
        "form-action 'none'; frame-ancestors 'none'")

_UNAUTHORISED_PAGE = """<!doctype html><meta charset="utf-8">
<title>%(name)s - locked</title>
<body style="font:14px Segoe UI,sans-serif;background:#0E161D;color:#C9D6DF;padding:48px;max-width:640px">
<h1 style="font-size:18px">This dashboard is locked</h1>
<p>Open %(name)s with its shortcut on the desktop; this window can be closed.</p>
<p><button data-close-window style="font:inherit;padding:6px 14px">Close this window</button></p>
<p style="color:#7B93A6">The shortcut signs the browser in with a one-time ticket made
from the access key, which only your Windows account can read. The dashboard reads
sign-in history and can change firewall rules, so it does not answer requests that
are not signed in, and a restart or an update signs every window out.</p>
<script src="%(start)s/static/signed-in.js"></script>
</body>"""


def key_path() -> Path:
    return core.DATA / KEY_FILE_NAME


def helper_key_path() -> Path:
    return core.DATA / HELPER_KEY_FILE_NAME


def lists_key_path() -> Path:
    return core.DATA / LISTS_KEY_FILE_NAME


def _stored_key(path: Path) -> str | None:
    """The key on disk; "" if the file holds none, None if there is no file.

    Raises OSError if it cannot be read: a file that is only busy may hold a
    good key, and must not be taken for an empty one and replaced.
    """
    for wait in (0.05, 0.1, 0.2, 0.4, None):
        try:
            key = statefile.read_text(path, "ascii").strip()
            return key if len(key) >= 32 else ""
        except FileNotFoundError:
            return None
        except UnicodeError:
            return ""
        except OSError:
            if wait is None:
                raise
            time.sleep(wait)        # held for a moment by a scanner or a backup, say
    raise AssertionError("not reached")


def load_or_create_key(path: Path | None = None) -> str:
    """The access key (or the one at `path`), created on first use.

    It lives in the data folder. Installed, that folder is readable only by
    administrators and the account that ran setup; in a checkout it sits in
    that folder, so keep the checkout in your user profile: there, other
    accounts on the PC cannot read it.

    Both dashboards may start at the same moment and find no key. The file
    appears complete or not at all, and only once, so they agree on one: a
    dashboard holding any other key could not be opened until it restarted.
    """
    path = path or key_path()
    stored = _stored_key(path)
    if stored:
        return stored
    key = secrets.token_urlsafe(32)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    tmp.write_text(key, encoding="ascii")
    try:
        if stored is None:
            try:
                os.link(tmp, path)          # unlike a rename, this never replaces a file
                return key
            except FileExistsError:
                return _stored_key(path) or key
            except OSError:
                pass                        # a file system without links
        core.swap_in(tmp, path)
        return key
    finally:
        with contextlib.suppress(OSError):
            statefile.unlink(tmp)               # not while it is being put in its place: see statefile.replace


def is_loopback_host(host: str) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


# ------------------------------------------------------------ proof of the key
def _mac(key: str, *parts: object) -> str:
    message = "|".join(str(part) for part in parts)
    return hmac.new(key.encode(), message.encode(), hashlib.sha256).hexdigest()


def hello_answer(key: str, port: int, nonce: str, helper: bool = False, lists: bool = False) -> str:
    """What a dashboard holding `key` on `port` answers to GET /hello?n=<nonce>.

    With `&k=helper` or `&k=lists` it proves that it holds that key instead."""
    return _mac(key, LISTS_PREFIX if lists else HELPER_PREFIX if helper else HELLO_PREFIX, int(port), nonce)


def window_number(key: str, port: int, run: str) -> str:
    """What a page signed in to this start of the dashboard on `port` is given for its title (ztmon/window.py)."""
    return _mac(key, WINDOW_PREFIX, int(port), run)[:8]


def make_ticket(key: str, port: int, now: float | None = None) -> str:
    """A one-time sign-in ticket for the dashboard on `port`."""
    stamp = int((time.time() if now is None else now) * 1000)
    nonce = secrets.token_hex(16)
    return f"{stamp}.{nonce}.{_mac(key, TICKET_PREFIX, int(port), stamp, nonce)}"


def ticket_url(key: str, port: int) -> str:
    """The address that signs a browser in. It works once, for a minute."""
    return f"http://127.0.0.1:{int(port)}/?t={make_ticket(key, port)}"


def challenge(port: int, key: str, timeout: float = 4.0, helper: bool = False, lists: bool = False) -> str:
    """Ask whatever listens on `port` to prove it holds `key`.

    Returns FREE, OURS or STRANGER. Nothing secret is sent: only a random
    number, which a holder of the key can sign and nobody else can. `timeout`
    is for the whole reply.
    """
    return _greet(port, key, timeout, helper, lists)[0]


def running(port: int, key: str) -> str:
    """Which start of our dashboard answers on `port`, as RUN_HEADER says it, or "" if that is not known."""
    state, run = _greet(port, key)
    return run if state == OURS and _RUN.fullmatch(run) else ""


def signed_in(port: int, key: str) -> str:
    """The number in the title of a page that is signed in to what answers on `port` now, or "" if not known."""
    run = running(port, key)
    return window_number(key, port, run) if run else ""


def _greet(port: int, key: str, timeout: float = 4.0, helper: bool = False, lists: bool = False) -> tuple[str, str]:
    port = int(port)
    nonce = secrets.token_hex(16)
    try:
        sock = again.connection(("127.0.0.1", port), timeout=1.0)           # never through a proxy
    except OSError:
        return FREE, ""
    with sock:
        try:
            which = "&k=lists" if lists else "&k=helper" if helper else ""
            resp = _ask(sock, f"/hello?n={nonce}{which}", port, time.monotonic() + timeout)
            answer = resp.read(65)
        except Exception:       # whatever cannot be read as our answer is a stranger's: it must never end the watch
            return STRANGER, ""
    good = resp.status == 200 and hmac.compare_digest(answer, hello_answer(key, port, nonce, helper, lists).encode())
    return (OURS if good else STRANGER), resp.headers.get(RUN_HEADER, "")


class _Received:
    """A reply that has already arrived, in the shape HTTPResponse reads from."""

    def __init__(self, data: bytes):
        self._data = data

    def makefile(self, *_args) -> io.BytesIO:
        return io.BytesIO(self._data)


def _ask(sock: socket.socket, path: str, port: int, deadline: float) -> http.client.HTTPResponse:
    """GET `path`, with the whole reply in by `deadline`, however it is sent.

    A time limit on each read alone is no limit: a program that sends one byte
    now and then would keep the caller waiting for good, and FirewallMate asks
    this before it starts to watch.
    """
    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                 "Accept-Encoding: identity\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while len(data) < REPLY_LIMIT:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        sock.settimeout(left)
        part = sock.recv(REPLY_LIMIT - len(data))
        if not part:
            break
        data += part
    received: Any = _Received(data)
    resp = http.client.HTTPResponse(received, method="GET")
    resp.begin()
    return resp


def already_serving(port: int) -> str:
    """What answers on this port: FREE (nothing), OURS or STRANGER.

    A second instance would run a second collector loop against the same
    machine, doubling the PowerShell load for no extra information - but only
    a listener that proves it holds the access key counts as an instance.
    Anything else on the port is a stranger, and must be reported, not
    mistaken for the dashboard.
    """
    return challenge(port, load_or_create_key())


# ------------------------------------------------------------------ the server
def listen_socket(port: int) -> socket.socket:
    """A socket bound to the loopback address that no other socket can share.

    A Windows socket bound the usual way for servers (SO_REUSEADDR) can be
    joined by a second socket on the same address, which then takes over the
    port when the first closes or even before. SO_EXCLUSIVEADDRUSE forbids
    that. Raises OSError if the port is taken.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            sock.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        # "in use" is an answer here, unless any port will do
        refusals = (again.NO_ROOM,) if port else (again.NO_ROOM, again.IN_USE)
        again.ask(lambda: sock.bind(("127.0.0.1", int(port))), refusals)
    except OSError:
        sock.close()
        raise
    _bound_at[sock.getsockname()[1]] = time.time(), time.monotonic()
    return sock


def _one_request_at_a_time() -> type:
    """How the server treats a connection: one question, its answer, and only then the next.

    waitress itself takes as many as fit into one read, and each page file that nobody fetches stays open meanwhile.
    A program on this PC could ask for thousands that way, and Windows lets this process open 8,192 files in all, those
    of the watch among them. No browser asks for a second thing on a connection before it has the first.

    And how it ends one. Some security programs hold back the later parts of a large answer and pass them on a moment
    after the server has closed. Windows then throws those parts away, and whoever asked waits for 19 seconds in vain.
    So the one that asked closes first. By the clock, whatever it still sends: it cannot make the wait longer. No
    thread waits with it, and an idle connection may stay much longer than this anyway (CHANNEL_SECONDS).
    """
    from waitress.channel import HTTPChannel

    class Connection(HTTPChannel):
        more_came = False
        to_close = sending = False
        said = 0            # how large the answer is
        until = 0.0         # all of it is sent, and the other side may close until then (time.monotonic())

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.requests_lock = threading.RLock()      # taken here too, around what waitress does under it

        def received(self, data: bytes) -> bool:
            with self.requests_lock:                    # so no answer is finished before more_came is right
                taken = super().received(data)
                for request in self.requests[1:]:
                    self.more_came = True
                    request.close()
                del self.requests[1:]
            return taken

        @property
        def close_when_flushed(self) -> bool:           # waitress' mark that the connection ends after this answer.
            return self.to_close and not self.sending   # Not shown while the last of it is sent: that would close it

        @close_when_flushed.setter
        def close_when_flushed(self, value: bool) -> None:      # by the thread that answers, at any moment
            self.to_close = value

        def write_soon(self, data: Any) -> int:
            size = super().write_soon(data)
            self.said += size
            return size

        def handle_write(self) -> None:
            self.sending = True
            super().handle_write()
            self.sending = False
            if not self.close_when_flushed or self.total_outbufs_len or not self.connected:
                return
            if self.said > LARGE_ANSWER:
                self.until = self.until or time.monotonic() + GOODBYE_SECONDS
                if time.monotonic() < self.until:
                    return
            super().handle_write()                      # closes it

        def writable(self) -> bool:                     # asked at least once a second (waitress' loop)
            if self.until and not self.will_close and not self.total_outbufs_len:
                return time.monotonic() >= self.until
            return bool(super().writable())

        def readable(self) -> bool:                     # that the other side has closed is seen only by reading
            return bool(self.until and not self.will_close) or super().readable()

        def service(self) -> None:
            self.said = 0
            super().service()
            if self.more_came:                          # the rest gets no answer, and that has to be seen
                self.close_when_flushed = True
                self.server.pull_trigger()
    return Connection


def serve(app: Flask, port: int, sock: socket.socket | None = None) -> None:
    """Serve `app` on the loopback interface only, until the process exits.

    Pass the socket from listen_socket() to serve on a port claimed earlier.
    """
    from waitress import create_server
    if sock is None:
        sock = listen_socket(port)
    if core.installed():
        alive.holds(port)           # before anything is answered: the shortcuts go by it (ztmon/open.py)
    # waitress tries to switch address sharing on for any socket it is given;
    # on a socket bound exclusively that request is refused and changes
    # nothing (tests/test_web_server.py holds it to that).
    server = create_server(app, sockets=[sock], threads=6, ident="FirewallMate",
                           max_request_body_size=MAX_BODY, connection_limit=CONNECTION_LIMIT,
                           channel_timeout=CHANNEL_SECONDS, cleanup_interval=CLEANUP_SECONDS,
                           outbuf_overflow=KEPT_IN_MEMORY)
    server.channel_class = _one_request_at_a_time()
    server.run()


def _same_origin(value: str, allowed_hosts: set[str]) -> bool:
    """Is `value` (an Origin or Referer header) one of our own origins?

    Compared as parsed scheme + host:port. A prefix test would accept
    `http://127.0.0.1:5055.attacker.example`.
    """
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme == "http" and parts.netloc.lower() in allowed_hosts


def _cookie_values(header: str | None, name: str) -> list[str]:
    """Every value the Cookie header carries under `name`.

    Cookies are shared by all ports of a host, so any local page can plant
    one with our name. A parser that keeps only the first would then hide the
    real one and lock the dashboard.
    """
    values = []
    for part in (header or "").split(";"):
        key, sep, value = part.strip().partition("=")
        if sep and key == name:
            values.append(value.strip().strip('"'))
    return values


def protect(app: Flask, port: int, key: str | None = None, helper_key: str | None = None,
            lists_key: str | None = None, name: str = "FirewallMate") -> str:
    """Install host, origin and key checks plus security headers on `app`.

    `helper_key` opens HELPER_ROUTES only, and `lists_key` LISTS_ROUTES only;
    without one there is no helper, or no download of lists. `name` is what
    its shortcut is called."""
    key = key or load_or_create_key()
    port = int(port)
    cookie = f"zts_{port}"
    # What a signed-in browser holds. Random, made here, gone when the process
    # ends; knowing them says nothing about the key. The cookie reaches whatever
    # listens on any port of 127.0.0.1, so alone it opens only the bare page.
    # The page's own value stays with this port (static/signed-in.js), and
    # everything the page reads or changes needs both.
    session, page = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    run = secrets.token_hex(4)          # tells this start of the dashboard from the one before, and opens nothing
    # Where the page and its files are. In the path and not after a ?, because an answer that a browser
    # stored may have said that what stands there makes no difference (No-Vary-Search).
    start = f"/{secrets.token_hex(16)}"
    spent: dict[str, int] = {}          # ticket nonce -> when it stops mattering (ms)
    spent_lock = threading.Lock()
    # Not "localhost": a browser may take that for [::1] too, where another account of this PC can listen,
    # and what it was given here under that name it would hand over there.
    allowed_hosts = {f"127.0.0.1:{port}"}
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
    # What kind of file a script is, Flask asks Python, and Python the registry, where any program
    # of this account may have written something else. With nosniff the page would then stay dead.
    mimetypes.add_type("text/javascript", ".js")
    mimetypes.add_type("text/css", ".css")

    inner = app.wsgi_app

    def _at_this_start(environ, start_response):
        """Take that address off before anything looks at the path, and let url_for() put it on."""
        path = environ.get("PATH_INFO", "")
        if path == f"{start}/" or path.startswith(f"{start}/static/"):
            environ["PATH_INFO"] = path[len(start):]
        environ["SCRIPT_NAME"] = start
        return inner(environ, start_response)
    app.wsgi_app = _at_this_start       # type: ignore[method-assign]

    def _refuse(code: int, message: str):
        if request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": message}), code
        return make_response(_UNAUTHORISED_PAGE % {"name": name, "start": start}, code)

    def _matches(candidate: str | None, secret: str) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate.encode("utf-8", "replace"), secret.encode())

    def _ticket_ok(ticket: str | None) -> bool:
        found = _TICKET.fullmatch(ticket or "")
        if not found:
            return False
        stamp, nonce, mac = found.groups()
        if not hmac.compare_digest(mac, _mac(key, TICKET_PREFIX, port, stamp, nonce)):
            return False
        now = int(time.time() * 1000)
        made = int(stamp)
        # a little slack backwards for a clock that was just corrected
        if not (now - TICKET_SECONDS * 1000 <= made <= now + 5000):
            return False
        if port in _bound_at:
            # Windows may have set the clock back since: then it is that moment on today's clock. It never is a
            # later one than was read then: the two clocks go in steps of their own, up to 16 ms in Python 3.12.
            taken, since = _bound_at[port]
            if made < int(min(taken, time.time() - (time.monotonic() - since)) * 1000):
                return False            # made for whatever held this port before us
        with spent_lock:
            for old in [n for n, until in spent.items() if until < now]:
                del spent[old]
            if nonce in spent:
                return False
            spent[nonce] = made + (TICKET_SECONDS + 10) * 1000
        return True

    def _hello():
        nonce = request.args.get("n", "")
        if not _NONCE.fullmatch(nonce):
            return make_response("n must be 32 to 64 lower-case hex characters", 400,
                                 {"Content-Type": "text/plain; charset=utf-8"})
        if request.args.get("k") == "helper":
            if not helper_key:
                return make_response("no helper here", 404, {"Content-Type": "text/plain; charset=utf-8"})
            return make_response(hello_answer(helper_key, port, nonce, True), 200,
                                 {"Content-Type": "text/plain; charset=utf-8"})
        if request.args.get("k") == "lists":
            if not lists_key:
                return make_response("no lists here", 404, {"Content-Type": "text/plain; charset=utf-8"})
            return make_response(hello_answer(lists_key, port, nonce, lists=True), 200,
                                 {"Content-Type": "text/plain; charset=utf-8"})
        return make_response(hello_answer(key, port, nonce), 200,
                             {"Content-Type": "text/plain; charset=utf-8"})

    @app.before_request
    def _guard():
        # 1. Only answer to our own loopback name. A rebound DNS name arrives
        #    with its own hostname here and is refused before anything else.
        if (request.host or "").lower() not in allowed_hosts:
            return _refuse(403, "this server only answers as 127.0.0.1")

        # 2. Refuse anything a browser says came from another site. Requests
        #    from scripts carry neither header and are judged on the key alone.
        if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
            return _refuse(403, "cross-site request refused")
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("Origin") or request.headers.get("Referer")
            if origin and not _same_origin(origin, allowed_hosts):
                return _refuse(403, "cross-origin request refused")

        # Nothing this API accepts is large; refuse big bodies before reading.
        if (request.content_length or 0) > MAX_BODY:
            return _refuse(413, "request body too large")

        # The stylesheet, scripts and icons are public files from the repo.
        if request.path.startswith("/static/"):
            return None

        # The one thing answered without the key: proof that this server has
        # it, so that a caller can check before sending anything.
        if request.method == "GET" and request.path == "/hello":
            return _hello()

        # 3. Proof of the key. A browser arrives once with a ticket and leaves
        #    with a session cookie, so nothing lasting sits in its address bar
        #    or history.
        if request.method == "GET" and request.path == "/" and "t" in request.args:
            if not _ticket_ok(request.args.get("t")):
                return _refuse(401, "that sign-in link has been used or has expired")
            resp = redirect(f"{start}/#page={page}")        # a browser sends nothing after # to anybody
            resp.set_cookie(cookie, session, httponly=True, samesite="Strict", path="/")
            return resp
        if any(_matches(value, session) for value in _cookie_values(request.headers.get("Cookie"), cookie)):
            g.signed_in = _matches(request.headers.get(PAGE_HEADER), page)
            if request.path == "/" or g.signed_in:
                return None
        if _matches(request.headers.get(HEADER), key):
            return None
        if helper_key and _matches(request.headers.get(HEADER), helper_key):
            if (request.method, request.path) in HELPER_ROUTES:
                return None
            return _refuse(403, "the AI helper may not do that")
        if lists_key and _matches(request.headers.get(HEADER), lists_key):
            if (request.method, request.path) in LISTS_ROUTES:
                return None
            return _refuse(403, "the part that downloads lists may not do that")
        return _refuse(401, "not signed in - open the dashboard from its shortcut")

    @app.after_request
    def _headers(resp):
        resp.headers["Content-Security-Policy"] = _CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"      # no page that opened it can reach into it
        resp.headers[RUN_HEADER] = run
        if g.get("signed_in"):              # to nobody else, not even with the cookie: see ztmon/window.py
            resp.headers[WINDOW_HEADER] = window_number(key, port, run)
        if not request.path.startswith("/static/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(413)
    def _too_large(_exc):
        return jsonify({"ok": False, "error": "request body too large"}), 413

    @app.errorhandler(Exception)
    def _fault(exc):
        """A fault of our own. The page must hear that this still runs, and where it went wrong."""
        if isinstance(exc, HTTPException):
            return exc
        app.log_exception(sys.exc_info())       # for whoever started this in a console
        said = faults.note(exc)
        if not request.path.startswith("/api/"):
            return InternalServerError()
        after = "" if request.method == "GET" else ", so it is not known whether this was done"
        return jsonify({"ok": False, "error": f"a fault in FirewallMate, {said}{after}"}), 500

    return key
