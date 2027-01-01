"""Does a temporary block really hold on this PC? A test with a second device.

Another firewall can be made so that its "allow" is final, and then a block
made beside it does nothing. This finds out. The owner opens a small page on a
phone or another computer; the page knocks on this PC about once a second;
FirewallMate blocks that device for ten seconds and lifts the block again.

Silence alone proves nothing: the phone may have gone to sleep. The page
therefore counts the attempts that got no answer and says the number with every
knock. Only if there were several during the block, none got through, and it
was back afterwards, does the block count as holding. What it may have missed
between the end of the block and its first knock after that is taken off: a
phone that slept through the block and then lost a few tries proves nothing.

This is the one thing in FirewallMate that listens on the network. It runs only
after a click, for a few minutes at most, on one address. It answers nothing
but this page, to whoever knows its random name, and reads nothing but a number.
"""
from __future__ import annotations

import contextlib
import ipaddress
import re
import secrets
import socket
import threading
import time
from collections.abc import Callable

from . import again, vpn
from .core import clean_text, norm_ip
from .wfp import WfpError

OPEN_WITHIN = 240.0             # how long to wait for the device
KNOCKS_FIRST = 4                # it has to get through this often before the block
SETTLE = 1.0                    # what was on its way when the block began does not count
BLOCK_FOR = 10.0
TRIES_NEEDED = 4                # what the device must have tried during the block
KNOCKS_WITHIN = 10.0            # a device that opened the page knocks at once; one that did not is not the one
BACK_WITHIN = 40.0
PAUSE = 0.3                     # the page never tries more often than this
CATCH_UP = 5.0                  # knocks held up on the way arrive first, with an old count
SEATS, SEATS_EACH = 16, 4       # callers at a time: in all, and of one address. A phone opens a spare one now and then
WAIT = 1.0                      # so long a caller may take to say what it wants
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"      # nothing easily mistaken when typed by hand
OURS_FOR = BLOCK_FOR + 20       # in case the end of the test never comes; a real block lasts longer
ON_THIS_PC = "it is a virtual machine on this PC, which a block may stop where it does not stop another device"
_REQUEST = re.compile(rb"GET /([a-z0-9]{10})(?:/k\?n=([0-9]{1,6}))? HTTP/1\.[01]\r\n")

_PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>FirewallMate block test</title>
<body style="font:18px/1.5 system-ui;margin:2em;max-width:32em"><h1 style="font-size:1.3em">FirewallMate block test</h1>
<p id="s">Knocking on your PC&hellip;</p><p>Keep this page open and the screen on. The test takes about half a
minute. In the middle of it this page is meant to lose the PC for ten seconds.</p>
<script>
let n = 0, lost = 0, over = false;
const say = (t) => { document.getElementById("s").textContent = t; };
async function knock() {
  n += 1;
  const stop = new AbortController(), timer = setTimeout(() => stop.abort(), 900);
  try {
    const r = await fetch(location.pathname + "/k?n=" + lost, { signal: stop.signal, cache: "no-store" });
    const word = await r.text();
    if (word === "done") { over = true; say("Finished. The result is on your PC. You can close this page."); }
    else say("Your PC answers. Attempt " + n + ".");
  } catch { lost += 1; say("No answer from your PC. Attempt " + n + "."); }
  clearTimeout(timer);
  if (!over && n < 900) setTimeout(knock, PAUSE_MS);
}
knock();
</script></body></html>""".replace("PAUSE_MS", str(int(PAUSE * 1000)))


def _answer(kind: str, body: str) -> bytes:
    data = body.encode()
    return (f"HTTP/1.1 200 OK\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {len(data)}\r\n"
            "Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Content-Type-Options: nosniff\r\n"
            "Connection: close\r\n\r\n").encode() + data


def _who(ip: str) -> str:
    """Who counts as one for the seats: an address, and with IPv6 a network, since a device has as many addresses in it
    as it likes. With IPv4 it can have several too."""
    if ":" not in ip:
        return ip
    return str(ipaddress.ip_network((ip.partition("%")[0], 64), strict=False))


def on_this_pc(ip: str, snap: dict) -> str:
    """Why this device proves nothing: it is on a virtual switch of this PC, or ''."""
    kinds = vpn.interface_classes(snap)
    for text in snap.get("localNets") or []:
        try:
            net = ipaddress.ip_interface(text)
            inside = ipaddress.ip_address(norm_ip(ip)) in net.network
        except (ValueError, TypeError):
            continue
        if inside and (kinds.get(str(net.ip)) or {}).get("class") == "virtual":
            return ON_THIS_PC
    return ""


class Proof:
    """One test at a time. `done(held)` is told a clear result, never an unclear one."""

    def __init__(self, blocks, refused: Callable[[str], str], done: Callable[[bool], None]):
        self._blocks, self._refused, self._done = blocks, refused, done
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._busy = False
        self._port, self._closed = 0, 0.0       # the door of the last test, and when it was shut
        self._state, self._text, self._url = "idle", "", ""
        self._name = ""
        self._device, self._opened = "", 0.0        # the first to open the page, and when; nobody else counts
        self._knocks: list[tuple[float, int]] = []      # when it got through, and how many had not by then
        self._reached: list[float] = []                 # every connection from it, whatever it said
        self._over = False
        self._sitting: dict[str, int] = {}

    def view(self) -> dict:
        with self._lock:
            return {"state": self._state, "text": self._text, "url": self._url if self._busy else ""}

    def own_door(self, port: int) -> bool:
        """Whether this is the port of the test page: who knocks there was asked to.
        Also for a moment after it was shut, because Windows tells of a connection a little later."""
        with self._lock:
            return port == self._port and (self._busy or time.monotonic() - self._closed < 10.0)

    def _say(self, state: str, text: str) -> None:
        with self._lock:
            self._state, self._text = state, clean_text(text, 400)

    def start(self, address: str) -> str:
        """Open the page on `address`, one of this PC's own. Returns where it is."""
        with self._lock:
            if self._busy:
                raise ValueError("the test is already running")
            try:
                door = again.ask(lambda: socket.create_server((address, 0), backlog=16))
            except OSError:
                raise ValueError("the test page could not be opened on that address") from None
            self._busy, self._over, self._device = True, False, ""
            self._port = door.getsockname()[1]
            self._knocks, self._reached = [], []
            self._stop = threading.Event()
            self._name = "".join(secrets.choice(_ALPHABET) for _ in range(10))
            self._url = f"http://{address}:{door.getsockname()[1]}/{self._name}"
            self._state = "waiting"
            self._text = ("Open this address on your phone or on another computer, not on this PC. Windows or your "
                          "firewall may ask whether to allow it; that can leave a rule behind.")
        threading.Thread(target=self._run, args=(door,), name="block-test", daemon=True).start()
        return self._url

    def cancel(self) -> None:
        self._stop.set()

    # ------------------------------------------------------------- the small page
    def _listen(self, door: socket.socket) -> None:
        while True:
            try:
                conn, sender = door.accept()
            except OSError:
                if door.fileno() < 0:
                    return                          # closed: the test is over
                time.sleep(0.05)                    # a caller that hung up at once: go on
                continue
            ip = norm_ip(sender[0])
            with self._lock:
                if ip == self._device and len(self._reached) < 5000:
                    self._reached.append(time.monotonic())
            if not self._sit(_who(ip)):
                conn.close()
                continue
            try:
                threading.Thread(target=self._serve, args=(conn, ip), daemon=True).start()
            except RuntimeError:                    # no thread to be had: the next one may find one
                conn.close()
                self._leave(_who(ip))

    def _sit(self, who: str) -> bool:
        """A seat, if there is one left for this address. Else one that says nothing could keep the others out."""
        with self._lock:
            mine = self._sitting.get(who, 0)
            if mine >= SEATS_EACH or sum(self._sitting.values()) >= SEATS:
                return False
            self._sitting[who] = mine + 1
            return True

    def _leave(self, who: str) -> None:
        with self._lock:
            self._sitting[who] -= 1
            if not self._sitting[who]:
                del self._sitting[who]

    def _serve(self, conn: socket.socket, ip: str) -> None:
        try:
            with conn:
                conn.settimeout(WAIT)
                asked = _REQUEST.match(conn.recv(2048))
                if not asked or not secrets.compare_digest(asked[1], self._name.encode()):
                    return                          # no answer at all to anybody else
                with self._lock:
                    now = time.monotonic()
                    # This PC opening its own page is not the device to be tested. Nor is one that opened the page and
                    # did not knock: then the owner took another one.
                    if ip != norm_ip(conn.getsockname()[0]) and ip != self._device and (
                            not self._device or (not self._knocks and now - self._opened > KNOCKS_WITHIN)):
                        self._device, self._opened = ip, now
                    if asked[2] is not None and ip == self._device and len(self._knocks) < 5000:
                        self._knocks.append((now, int(asked[2])))
                    over = self._over
                if asked[2] is None:
                    conn.sendall(_answer("text/html", _PAGE))
                    return
                conn.sendall(_answer("text/plain", "done" if over else "on"))
        except OSError:
            pass
        finally:
            self._leave(_who(ip))

    # ------------------------------------------------------------------ the test
    def _until(self, ready: Callable[[], bool], seconds: float) -> bool:
        end = time.monotonic() + seconds
        while time.monotonic() < end and not self._stop.is_set():
            if ready():
                return True
            self._stop.wait(0.05)
        return False

    def _run(self, door: socket.socket) -> None:
        threading.Thread(target=self._listen, args=(door,), name="block-test-page", daemon=True).start()
        held: bool | None = None
        state, text = "unclear", "The test could not be done: unexpected error."
        try:                                    # whatever happens, the page is closed at the end
            try:
                held, state, text = self._test()
            except WfpError as exc:
                text = f"The test could not be done: {exc}"
            except OSError as exc:
                text = f"The test could not be done: {exc.strerror or 'a Windows error'}"
            if self._stop.is_set():
                held, state, text = None, "idle", "The test was stopped."
            with self._lock:
                self._over = True
            if held is not None:
                self._done(held)
        finally:
            self._say(state, text)
            self._stop.wait(3.0)                # long enough for the page to be told
            self._close(door)

    def _close(self, door: socket.socket) -> None:
        try:
            with contextlib.suppress(OSError):
                door.shutdown(socket.SHUT_RDWR)     # closing alone can leave one more to be let in
            door.close()
        finally:
            with self._lock:
                self._busy, self._closed = False, time.monotonic()

    def _test(self) -> tuple[bool | None, str, str]:
        if not self._until(lambda: len(self._knocks) >= KNOCKS_FIRST, OPEN_WITHIN):
            return None, "unclear", (
                "No device reached the test page. It must be on the same network as the address, and the firewall "
                "you already have may be refusing it. Nothing was learned about FirewallMate's own blocks.")
        device = self._device
        why_not = self._refused(device)
        if why_not:
            return None, "unclear", f"That device cannot be used for the test, because {why_not}. Try another one."
        if device in self._blocks.active():
            return None, "unclear", "That device is blocked already. Unblock it first, or use another one."
        self._say("testing", f"Blocking the device {device} for ten seconds. Keep its page open.")
        with self._lock:
            before = max(n for _, n in self._knocks)
        self._blocks.add(device, OURS_FOR, fresh=True)
        try:
            began = time.monotonic()
            self._stop.wait(SETTLE + BLOCK_FOR)
            ended = time.monotonic()
        finally:
            ours = self._blocks.remove(device, unless_over=OURS_FOR)
        if not ours and device in self._blocks.active():
            return None, "unclear", ("That device was blocked for a finding while the test ran, and stays blocked. "
                                     "Look at it in the AI firewall card, or use another device.")
        if not ours:
            return None, "unclear", ("The block ended before the test was over, for example because it was lifted on "
                                     "the dashboard, so nothing was learned. Try again.")
        with self._lock:
            through = sum(1 for at in self._reached if began + SETTLE < at < ended)
        if through:
            return False, "leaks", (
                f"The block does not hold on this PC: the device {device} got through {through} time(s) while it was "
                "blocked. "
                "The firewall you already have probably has the last word. Automatic blocking stays off.")
        self._say("testing", "The block is lifted. Waiting for the device to come back.")
        if not self._until(lambda: self._knocks[-1][0] > ended, BACK_WITHIN):
            return None, "unclear", ("The device did not come back after the block was lifted, so its silence proves "
                                     "nothing. Keep its page open and its screen on, and try again.")

        def tried() -> int:
            """How many tries were lost during the block, at the very least."""
            with self._lock:
                return max(n - before - int((at - ended) / PAUSE) for at, n in self._knocks if at > ended)
        if not self._until(lambda: tried() >= TRIES_NEEDED, CATCH_UP):
            return None, "unclear", ("The device hardly tried during the block, so its silence proves nothing. Keep "
                                     "its page open and its screen on, and try again.")
        return True, "holds", (f"The block holds: the device {device} tried at least {tried()} times while it was "
                               "blocked, and never got through. It was back as soon as the block was lifted.")
