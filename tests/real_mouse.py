"""A real browser with a real mouse, for tests of what a click does.

Only the standard library: a few lines of the browser's own debugging
protocol. A click sent from a script would not do, because the page tells
those from real ones.
"""
import base64
import json
import os
import socket
import struct
import subprocess
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import test_integration as e2e


class Browser:
    def __init__(self, program: str, profile: Path, url: str, width: int = 1400):
        e2e._seed(program, profile)
        profile.mkdir(parents=True, exist_ok=True)
        self.proc = subprocess.Popen(
            [program, *e2e.BROWSER_FLAGS, f"--user-data-dir={profile}", "--remote-debugging-port=0",
             f"--window-size={width},1000", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            self._connect(profile / "DevToolsActivePort")
            self.errors: list[str] = []
            self.call("Runtime.enable")
            self.call("Page.enable")
            self.call("Page.navigate", url=url)
            self.until("location.href !== 'about:blank' && document.readyState === 'complete'")     # all of it is here
        except BaseException:
            self.close()
            raise

    def _connect(self, told: Path) -> None:
        end = time.monotonic() + 120
        while True:
            try:
                port = int(told.read_text().splitlines()[0])
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/json", timeout=5) as resp:
                    page = next(t for t in json.load(resp) if t["type"] == "page")
                break
            except (OSError, ValueError, IndexError, StopIteration):
                if time.monotonic() > end:
                    raise
                time.sleep(0.1)
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=120)
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {urlsplit(page['webSocketDebuggerUrl']).path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                           "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                           f"Sec-WebSocket-Key: {key}\r\n\r\n").encode())
        self.file = self.sock.makefile("rb")
        assert b" 101 " in self.file.readline()
        while self.file.readline().strip():
            pass
        self.count = 0

    def _message(self) -> dict:
        data = b""
        while True:
            first, second = self.file.read(2)
            size = second & 127
            if size > 125:
                size = struct.unpack(">H" if size == 126 else ">Q", self.file.read(2 if size == 126 else 8))[0]
            data += self.file.read(size)
            if first & 0x80:
                return json.loads(data)

    def call(self, method: str, **params) -> dict:
        self.count += 1
        data = json.dumps({"id": self.count, "method": method, "params": params}).encode()
        head = (bytes([0x81, 0x80 | len(data)]) if len(data) < 126
                else bytes([0x81, 0xFE]) + struct.pack(">H", len(data)))
        self.sock.sendall(head + bytes(4) + data)       # a mask of zeros changes nothing
        while True:
            got = self._message()
            if got.get("method") == "Runtime.exceptionThrown":
                self.errors.append(json.dumps(got["params"]["exceptionDetails"])[:500])
            if got.get("id") == self.count:
                assert "error" not in got, got
                return got["result"]

    def value(self, expression: str):
        got = self.call("Runtime.evaluate", expression=expression, returnByValue=True, awaitPromise=True)
        assert "exceptionDetails" not in got, got
        return got["result"].get("value")

    def until(self, expression: str, seconds: float = 90):
        """Wait until this is true on the page."""
        end = time.monotonic() + seconds
        while not (got := self.value(expression)):
            assert time.monotonic() < end, f"never true: {expression}\n" + self.value("document.body.innerText")[:3000]
            time.sleep(0.05)
        return got

    def text(self, selector: str) -> str:
        return self.value(f"document.querySelector({json.dumps(selector)})?.innerText ?? ''")

    def click(self, selector: str, settle: float = 0.7) -> None:
        """Press and let go in the middle of it, once it is not greyed out and the page has stood still."""
        self.still(settle, f"[document.querySelector({json.dumps(selector)})].some((e) => e && !e.disabled)")
        spot = self.value(f"""(() => {{ const b = document.querySelector({json.dumps(selector)});
            b.scrollIntoView({{ block: "center", behavior: "instant" }}); const r = b.getBoundingClientRect();
            return [r.x + r.width / 2, r.y + r.height / 2]; }})()""")
        self.press(*spot)

    def still(self, settle: float = 0.7, also: str = "true") -> None:
        """Wait until nothing on the page has changed for so many seconds, and `also` is true.

        The page itself ignores a click just after its buttons moved, so a fixed
        wait is not enough: a redraw may fall into it.
        """
        self.until(also)
        self.value("""window.__still ??= (() => { const s = { at: performance.now() };
            new MutationObserver(() => { s.at = performance.now(); }).observe(document.body,
                { childList: true, subtree: true, attributes: true });
            return s; })(); window.__still.at = performance.now(); 1""")
        self.until(f"performance.now() - window.__still.at > {settle * 1000} && {also}")

    def press(self, x: float, y: float) -> None:
        for kind in ("mousePressed", "mouseReleased"):
            self.call("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", clickCount=1)

    def width(self, pixels: int) -> None:
        self.call("Emulation.setDeviceMetricsOverride", width=pixels, height=900, deviceScaleFactor=1, mobile=False)

    def close(self) -> None:
        if hasattr(self, "sock"):
            try:
                self.call("Browser.close")
            except (OSError, ValueError, AssertionError):
                pass
            self.sock.close()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(120)         # on a busy PC even this takes a while
