"""Downloads the detection patterns and the threat lists for the dashboard, and ends.

    python.exe -E -s fetch_lists.py [--port 5055]

It runs as an ordinary process without administrator rights, apart from the
dashboard: reading what comes from the internet is the riskiest part of this,
and a mistake in it must not be a mistake with administrator rights.

What it does is little. It asks the dashboard what is wanted (the patterns,
unless the owner switched the daily check off, and the lists only if the owner
switched them on), fetches that from the fixed addresses in ztmon/patterns.py
and ztmon/lists.py, takes the network addresses out of the lists, hands over
what came and ends. It says nothing about this PC to anybody. Who owns a list or
the server of the patterns sees what every web server sees, the internet address
of whoever asks and when, and that it is a FirewallMate.
"""
from __future__ import annotations

from ztmon import clean_start  # noqa: F401 - before anything that loads OpenSSL or opens a socket

# isort: split
import argparse
import http.client
import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator

from ztmon import again, lists, patterns, plain, web
from ztmon.open import elevated

SECONDS = 60.0                  # for what is in one file, however slowly it is sent
QUIET_SECONDS = 20.0            # for one step of it
WHOLE_SECONDS = 600.0           # for everything: the dashboard waits no longer than that either
PATTERN_SECONDS = 120.0         # for the pattern database from the first step to the last, whatever the server does
LIST_SECONDS = 80.0             # for each list, and for the look for a new release. All of it together fits into WHOLE
AGENT = "FirewallMate"          # no version and nothing about this PC


class FetchError(Exception):
    """A file that could not be had. `reason` is one of lists.REASONS: the dashboard holds the words."""

    def __init__(self, reason: str, more: str = ""):
        super().__init__(lists.REASONS[reason] + (f" ({more})" if more else ""))
        self.reason = reason


class NoDashboard(Exception):
    """The dashboard cannot be reached, or does not let us in."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The addresses are fixed. An answer that sends us elsewhere is not followed."""

    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url: str, limit: int, clock=time.monotonic) -> str:
    """The text at `url`, no longer than `limit` bytes. Its content may take SECONDS. What a server sends
    before and between is not timed here: within() is for that."""
    if not url.startswith("https://"):
        raise ValueError("only https addresses are asked")
    until = clock() + SECONDS
    request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "*/*"})  # noqa: S310 - https, above
    opener = again.opener(_NoRedirect(), context=ssl.create_default_context())
    try:
        with opener.open(request, timeout=QUIET_SECONDS) as reply:
            if reply.status != 200:
                raise FetchError("refused", str(reply.status))
            data = b""
            while True:
                # read1: what is there now. read() would wait for all of it, and a
                # server that sends one byte now and then could keep us for good.
                piece = reply.read1(65536)
                if not piece:
                    break
                data += piece
                if len(data) > limit:
                    raise FetchError("large")
                if clock() > until:
                    raise FetchError("slow")
            # What was announced and never came. And nothing at all: http.client takes a head that was
            # cut off for a whole one, and then what it would have announced is not known.
            if reply.length or (reply.length is None and not data):
                raise FetchError("stopped")
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        raise FetchError("refused", str(code)) from None
    except ssl.SSLError:                                # while it was sent, not while they shook hands
        raise FetchError("stopped") from None
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, ssl.SSLError):
            raise FetchError("proof") from None
        raise FetchError("offline") from None
    except (OSError, http.client.HTTPException):
        raise FetchError("stopped") from None
    try:
        return data.decode("utf-8")
    except UnicodeError:
        raise FetchError("form") from None


def newest_release(text: str) -> str:
    """The number of the newest release, out of GitHub's answer. Nothing else in it is used."""
    try:
        tag = plain.loads(text)["tag_name"]
    except (ValueError, KeyError, TypeError):
        raise FetchError("form") from None
    if not isinstance(tag, str) or not lists.newer(tag.removeprefix("v"), "0.0.0"):
        raise FetchError("form")
    return tag.removeprefix("v")


class Dashboard:
    """The dashboard on this PC, with the key that opens only what is needed here."""

    def __init__(self, port: int):
        self.port = port
        try:
            self._key = web.lists_key_path().read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            raise NoDashboard("no key for this yet - start the FirewallMate dashboard first") from None

    def tell(self, path: str, payload: dict) -> dict:
        """One message. Raises lists.ListError if the dashboard did not take what it says."""
        # Whatever listens there must first prove that it holds the key.
        if web.challenge(self.port, self._key, lists=True) != web.OURS:
            raise NoDashboard(f"no FirewallMate answers on port {self.port}")
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=json.dumps(payload).encode("utf-8"), method="POST",
            headers={web.HEADER: self._key, "Content-Type": "application/json"})
        opener = again.opener(_NoRedirect(), urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=30) as reply:
                answer = plain.loads(reply.read(web.REPLY_LIMIT).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            if code == 409:
                raise lists.ListError("the dashboard did not take it") from None
            raise NoDashboard(f"the dashboard answered {code}") from None
        except (OSError, ValueError, http.client.HTTPException):
            raise NoDashboard("the dashboard did not answer") from None
        return answer if isinstance(answer, dict) else {}


def bring(dashboard: Dashboard, run: str, ident: str, get=fetch, seconds: float = LIST_SECONDS) -> None:
    """Fetch one thing and hand it over, or say why it could not be had. Whether a list is good is not
    decided here: the dashboard looks at every entry, and keeps the old list if one is wrong. Whatever is
    wrong with one, the next is still fetched."""
    whose = {"run": run, "list": ident}
    try:
        if ident == "release":
            version = newest_release(within(seconds, get, lists.RELEASE_URL, lists.RELEASE_LIMIT))
        else:
            source = lists.SOURCES[ident]
            entries, note, made = lists.READERS[ident](within(seconds, get, source.url, source.limit))
            # The dashboard reads no message that is too long, and then nothing after this one would be brought.
            if any(len(entry) > lists.ENTRY_CHARS for entry in entries):
                raise FetchError("form")
    except FetchError as exc:
        print(f"{ident}: {exc}", file=sys.stderr)
        dashboard.tell("/api/lists/done", {**whose, "error": exc.reason})
        return
    except Exception as exc:            # also what no reader thought of
        print(f"{ident}: {exc}", file=sys.stderr)
        dashboard.tell("/api/lists/done", {**whose, "error": "form"})
        return
    try:
        if ident == "release":
            dashboard.tell("/api/lists/done", {**whose, "version": version})
            return
        for part in in_parts(entries):
            dashboard.tell("/api/lists/part", {**whose, "entries": part})
        dashboard.tell("/api/lists/done", {**whose, "count": len(entries), "made": made, "note": note})
    except lists.ListError:
        print(f"{ident}: the dashboard did not take it, and says why", file=sys.stderr)


def within(seconds: float, get, url: str, limit: int) -> str:
    """What `get` brings, if it brings it within `seconds` in all: also a server that never answers,
    or answers one step at a time, is left after that."""
    found: list = []

    def run() -> None:
        try:
            found.append(get(url, limit))
        except BaseException as exc:    # handed to the one who waits
            found.append(exc)
    thread = threading.Thread(target=run, name="fetch", daemon=True)
    thread.start()
    thread.join(seconds)
    if not found:
        raise FetchError("slow")
    if isinstance(found[0], Exception) and not isinstance(found[0], FetchError):
        # Nothing came that could be blamed. Only the kind of the error: its text can hold a password for a proxy.
        raise FetchError("here", type(found[0]).__name__)
    if isinstance(found[0], BaseException):
        raise found[0]
    return found[0]


def bring_patterns(dashboard: Dashboard, run: str, get=fetch, seconds: float = PATTERN_SECONDS) -> None:
    """Fetch the signed pattern database and hand it over as it came. Nothing of it is read here: the
    dashboard checks the signature, and what this side thinks of the file counts for nothing."""
    try:
        try:
            text = within(seconds, get, patterns.URL, patterns.MAX_BYTES)
            if not text.isascii() or not re.sub(r"[\r\n]", "", text).isprintable():
                raise FetchError("form")
        except FetchError as exc:
            print(f"patterns: {exc}", file=sys.stderr)
            dashboard.tell("/api/patterns/done", {"run": run, "error": exc.reason})
            return
        for start in range(0, len(text), patterns.PART_CHARS):
            dashboard.tell("/api/patterns/part", {"run": run, "text": text[start:start + patterns.PART_CHARS]})
        dashboard.tell("/api/patterns/done", {"run": run, "size": len(text)})
    except (lists.ListError, NoDashboard):          # whatever it answers: the lists are still brought
        print("patterns: the dashboard did not take it, and says why", file=sys.stderr)


def in_parts(entries: list[str]) -> Iterator[list[str]]:
    """The entries in pieces that the dashboard takes in one message."""
    part: list[str] = []
    size = 0
    for entry in entries:
        long = len(json.dumps(entry)) + 2
        if part and size + long > lists.PART_BYTES:
            yield part
            part, size = [], 0
        part.append(entry)
        size += long
    if part:
        yield part


def end_in_time(seconds: float = WHOLE_SECONDS) -> threading.Timer:
    """Whatever a server does, this process does not stay."""
    timer = threading.Timer(seconds, os._exit, (3,))
    timer.daemon = True
    timer.start()
    return timer


def bring_lists(dashboard: Dashboard, job: dict, get=fetch) -> bool:
    """Bring every list that this answer of the dashboard asks for. Returns whether it asked for any."""
    run, wanted = job.get("run"), job.get("fetch")
    if not (isinstance(run, str) and isinstance(wanted, list)):
        return False
    for ident in wanted:
        if isinstance(ident, str) and (ident in lists.SOURCES or ident == "release"):
            bring(dashboard, run, ident, get)
    return True


def _refuse(url: str, limit: int) -> str:
    raise FetchError("administrator")


def main(get=fetch) -> int:
    ap = argparse.ArgumentParser(description="FirewallMate - downloads the threat lists the dashboard asks for")
    ap.add_argument("--port", type=int, default=5055)
    args = ap.parse_args()
    if elevated():
        get = _refuse
    # Whom to trust is asked of Windows, not of variables that any program can set for this account.
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        os.environ.pop(name, None)
    try:
        dashboard = Dashboard(args.port)
        job = dashboard.tell("/api/lists/job", {})
        database = job.get("patterns")
        if isinstance(database, str):       # first: it is small, and the lists can take long
            bring_patterns(dashboard, database, get)
        brought = bring_lists(dashboard, job, get)
        if not brought and not isinstance(database, str):
            print("Nothing is wanted now.")
            return 0
        # Asked once more when the work is done: what was wanted while this ran, by Update now or Download
        # now, would otherwise wait for a start that Windows does not make twice. The lists are asked of
        # their owners once in a start, whatever the dashboard says.
        job = dashboard.tell("/api/lists/job", {})
        later = job.get("patterns")
        if isinstance(later, str) and later != database:
            bring_patterns(dashboard, later, get)
        if not brought:
            bring_lists(dashboard, job, get)
    except (NoDashboard, lists.ListError) as exc:
        print(f"lists: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    end_in_time()
    sys.exit(main())
