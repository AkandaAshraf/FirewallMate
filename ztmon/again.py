"""Windows says no to one request for a port now and then. Ask again.

Windows counts through the ports of this PC, one for each connection. When the count comes round to a port that is
still kept aside for a connection that has ended, it can refuse ("in use", 10048, or "no room", 10055), although
thousands are free. Whoever asks again gets the next one.

Only the asking for a port is done again. Nothing has left this PC by then, so no request is ever sent twice.
"""
from __future__ import annotations

import errno
import http.client
import socket
import ssl
import time
import urllib.request
from collections.abc import Callable
from typing import Any, TypeVar

IN_USE, NO_ROOM = errno.EADDRINUSE, errno.ENOBUFS
PAUSES = (0, 0.05, 0.25, 0.7)       # after each refusal, in seconds. Mostly the first new try gets a port

T = TypeVar("T")


def ask(get: Callable[[], T], refusals: tuple[int, ...] = (IN_USE, NO_ROOM)) -> T:
    """What `get` returns. It is called again if Windows had no port for it, and for no other error."""
    for pause in PAUSES:
        try:
            return get()
        except OSError as exc:
            if exc.errno not in refusals:
                raise
        time.sleep(pause)
    return get()


def connection(address: tuple[str, int], *args: Any, **kwargs: Any) -> socket.socket:
    """socket.create_connection(), with a port asked for again."""
    def one() -> socket.socket:
        try:
            return socket.create_connection(address, *args, all_errors=True, **kwargs)
        except ExceptionGroup as group:     # noqa: F821 - Python 3.11, which ztmon/__init__.py asks for
            # A name can have several addresses, and the last error alone would hide that another one had no port.
            errors = [exc for exc in group.exceptions if isinstance(exc, OSError)]
            raise next((exc for exc in errors if exc.errno in (IN_USE, NO_ROOM)), errors[-1]) from None
    return ask(one)


class Http(http.client.HTTPConnection):
    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._create_connection = connection


class Https(http.client.HTTPSConnection):
    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._create_connection = connection


class _HttpHandler(urllib.request.HTTPHandler):
    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(Http, req)


class _HttpsHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext | None):
        super().__init__(context=context)
        self._ours = context

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(Https, req, context=self._ours)


def opener(*handlers: urllib.request.BaseHandler, context: ssl.SSLContext | None = None
           ) -> urllib.request.OpenerDirector:
    """urllib.request.build_opener(), with a port asked for again."""
    return urllib.request.build_opener(*handlers, _HttpHandler(), _HttpsHandler(context))
