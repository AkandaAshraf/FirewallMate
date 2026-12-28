"""The Claude API with the owner's own key, and a spending limit that holds.

Used only by the advisor, which runs without administrator rights, and only
after the owner has stored a key and chosen this AI. The dashboards never read
the key.

The key is kept outside the program's folder, encrypted by Windows for this
account (DPAPI), and is sent to one fixed address. No message, log line or
error made here contains it.

The limit is enforced here, before anything is sent. The most a call could
cost is written down as spent first; when the answer comes, that is corrected
to what it did cost. A crash, a lost connection or an answer without a token
count therefore counts as the full amount, never as nothing. The limits are
for the last 24 hours and the last 31 days, not for calendar days and months:
whatever day a billing month starts on, it cannot hold more than 31 days.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import http.client
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

from . import again, core, plain

URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2026-10-21"
HAIKU, SONNET, OPUS = "claude-haiku-5-5", "claude-sonnet-5-6", "claude-opus-5-6"

# (input, output) in tenths of a millionth of a dollar per token, so $2 for a
# million tokens is 20. Whole numbers, because money added up as fractions
# drifts. From https://platform.claude.com/docs/en/about-claude/pricing, read
# on 2026-12-23. Haiku costs more for prompts over 100,000 tokens; the size
# limit below keeps every prompt under that.
PRICES: dict[str, tuple[int, int]] = {HAIKU: (1, 5), SONNET: (20, 100), OPUS: (40, 200)}
MAX_PROMPT_BYTES = 95_000       # a token is at least one byte, so this is also a limit in tokens
EXTRA_TOKENS = 1_000            # what the service may add around the prompt
MAX_OUTPUT_TOKENS = 8_000       # the model's thinking counts too
MAX_BODY = 2_000_000

SETUP = "the steps are on the dashboard, under Set up the AI"

DOLLAR = 1_000_000              # amounts are kept in millionths of a dollar
DAY_LIMIT, MONTH_LIMIT = 5 * DOLLAR, 150 * DOLLAR
DAY_HOURS, MONTH_HOURS = 24, 31 * 24
KEEP_HOURS = 2 * MONTH_HOURS


def settings_folder(roaming: Path) -> Path:
    """The owner's settings for the AI: which one to use, and the Claude key.

    Up to 1.6.0 the program was called ZeroTier Sentinel. Settings made then stay
    where they are and are used from there, so nothing has to be entered again
    and the older version still finds them.
    """
    new, old = roaming / "FirewallMate", roaming / "ZeroTierSentinel"

    def used(folder: Path) -> bool:
        return any((folder / name).is_file() for name in ("advisor.json", "claude-key.bin", "claude-spend.json"))
    return old if used(old) and not used(new) else new


FOLDER = settings_folder(Path(os.environ.get("APPDATA") or Path.home()))
PROGRAM = Path(__file__).resolve().parents[1]
_KEY_SHAPE = re.compile(r"sk-ant-[A-Za-z0-9_-]{20,300}")
_threads = threading.Lock()


class ApiError(Exception):
    """Why there is no answer. The message is shown to the owner."""


class LimitReached(ApiError):
    """The call was not made, because it could go over the spending limit."""


class Declined(ApiError):
    """The model answered, but not with something to use."""


# ------------------------------------------------------------------- the key
def _key_path() -> Path:
    folder = FOLDER.resolve()
    if folder == PROGRAM or PROGRAM in folder.parents:
        raise ApiError("the key is never kept inside the program's own folder")
    return folder / "claude-key.bin"


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_ubyte))]


def _dpapi(name: str, data: bytes) -> bytes:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise ApiError("storing a key needs Windows")
    call, free = windll.crypt32[name], windll.kernel32["LocalFree"]
    call.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                     ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(_Blob)]
    call.restype = ctypes.c_int
    free.argtypes, free.restype = [ctypes.c_void_p], ctypes.c_void_p
    raw = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    given, made = _Blob(len(data), raw), _Blob()
    no_window = 0x1                                    # CRYPTPROTECT_UI_FORBIDDEN
    if not call(ctypes.byref(given), None, None, None, None, no_window, ctypes.byref(made)):
        raise ApiError("Windows could not read or store the key for this account")
    try:
        return ctypes.string_at(made.data, made.size)
    finally:
        free(made.data)


def windows_lock(data: bytes) -> bytes:
    """The same, encrypted by Windows: only this account on this PC gets it back."""
    return _dpapi("CryptProtectData", data)


def windows_unlock(data: bytes) -> bytes:
    return _dpapi("CryptUnprotectData", data)


def save_key(text: str) -> None:
    key = text.strip()
    if key.startswith("sk-ant-admin"):
        raise ApiError("that is an admin key, which can manage your whole organization; "
                       "create an ordinary API key instead")
    if not _KEY_SHAPE.fullmatch(key):
        raise ApiError("that does not look like a Claude API key (they start with sk-ant-)")
    path = _key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(base64.b64encode(windows_lock(key.encode("ascii"))))
    core.swap_in(tmp, path)


def forget_key() -> bool:
    try:
        _key_path().unlink()
    except FileNotFoundError:
        return False
    return True


def _key() -> str:
    try:
        stored = _key_path().read_bytes()
    except OSError:
        raise ApiError(f"no Claude API key is stored yet - {SETUP}") from None
    try:
        key = windows_unlock(base64.b64decode(stored, validate=True)).decode("ascii")
    except ValueError:
        key = ""
    if not _KEY_SHAPE.fullmatch(key):
        raise ApiError(f"the stored Claude API key is damaged; store it again - {SETUP}")
    return key


# ------------------------------------------------------------------ the money
def dollars(amount: int) -> str:
    return f"${amount / DOLLAR:.2f}"


def _whole(value) -> bool:
    return type(value) is int and value >= 0


class Ledger:
    """What was spent, by the hour. A record that cannot be read stops all calls."""

    def __init__(self, path: Path | None = None, clock=time.time):
        self.path = path or FOLDER / "claude-spend.json"
        self._clock = clock

    @contextlib.contextmanager
    def _alone(self) -> Iterator[None]:
        """One reader-and-writer at a time, across processes as well."""
        with _threads:
            try:
                handle = open(self.path.with_name(self.path.name + ".lock"), "a+b")     # noqa: SIM115
            except OSError as exc:
                raise ApiError("the spending record cannot be written, so nothing is sent") from exc
            with handle:
                if sys.platform == "win32":
                    import msvcrt
                    handle.seek(0)
                    try:
                        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)      # waits up to 10 s
                    except OSError as exc:
                        raise ApiError("the spending record is in use, so nothing is sent") from exc
                    try:
                        yield
                    finally:
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    yield

    def _read(self) -> dict:
        try:
            data = plain.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ApiError("there is no spending record, so nothing is sent; set "
                           f"the limits again - {SETUP}") from None
        except OSError as exc:
            raise ApiError("the spending record cannot be read just now, so nothing is sent") from exc
        except ValueError:
            data = None
        hours = data.get("hours") if isinstance(data, dict) else None
        if (not isinstance(data, dict) or not isinstance(hours, dict)
                or not all(_whole(data.get(k)) for k in ("dayLimit", "monthLimit"))
                or not all(h.isdecimal() and _whole(v) for h, v in hours.items())):
            raise ApiError(f"the spending record is damaged, so nothing is sent; delete {self.path.name} "
                           f"and set the limits again - {SETUP}")
        return data

    def _write(self, data: dict) -> None:
        # The newest are kept by number, not by the clock: a clock that was wrong
        # for a while must not wipe out what was spent.
        data["hours"] = dict(sorted(data["hours"].items(), key=lambda item: int(item[0]))[-KEEP_HOURS:])
        tmp = self.path.with_name(self.path.name + ".tmp")
        try:
            tmp.write_text(json.dumps(data), encoding="utf-8")
            core.swap_in(tmp, self.path)
        except OSError as exc:
            raise ApiError("the spending record cannot be written, so nothing is sent") from exc

    def _spent(self, data: dict, hours: int) -> int:
        # Hours "in the future" (the clock was set back) count as well. The
        # hour that is only partly inside the period counts whole.
        since = int(self._clock() // 3600) - hours
        return sum(v for h, v in data["hours"].items() if int(h) >= since)

    def set_limits(self, day: int = DAY_LIMIT, month: int = MONTH_LIMIT) -> None:
        """Keeps what was spent. Also starts the record, if there is none."""
        if not 0 < day <= month:
            raise ApiError("the limits must be above zero, and the daily one not above the monthly one")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._alone():
            data = self._read() if self.path.exists() else {"hours": {}}
            data.update(dayLimit=day, monthLimit=month)
            self._write(data)

    def view(self) -> dict:
        with self._alone() if self.path.exists() else contextlib.nullcontext():
            data = self._read()
        return {"day": self._spent(data, DAY_HOURS), "dayLimit": data["dayLimit"],
                "month": self._spent(data, MONTH_HOURS), "monthLimit": data["monthLimit"]}

    def reserve(self, amount: int) -> str:
        """Count `amount` as spent, or refuse. Returns the hour it was put under."""
        with self._alone():
            data = self._read()
            for name, hours, limit in (("24 hours", DAY_HOURS, data["dayLimit"]),
                                       ("31 days", MONTH_HOURS, data["monthLimit"])):
                if self._spent(data, hours) + amount > limit:
                    raise LimitReached(f"the Claude spending limit is reached ({dollars(limit)} in {name})")
            hour = str(int(self._clock() // 3600))
            data["hours"][hour] = data["hours"].get(hour, 0) + amount
            self._write(data)
            return hour

    def settle(self, hour: str, reserved: int, actual: int) -> None:
        with self._alone():
            data = self._read()
            data["hours"][hour] = max(0, data["hours"].get(hour, 0) - reserved + actual)
            self._write(data)


def _price(model: str, tokens_in: int, tokens_out: int) -> int:
    per_in, per_out = PRICES[model]
    return -(-(tokens_in * per_in + tokens_out * per_out) // 10)        # rounded up


def worst_cost(model: str, prompt: str) -> int:
    return _price(model, len(prompt.encode("utf-8")) + EXTRA_TOKENS, MAX_OUTPUT_TOKENS)


def _actual_cost(model: str, usage) -> int | None:
    """What the answer says it used, or None if it does not say so clearly."""
    if not isinstance(usage, dict):
        return None
    fresh, out = usage.get("input_tokens"), usage.get("output_tokens")
    # Nothing here asks for caching; if it happens anyway, count it dear.
    written, read = usage.get("cache_creation_input_tokens") or 0, usage.get("cache_read_input_tokens") or 0
    if fresh is None or out is None or not all(_whole(n) for n in (fresh, out, written, read)):
        return None
    return _price(model, fresh + 2 * written + read, out)


# ------------------------------------------------------------------- the call
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """The key goes to one address. It does not follow a redirect to another."""

    def redirect_request(self, *args, **kwargs):
        return None


_REFUSED = {
    400: "Claude refused the request (400); one reason can be that the API credit is used up",
    401: f"Claude did not accept the API key; store the right one - {SETUP}",
    402: "there is a billing problem with the Claude API account",
    403: "this API key is not allowed to use that Claude model",
    404: "this API key has no access to that Claude model",
    413: "the summary is too large for the Claude API",
    429: "the Claude API says: too many requests, or its own spending limit is reached",
    529: "the Claude API is overloaded",
}


def ask(prompt: str, model: str = HAIKU, timeout: float = 180, ledger: Ledger | None = None) -> str:
    """One question, one answer as text. Never sent twice: each time could cost money."""
    if len(prompt.encode("utf-8")) > MAX_PROMPT_BYTES:
        raise ApiError("the summary is too large to send")
    key = _key()
    book = ledger or Ledger()
    reserved = worst_cost(model, prompt)
    # No server-side fallback to another model: the reservation is for this one.
    body = json.dumps({"model": model, "max_tokens": MAX_OUTPUT_TOKENS,
                       "output_config": {"effort": "medium"},
                       "messages": [{"role": "user", "content": prompt}]}).encode("utf-8")
    req = urllib.request.Request(URL, data=body, method="POST", headers={
        "x-api-key": key, "anthropic-version": API_VERSION, "content-type": "application/json"})
    hour = book.reserve(reserved)
    try:
        with again.opener(_NoRedirect()).open(req, timeout=timeout) as resp:
            answer = plain.loads(resp.read(MAX_BODY).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code in _REFUSED:                # turned away before any work, so nothing to pay
            with contextlib.suppress(ApiError):
                book.settle(hour, reserved, 0)
        raise ApiError(_REFUSED.get(code, f"the Claude API failed ({code})")) from None
    except (OSError, ValueError, http.client.HTTPException):
        # `from None`, and no detail: nothing about the request goes into a message
        raise ApiError("the Claude API could not be reached, or did not answer in time") from None
    usage = answer.get("usage") if isinstance(answer, dict) else None
    cost = _actual_cost(model, usage)
    if cost is not None:
        # If the record cannot be corrected, the full amount stays counted;
        # an answer that was paid for is still used.
        with contextlib.suppress(ApiError):
            book.settle(hour, reserved, cost)
    return _text_of(answer)


def _text_of(answer) -> str:
    if not isinstance(answer, dict):
        raise Declined("Claude's answer could not be read")
    stop = answer.get("stop_reason")
    if stop == "refusal":
        raise Declined("Claude declined to answer this one")
    if stop == "max_tokens":
        raise Declined("Claude's answer was cut short")
    blocks = answer.get("content")
    text = "".join(b["text"] for b in blocks if isinstance(b, dict) and b.get("type") == "text"
                   and isinstance(b.get("text"), str)) if isinstance(blocks, list) else ""
    if not text.strip():
        raise Declined("Claude returned an empty answer")
    return text


def has_key() -> bool:
    try:
        return _key_path().is_file()
    except (ApiError, OSError):
        return False


def one_question() -> int:
    """The most that one question about a threat can cost."""
    return _price(SONNET, 25_000, MAX_OUTPUT_TOKENS)


def problem() -> str | None:
    """Why this cannot be used right now, if that is so. Costs nothing."""
    try:
        _key()
        now = Ledger().view()
    except ApiError as exc:
        return str(exc)
    # "Reached" means: a question about a threat no longer fits
    need = one_question()
    for spent, limit, name in ((now["day"], now["dayLimit"], "24 hours"),
                               (now["month"], now["monthLimit"], "31 days")):
        if spent + need > limit:
            return f"the Claude spending limit is reached ({dollars(limit)} in {name})"
    return None
