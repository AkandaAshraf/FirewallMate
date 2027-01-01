"""How a program was called: its command line, with what nobody else should read taken out.

A shell that fetches something and runs it looks like any other shell until
one sees what it was told. But a command line can hold passwords, keys and
names, and no list of what those look like is complete. So what is found here
is kept in memory only, is shown only on the page behind the sign-in, and is
never told to an AI. What looks like a secret or a name is taken out all the
same, because a page can be photographed or shown to somebody.
"""
from __future__ import annotations

import re

from . import makers
from .core import clean_text

READ = 2000                     # of one command line; the rest is only counted
SHOWN = 300
GONE = "***"

_SECRETS = "pass|pwd|secret|token|key|auth|cred|cookie|session|signature|securestring"
_VALUE = r"""(?:(?:bearer|basic|digest|negotiate)\s+)?(?:\\*"[^"]*"?|\\*'[^']*'?|[^\s"']+)"""
_RULES = [(re.compile(rule, re.I), instead) for rule, instead in (
    # "Cookie: a=b; c=d", up to the end of the quotation
    (rf"([\"'](?=[\w-]{{0,60}}?(?:{_SECRETS}))[\w-]++\s*+:\s*+)[^\"']+", rf"\1{GONE}"),
    # Credential('name', 'password')
    (r"((?:credential|securestring)\w*+\s*+\()[^)]+", rf"\1{GONE}"),
    # --password x, /pwd:x, token=x, \"key\":\"x\". After a space not what begins like the next option
    (rf"(?<![\w-])(?=[\w-]{{0,60}}?(?:{_SECRETS}))([\w-]++\\*[\"']?\s*+(?:[=:]\s*+|(?<=\s)(?!-))){_VALUE}",
     rf"\1{GONE}"),
    # -u name:password, /ru name, /rp password, and -p password, but not the number of a port
    (rf"(?<!\S)([-/]{{1,2}}(?:u|ru|user|username|proxy-user)(?:\s+(?!-)|[=:])){_VALUE}", rf"\1{GONE}"),
    (rf"(?<!\S)([-/]{{1,2}}(?:p|rp|pw)(?:\s+(?!-)|[=:]))(?!\d{{1,5}}(?:\s|$)){_VALUE}", rf"\1{GONE}"),
    # the programs that take it without a space: mysql -ppassword, 7z -ppassword, curl -uname:password
    (rf"(\b(?:mysql\w*+|mariadb[\w-]*+|7z\w*+|(?:win|un)?rar)(?:\.exe)?[\"']?\s(?:.{{0,500}}?\s)??-h?p)(?!\s){_VALUE}",
     rf"\1{GONE}"),
    # also as the last of several letters that need no value of their own: -sSu name:password
    (rf"(\bcurl(?:\.exe)?[\"']?\s(?:.{{0,500}}?\s)??(?-i:-[sSkLfviIgGjJnNOpqRZaBlM0-46#]{{0,12}}[uU])\s*+){_VALUE}",
     rf"\1{GONE}"),
    # net use X: \\server\share password, net user name password
    (r"(\bnet1?(?:\.exe)?[\"']?\s+user?\s++(?:/\S++\s++){0,6}(?:(?:\w:|\*)\s++(?:/\S++\s++){0,6})?"
     r"[^\s/]\S*+\s++(?:/\S++\s++){0,6})(?![-/])\S+", rf"\1{GONE}"),
    # what follows the ? of an address on the web
    (r"(?<!\S)([\"']?\w{2,12}://[^\s\"'?]*\?)[^\s\"']+", rf"\1{GONE}"),
    # name@ and name:password@
    (r"(?<![^\s\"'/\\=<(,;])[^\s\"'/\\=<(,;@]+@(?=[\w\[])", f"{GONE}@"),
    (r"([\\/](?:users|home|documents and settings)[\\/])[^\\/\"']+", rf"\1{GONE}"),
    (r"S-1-\d[\d-]+", GONE))]
_CODE = re.compile(r"[A-Za-z0-9+_-]{24,}={0,2}")        # a key, a token, or a whole script in another writing


def _code(found: re.Match[str]) -> str:
    text = found[0]
    mixed = re.search(r"\d", text) and re.search("[A-Za-z]", text) and max(map(len, re.split("[-_]", text))) >= 16
    return f"({len(text)} characters of code)" if mixed or len(text) >= 60 else text


def _names() -> list[str]:
    """What this account and this PC are called, the longest first."""
    found = makers.names("USERNAME", "COMPUTERNAME", "HOSTNAME", "USERPROFILE")
    return sorted((name for name in found if len(name) > 2 and makers.ours(name)), key=len, reverse=True)


def shown(line: str) -> str:
    """A command line as the page may show it."""
    text = clean_text(re.sub(r"\s", " ", line[:READ]), READ)
    for rule, instead in _RULES:
        text = rule.sub(instead, text)
    for name in _names():
        text = re.sub(rf"(?<![^\W_]){re.escape(name)}(?![^\W_])", GONE, text, flags=re.I)
    text = _CODE.sub(_code, text)
    return text if len(text) <= SHOWN and len(line) <= READ else f"{text[:SHOWN]}… ({len(line)} characters in all)"
