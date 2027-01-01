"""Whose program is at the other end of a connection inside this PC?

Every account on this PC can listen on a port of it, so an answer on the usual
port of a program does not show whose program answers.
"""
from __future__ import annotations

import ctypes
import os
import socket
import struct
from ctypes import wintypes
from typing import NamedTuple

from ztmon import alive, install

_ALL_WITH_TIMES = 8             # TCP_TABLE_OWNER_MODULE_ALL
_TOO_SMALL = 122
_LISTENING = 2
_LIMITED, _TOKEN_QUERY, _TOKEN_USER = 0x1000, 0x8, 1
# A row of Windows' list, for each family. The numbers of ports are in network order.
_V4, _V6 = struct.Struct("<I4sI4sIIq128x"), struct.Struct("<16sII16sIIIIq128x")


class Row(NamedTuple):
    state: int
    here: tuple[bytes, int]
    there: tuple[bytes, int]
    pid: int
    made: int                   # when, in Windows' own count


def rows(family: int) -> list[Row]:
    """Every TCP connection of this PC and every port that is listened on, from Windows."""
    ask = install._dll("iphlpapi").GetExtendedTcpTable
    size, code = wintypes.DWORD(65536), _TOO_SMALL
    for _ in range(10):         # it can grow between two calls
        table = ctypes.create_string_buffer(size.value)
        code = ask(table, ctypes.byref(size), False, family, _ALL_WITH_TIMES, 0)
        if code != _TOO_SMALL:
            break
    if code:
        raise OSError(f"Windows did not list the connections (error {code})")
    form = _V4 if family == socket.AF_INET else _V6
    found = []
    for n in range(struct.unpack_from("<I", table)[0]):
        row = form.unpack_from(table, 8 + n * form.size)
        if form is _V4:
            state, here, port, there, its_port, pid, made = row
        else:
            here, _, port, there, _, its_port, state, pid, made = row
        port, its_port = socket.ntohs(port & 0xFFFF), socket.ntohs(its_port & 0xFFFF)
        found.append(Row(state, (here, port), (there, its_port), pid, made))
    return found


def _process(pid: int | None = None) -> tuple[bytes, int]:
    """(the account it runs under, when it was started) of a process, or of this one. (b"", 0) if Windows does not
    say, as for most programs of another account."""
    advapi, kernel = install._dll("advapi32"), install._dll("kernel32")
    kernel.OpenProcess.restype = kernel.GetCurrentProcess.restype = ctypes.c_void_p
    process = ctypes.c_void_p(kernel.GetCurrentProcess() if pid is None else kernel.OpenProcess(_LIMITED, False, pid))
    if not process:
        return b"", 0
    token, times = ctypes.c_void_p(), [ctypes.c_int64() for _ in range(4)]
    try:
        if (not kernel.GetProcessTimes(process, *map(ctypes.byref, times))
                or not advapi.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token))):
            return b"", 0
        held, size = ctypes.create_string_buffer(256), wintypes.DWORD()         # room for the longest account id
        if not advapi.GetTokenInformation(token, _TOKEN_USER, held, len(held), ctypes.byref(size)):
            return b"", 0
        sid = ctypes.c_void_p.from_buffer(held)
        return ctypes.string_at(sid.value or 0, advapi.GetLengthSid(sid)), times[0].value
    finally:
        kernel.CloseHandle(token)
        kernel.CloseHandle(process)


def other_at(port: int, board: alive.Board | None = None) -> str | None:
    """None if FirewallMate itself listens at this port of 127.0.0.1: the process that wrote itself down for it with
    administrator rights. Else what listens there, or "" if Windows does not say.

    That it knows the access key does not show it: every program of the account can read that.
    """
    try:
        there = [row for row in rows(socket.AF_INET) if row.state == _LISTENING and row.here[1] == port]
    except OSError:
        return ""
    exact = {row.pid for row in there if row.here[0] == socket.inet_aton("127.0.0.1")}
    ours = alive.holder(port, board)
    if ours and exact == {ours}:
        return None
    who = sorted((exact or {row.pid for row in there if row.here[0] == bytes(4)}) - {ours})
    return ", ".join(f"{_name(pid)} (process {pid})" for pid in who[:3])


def _name(pid: int) -> str:
    from ztmon import core, remote
    where = remote.Windows().where(pid)
    return core.clean_text(where[0], 200) if where else "a program that Windows does not name"


def is_ours(sock: socket.socket) -> bool:
    """Whether the program that `sock` is connected to, on this PC, runs under the account this one runs under.

    Asked about a connection that is made, not about the port before: the one who listens can change in between.
    False if it cannot be told.
    """
    if os.name != "nt":
        return True             # only for work on the program itself: it runs on Windows
    here, there = ((socket.inet_pton(sock.family, end[0]), end[1]) for end in (sock.getsockname(), sock.getpeername()))
    listed = rows(sock.family)
    pid = next((row.pid for row in listed if (row.here, row.there) == (there, here)), None)
    if pid is None:
        return False
    account, started = _process(pid)
    # A number of a process is given out again when it has ended, while the port it took can still be held
    # by another one. So the port must have been taken after this process was started.
    taken = [row.made for row in listed if row.state == _LISTENING and row.pid == pid and row.here[1] == there[1]]
    return account != b"" and account == _process()[0] and bool(taken) and started <= min(taken)
