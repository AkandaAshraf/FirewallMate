"""Programs that let somebody else see and control this PC, noticed as they start.

False call centres have people install AnyDesk, TeamViewer and the like while
they are on the phone. So the owner is told at that moment, before anybody is
in, in words that need no knowledge of computers. Nobody can tell from here
whether it is a scam: the same program is used for honest help every day, so
nothing is closed unless the owner presses the button.

A program is known by what its file says about itself: the publisher in its
signature, the product and the original name in its details, and its name. A
copy that was renamed still carries the first three, so what the file says
counts before what it is called: also for the part of such a program that only
looks at other computers, which is no danger here. These are read, not proven, so
whoever forges them can have their own program closed by the button.
The name alone is enough for the warning and not for closing: anything can
happen to be called anydesk-something.exe, and it would be ended again and
again. Publishers are from published detection rules (Elastic, LOLRMM) and from
the files themselves.
"""
from __future__ import annotations

import contextlib
import ctypes
import errno
import functools
import json
import os
import re
import struct
import threading
import time
from collections.abc import Callable, Iterator
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import core, etw, faults, install
from .core import clean_text


@dataclass(frozen=True)
class Tool:
    id: str
    name: str
    files: str                      # names of its programs, without .exe
    product: str = ""               # what the file's details call it
    signers: tuple[str, ...] = ()   # publishers that make nothing else
    viewers: str = ""               # its programs that only look at other computers


TOOLS = (
    Tool("anydesk", "AnyDesk", r"anydesk.*", r"anydesk", ("anydesk software gmbh", "philandro software gmbh")),
    Tool("nomachine", "NoMachine", r"nx(server|node|service(32|64)?|agent)", r"nomachine", ("nomachine s.a.r.l.",),
         r"nx(player|runner|client)"),
    Tool("teamviewer", "TeamViewer", r"teamviewer.*|tv_(w32|x64)", r"teamviewer",
         ("teamviewer", "teamviewer gmbh", "teamviewer germany gmbh")),
    Tool("rustdesk", "RustDesk", r"rustdesk.*", r"rustdesk"),
    Tool("screenconnect", "ScreenConnect", r"screenconnect.*|connectwisecontrol.*",
         r"screenconnect|connectwise control", ("connectwise, inc.", "connectwise, llc", "screenconnect client")),
    Tool("ultraviewer", "UltraViewer", r"ultraviewer.*", r"ultraviewer"),
    Tool("quickassist", "Quick Assist", r"quickassist", r"(microsoft )?quick assist"),
    Tool("msra", "Windows Remote Assistance", r"msra"),
    Tool("chrome-remote", "Chrome Remote Desktop", r"remoting_(host|desktop|start_host)|remote_assistance_host.*",
         r"chrome remote desktop"),
    Tool("supremo", "Supremo", r"supremo(service|system|helper)?", r"supremo\b"),
    Tool("goto", "LogMeIn or GoTo",
         r"logmein.*|lmi(ignition|guardiansvc|_rescue.*)|goto(assist|resolve|mypc).*|g2(ax|svc).*",
         r"logmein(?! hamachi)|goto ?(assist|resolve|mypc)"),       # Hamachi is a VPN
    Tool("gotohttp", "GotoHTTP", r"gotohttp.*", r"gotohttp"),
    Tool("zoho", "Zoho Assist", r"zohours(service)?|za_(connect|access)", r"zoho assist"),
    Tool("splashtop", "Splashtop", r"splashtop.*", r"splashtop", ("splashtop inc.",), r"strwinclt"),
    Tool("aeroadmin", "AeroAdmin", r"aeroadmin.*", r"aeroadmin", ("aeroadmin llc",)),
    Tool("ammyy", "Ammyy Admin", r"ammyy.*|aa_v\d.*", r"ammyy", ("ammyy llc",)),
    Tool("remotepc", "RemotePC", r"remotepc(desktop|service|suite)?", r"remotepc\b"),
    Tool("dwservice", "DWService", r"dwag(ent|svc)", r"dwagent|dwservice", ("dwsnet oü", "dwsnet srl")),
    Tool("dameware", "Dameware", r"dwrcs|dwrcst", r"dameware"),
    Tool("remoteutilities", "Remote Utilities", r"rutserv", r"remote utilities.*host",
         ("remote utilities pte. ltd.", "remote utilities llc"), r"rutview"),
    Tool("atera", "Atera", r"ateraagent", r"ateraagent", ("atera networks ltd",)),
    Tool("getscreen", "Getscreen.me", r"getscreen.*", r"getscreen"),
    Tool("islonline", "ISL Online", r"isllight.*|islalwayson.*", r"isl (light|alwayson)", ("isl online ltd.",)),
    Tool("action1", "Action1", r"action1_.*", r"action1", ("action1 corporation",)),
    Tool("hoptodesk", "HopToDesk", r"hoptodesk.*", r"hoptodesk"),
    Tool("vnc", "VNC", r"tvnserver.*|winvnc.*|uvnc_service.*|vncserv(er|ice).*|x0vncserver.*",
         r"(tight|ultra|tiger|real)vnc.*server|vnc server"),
)
NAMES = {t.id: t.name for t in TOOLS}


@dataclass(frozen=True)
class Facts:
    """What a program's file says about itself."""
    product: str = ""
    description: str = ""
    original: str = ""
    signer: str = ""
    company: str = ""


def _stem(name: str) -> str:
    name = name.replace("/", "\\").rsplit("\\", 1)[-1].casefold()
    return name.removesuffix(".mui").removesuffix(".exe")      # Windows' own say "msra.exe.mui"


def certain(tool: Tool, facts: Facts) -> bool:
    """Does the file itself say that it is this program, and not only its name? Needed to close it."""
    return (facts.signer.casefold() in tool.signers
            or bool(facts.original and re.fullmatch(tool.files, _stem(facts.original)))
            or bool(tool.product and any(re.match(tool.product, t.casefold())
                                         for t in (facts.product, facts.description))))


# How the two parts of such a program are told apart in the product and description of a file:
# "NoMachine Player" and "Remote Utilities - Viewer" look at other computers, "NoMachine NX
# Server", "Splashtop Streamer" and "Remote Utilities - Host" let others in.
_LOOKS_OUT = re.compile(r"\b(viewer|player|client|business|personal)\b")
_LETS_IN = re.compile(r"\b(server|streamer|host)\b")


def _only_looks(tool: Tool, path: str, facts: Facts) -> bool:
    """Is it the part that only looks at other computers? Its name alone does not make it one: that
    counts only if the file says the same of itself."""
    if not tool.viewers:
        return False
    details, original = f"{facts.product}\n{facts.description}".casefold(), _stem(facts.original)
    if _LETS_IN.search(details) or re.fullmatch(tool.files, original):
        return False
    if re.fullmatch(tool.viewers, original):
        return True
    return bool(re.fullmatch(tool.viewers, _stem(path)) and _LOOKS_OUT.search(details))


def recognise(path: str, facts: Facts) -> Tool | None:
    """Which remote-control program is this, if any? What the file says of itself counts before its name: one of them
    under the name of another is still the one that it is."""
    names = [n for n in (_stem(path), _stem(facts.original)) if n]
    those = [tool for tool in TOOLS if not _only_looks(tool, path, facts)]
    by_name = (tool for tool in those if any(re.fullmatch(tool.files, n) for n in names))
    return next((tool for tool in those if certain(tool, facts)), None) or next(by_name, None)


# ------------------------------------------------------------------ what Windows says
class _Entry(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
                ("heap", ctypes.c_void_p), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
                ("name", wintypes.WCHAR * 260)]


class _Status(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in ("type", "state", "accepts", "code", "own", "point", "hint", "pid",
                                              "flags")]


class _Service(ctypes.Structure):
    _fields_ = [("name", wintypes.LPWSTR), ("shown", wintypes.LPWSTR), ("status", _Status)]


class _TrustFile(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("path", wintypes.LPCWSTR), ("file", wintypes.HANDLE),
                ("subject", ctypes.c_void_p)]


class _Trust(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("policy", ctypes.c_void_p), ("sip", ctypes.c_void_p),
                ("window", wintypes.DWORD), ("revoked", wintypes.DWORD), ("what", wintypes.DWORD),
                ("file", ctypes.POINTER(_TrustFile)), ("action", wintypes.DWORD), ("state", wintypes.HANDLE),
                ("url", wintypes.LPCWSTR), ("flags", wintypes.DWORD), ("context", wintypes.DWORD),
                ("settings", ctypes.c_void_p)]


# WINTRUST_ACTION_GENERIC_VERIFY_V2, as it lies in memory
_VERIFY = bytes.fromhex("6bc5aa0044cdd0118cc200c04fc295ee")
_NOT_READ = 0x80092003              # the file could not be opened or read
_NO_SIGNATURE = {0x800B0100, 0x800B0001, 0x800B0003}      # none, and two for files of a kind that cannot have one


@functools.cache
def _files() -> Any:
    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    dword, pointer = wintypes.DWORD, ctypes.c_void_p
    for name, back, takes in (
            ("CreateFileW", wintypes.HANDLE,
             (wintypes.LPCWSTR, dword, dword, pointer, dword, dword, wintypes.HANDLE)),
            ("DeviceIoControl", wintypes.BOOL,
             (wintypes.HANDLE, dword, pointer, dword, pointer, dword, pointer, pointer)),
            ("GetFileInformationByHandleEx", wintypes.BOOL, (wintypes.HANDLE, ctypes.c_int, pointer, dword)),
            ("CloseHandle", wintypes.BOOL, (wintypes.HANDLE,))):
        function = getattr(kernel, name)
        function.restype, function.argtypes = back, takes
    return kernel


def last_change(path: str) -> int:
    """A number that is another one once somebody has written into the file; 0 where Windows keeps none.

    A program can set every time of a file that it may write. It cannot set the number of the last entry about the
    file in the journal of its disk. On a disk without a journal it is the time of the last change, which the usual
    way to set times leaves alone. The file itself is not read for this.
    """
    if os.name != "nt":
        return 0
    kernel = _files()
    handle = kernel.CreateFileW(path, 0x80, 0x7, None, 3, 0, None)      # what is known about it; in nobody's way
    if handle in (None, wintypes.HANDLE(-1).value):
        return 0
    try:
        row, got, asked = (ctypes.c_int64 * 128)(), wintypes.DWORD(), struct.pack("<HH", 2, 3)
        if kernel.DeviceIoControl(handle, 0x900EB, asked, len(asked), row, ctypes.sizeof(row),   # READ_FILE_USN_DATA
                                  ctypes.byref(got), None):
            number = row[5 if struct.unpack_from("<H", row, 4)[0] == 3 else 3]
            if number:
                return number
        times = (ctypes.c_int64 * 5)()
        return times[3] if kernel.GetFileInformationByHandleEx(handle, 0, times, ctypes.sizeof(times)) else 0
    finally:
        kernel.CloseHandle(handle)


class Windows:
    """The few questions asked of Windows. Tests put a pretend one in its place."""

    WAIT = 3.0                      # seconds for the details in one file; its whole signature takes longer
    MOST = 500                      # so many files at a time may keep those who read them waiting

    def __init__(self) -> None:
        self._reading: dict[tuple[str, str], tuple[tuple | None, list]] = {}    # what is read how: (times, answer)
        def load(name: str) -> Any:
            return ctypes.WinDLL(name, use_last_error=True, winmode=0x800)      # System32 only
        self._k, self._a, self._v, self._c = map(load, ("kernel32", "advapi32", "version", "crypt32"))
        self._t: Any = None
        handle, dword, pointer = wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p
        for dll, name, back, takes in (
                (self._k, "CreateToolhelp32Snapshot", handle, (dword, dword)),
                (self._k, "Process32FirstW", wintypes.BOOL, (handle, pointer)),
                (self._k, "Process32NextW", wintypes.BOOL, (handle, pointer)),
                (self._k, "OpenProcess", handle, (dword, wintypes.BOOL, dword)),
                (self._k, "CloseHandle", wintypes.BOOL, (handle,)),
                (self._k, "CreateFileW", handle, (wintypes.LPCWSTR, dword, dword, pointer, dword, dword, handle)),
                (self._k, "QueryFullProcessImageNameW", wintypes.BOOL, (handle, dword, wintypes.LPWSTR, pointer)),
                (self._k, "GetProcessTimes", wintypes.BOOL, (handle, pointer, pointer, pointer, pointer)),
                (self._k, "TerminateProcess", wintypes.BOOL, (handle, wintypes.UINT)),
                (self._k, "WaitForSingleObject", dword, (handle, dword)),
                (self._a, "OpenSCManagerW", handle, (wintypes.LPCWSTR, wintypes.LPCWSTR, dword)),
                (self._a, "OpenServiceW", handle, (handle, wintypes.LPCWSTR, dword)),
                (self._a, "ControlService", wintypes.BOOL, (handle, dword, pointer)),
                (self._a, "CloseServiceHandle", wintypes.BOOL, (handle,)),
                (self._a, "EnumServicesStatusExW", wintypes.BOOL,
                 (handle, ctypes.c_int, dword, dword, pointer, dword, pointer, pointer, pointer, wintypes.LPCWSTR)),
                (self._v, "GetFileVersionInfoSizeW", dword, (wintypes.LPCWSTR, pointer)),
                (self._v, "GetFileVersionInfoW", wintypes.BOOL, (wintypes.LPCWSTR, dword, dword, pointer)),
                (self._v, "VerQueryValueW", wintypes.BOOL, (pointer, wintypes.LPCWSTR, pointer, pointer)),
                (self._c, "CryptQueryObject", wintypes.BOOL,
                 (dword, wintypes.LPCWSTR, dword, dword, dword, pointer, pointer, pointer, pointer, pointer, pointer)),
                (self._c, "CryptMsgGetParam", wintypes.BOOL, (pointer, dword, dword, pointer, pointer)),
                (self._c, "CertFindCertificateInStore", pointer, (pointer, dword, dword, dword, pointer, pointer)),
                (self._c, "CertGetNameStringW", dword, (pointer, dword, dword, pointer, wintypes.LPWSTR, dword)),
                (self._c, "CertFreeCertificateContext", wintypes.BOOL, (pointer,)),
                (self._c, "CryptMsgClose", wintypes.BOOL, (pointer,)),
                (self._c, "CertCloseStore", wintypes.BOOL, (pointer, dword))):
            function = getattr(dll, name)
            function.restype, function.argtypes = back, takes

    def running(self) -> dict[int, str]:
        """Every program that runs: {process number: file name}."""
        shot = self._k.CreateToolhelp32Snapshot(0x2, 0)
        if shot is None or shot == wintypes.HANDLE(-1).value:
            raise OSError(f"the running programs could not be listed (error {ctypes.get_last_error()})")
        row, found = _Entry(size=ctypes.sizeof(_Entry)), {}
        try:
            more = self._k.Process32FirstW(shot, ctypes.byref(row))
            while more:
                found[row.pid] = row.name
                more = self._k.Process32NextW(shot, ctypes.byref(row))
        finally:
            self._k.CloseHandle(shot)
        return found

    def _where(self, handle) -> tuple[str, int] | None:
        path, size = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        times = [wintypes.FILETIME() for _ in range(4)]
        if not (self._k.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(size))
                and self._k.GetProcessTimes(handle, *map(ctypes.byref, times))):
            return None
        return path.value, times[0].dwHighDateTime << 32 | times[0].dwLowDateTime

    def where(self, pid: int) -> tuple[str, int] | None:
        """(path, when it started) of one program, or None if Windows does not say."""
        handle = self._k.OpenProcess(0x1000, False, pid)
        if not handle:
            return None
        try:
            return self._where(handle)
        finally:
            self._k.CloseHandle(handle)

    @contextlib.contextmanager
    def held(self, path: str, pid: int) -> Iterator[Callable[[], bool]]:
        """Until this is over nobody can write into the file, rename it or put another one in its place. Gives a
        question: does this program run from it? Its path does not tell: Windows goes on giving the old one after
        the folder was renamed, or when the file had a second name."""
        files: list[wintypes.HANDLE] = []
        lock, over = threading.Lock(), threading.Event()

        def hold(path: str) -> None:
            file = wintypes.HANDLE(self._k.CreateFileW(path, 0x100020, 0x1, None, 3, 0, None))  # others may only read
            if file.value in (None, wintypes.HANDLE(-1).value):
                raise OSError(f"the file could not be held (error {ctypes.get_last_error()})")
            with lock:
                if not over.is_set():
                    files.append(file)
                    return
            self._k.CloseHandle(file)               # it took too long, and nobody waits for it any more

        def runs() -> bool:
            process = self._k.OpenProcess(0x400, False, pid)
            if not process:
                return False
            try:                                    # 44: is this open file the one that the program was made from?
                return ctypes.WinDLL("ntdll", winmode=0x800).NtQueryInformationProcess(
                    wintypes.HANDLE(process), 44, ctypes.byref(files[0]), ctypes.sizeof(files[0]), None) == 0
            finally:
                self._k.CloseHandle(process)
        try:
            self._in_time(path, hold, self.WAIT)
            if not files:
                raise TimeoutError(f"{path} could not be held in time")
            yield runs
        finally:
            with lock:
                over.set()
            for file in files:
                self._k.CloseHandle(file)

    def changeable(self, path: str, swap_only: bool = False) -> bool:
        """Whether an ordinary account can change this file or what is in this folder, or only put another one in its
        place. True if that is not clear."""
        programs = core._known_folder("ProgramFiles")
        if programs and path.lower() == f"{programs}\\WindowsApps".lower():
            return False                # Windows guards it so closely that its permissions may not even be read
        # an entry with a condition counts as one without
        rights = re.sub(r"\(XA;([^()]*);\([^()]*\)\)", r"(A;\1)", self._in_time(path, self._rights, self.WAIT))
        return install.can_be_changed(rights, swap_only)

    def _rights(self, path: str) -> str:
        return install.sddl_of(Path(path))

    def end(self, pid: int, path: str, started: int) -> bool:
        """End exactly this program: the number may belong to another one by now."""
        handle = self._k.OpenProcess(0x1000 | 0x1 | 0x100000, False, pid)
        if not handle:
            return pid not in self.running()
        try:
            if self._where(handle) != (path, started):
                return True                         # that one has ended
            self._k.TerminateProcess(handle, 1)
            return self._k.WaitForSingleObject(handle, 3000) == 0
        finally:
            self._k.CloseHandle(handle)

    def _running_services(self, manager) -> list[tuple[int, str, str]]:
        """(process number, name, the name Windows shows) of every service that runs."""
        need, count, resume = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
        self._a.EnumServicesStatusExW(manager, 0, 0x30, 1, None, 0, ctypes.byref(need), ctypes.byref(count),
                                      ctypes.byref(resume), None)
        room = ctypes.create_string_buffer(need.value + 65536)
        resume.value = 0
        if not self._a.EnumServicesStatusExW(manager, 0, 0x30, 1, room, len(room), ctypes.byref(need),
                                             ctypes.byref(count), ctypes.byref(resume), None):
            return []
        return [(s.status.pid, s.name or "", s.shown or "")
                for s in ctypes.cast(room, ctypes.POINTER(_Service))[:count.value]]

    def services(self) -> dict[int, list[str]]:
        """Which Windows services run in which process, by the name Windows shows."""
        manager = self._a.OpenSCManagerW(None, None, 0x4)
        if not manager:
            return {}
        found: dict[int, list[str]] = {}
        try:
            for pid, name, shown in self._running_services(manager):
                found.setdefault(pid, []).append(shown or name)
        finally:
            self._a.CloseServiceHandle(manager)
        return found

    def stop_services(self, pids: set[int]) -> None:
        """Ask the Windows services behind these programs to stop, or Windows would start them again."""
        manager = self._a.OpenSCManagerW(None, None, 0x4)
        if not manager:
            return
        try:
            asked = False
            for pid, name, _shown in self._running_services(manager):
                if pid not in pids:
                    continue
                handle = self._a.OpenServiceW(manager, name, 0x20)
                if handle:
                    asked = bool(self._a.ControlService(handle, 1, ctypes.byref(_Status()))) or asked
                    self._a.CloseServiceHandle(handle)
            if asked:
                time.sleep(1.5)                     # to end by itself: what is killed, Windows may start again
        finally:
            self._a.CloseServiceHandle(manager)

    def facts(self, path: str) -> Facts:
        if not re.match(r"[A-Za-z]:\\", path):      # nothing is fetched over the network for this
            return Facts()
        return self._in_time(path, self._facts, self.WAIT)

    def _facts(self, path: str) -> Facts:
        product, description, original, company = self._details(path)
        found = Facts(product, description, original, self._signer(path), company)
        if found == Facts() and self._in_use(path):
            raise PermissionError(f"{path} cannot be read: another program holds it")
        return found

    def _in_use(self, path: str) -> bool:
        """Whether another program holds the file so that nobody can open it. Else it says nothing about itself."""
        file = self._k.CreateFileW(path, 0x80000000, 0x7, None, 3, 0, None)
        if file in (None, wintypes.HANDLE(-1).value):
            return ctypes.get_last_error() == 32
        self._k.CloseHandle(file)
        return False

    def _in_time(self, path: str, read: Callable[[str], Any], wait: float) -> Any:
        """What `read` finds in this file, or TimeoutError: a program can make everybody wait who opens a file.

        The reading goes on by itself. What it finds is there when the same file is asked about again. While it goes on
        nobody else reads that file, also if it is another one by its times: those can be changed as often as one likes.
        """
        key, times = (read.__name__, path), None
        with contextlib.suppress(OSError):
            stat = os.stat(path)
            # the last one, because a program can set the others back. It keeps nobody waiting, as reading the file can
            times = stat.st_mtime_ns, stat.st_size, stat.st_ctime_ns, stat.st_ino, last_change(path)
        others = sum(not a for _, a in list(self._reading.values()))
        before, answer = self._reading.get(key, (times, None))
        if answer and before != times:
            answer = None                                           # of what the file was then
        if answer is None and others < self.MOST:
            before, answer = times, []
            if len(self._reading) > others + 100:                   # nobody asked again
                self._reading = {k: row for k, row in list(self._reading.items()) if not row[1]}

            def work(into: list = answer) -> None:
                try:
                    into.append((read(path), None))
                except Exception as exc:
                    into.append((None, exc))
            thread = threading.Thread(target=work, name="reads-a-file", daemon=True)
            thread.start()
            self._reading[key] = times, answer
            thread.join(wait / 10 / others if others else wait)     # so 500 such files take less than one more `wait`
        if not answer or before != times:
            raise TimeoutError(f"{others} files make whoever opens them wait. Until they do not, no other is read, and "
                               f"a new program is known by its name only: {path}" if others >= self.MOST else
                               f"{path} cannot be read: whoever opens it has to wait")
        self._reading.pop(key, None)
        found, fault = answer[0]
        if fault is not None:
            raise fault
        return found

    def signature(self, path: str) -> str:
        """Does Windows find the signature inside the file good? "valid", "not valid" or "none in the file".

        Asked without a window and without the internet, so whether the maker's certificate was withdrawn
        is not known. Windows' own programs mostly have their signature elsewhere: for those it is "none".
        """
        return self._in_time(path, self._signature, 10 * self.WAIT)

    def _signature(self, path: str) -> str:
        if self._t is None:                         # only here, and only from the Windows folder
            self._t = ctypes.WinDLL("wintrust", winmode=0x800).WinVerifyTrust
            self._t.restype, self._t.argtypes = ctypes.c_uint32, (wintypes.HWND, ctypes.c_char_p, ctypes.c_void_p)
        file = _TrustFile(size=ctypes.sizeof(_TrustFile), path=path)
        ask = _Trust(size=ctypes.sizeof(_Trust), window=2, revoked=0, what=1, file=ctypes.pointer(file), action=1,
                     flags=0x1000 | 0x10)           # what Windows has already, and no question about withdrawal
        try:
            answer = self._t(None, _VERIFY, ctypes.byref(ask))
        finally:
            ask.action = 2                          # let go of what the first call held
            self._t(None, _VERIFY, ctypes.byref(ask))
        if answer == _NOT_READ and self._in_use(path):
            raise PermissionError(f"{path} cannot be read: another program holds it")
        return "valid" if answer == 0 else "none in the file" if answer in _NO_SIGNATURE else "not valid"

    def _details(self, path: str) -> tuple[str, str, str, str]:
        size = self._v.GetFileVersionInfoSizeW(path, None)
        if not 0 < size < 1 << 20:
            return "", "", "", ""
        data = ctypes.create_string_buffer(size)
        at, length = ctypes.c_void_p(), wintypes.UINT()
        if not self._v.GetFileVersionInfoW(path, 0, size, data):
            return "", "", "", ""
        languages = [(0x409, 0x4B0), (0x409, 0x4E4), (0, 0x4B0)]
        if self._v.VerQueryValueW(data, "\\VarFileInfo\\Translation", ctypes.byref(at), ctypes.byref(length)) \
                and length.value >= 4:
            pair = (wintypes.WORD * 2).from_address(at.value or 0)
            languages.insert(0, (pair[0], pair[1]))

        def text(name: str) -> str:
            for language, page in languages:
                if self._v.VerQueryValueW(data, f"\\StringFileInfo\\{language:04x}{page:04x}\\{name}",
                                          ctypes.byref(at), ctypes.byref(length)) and at.value and length.value:
                    return ctypes.wstring_at(at.value, length.value).split("\0")[0].strip()[:200]
            return ""
        return text("ProductName"), text("FileDescription"), text("OriginalFilename"), text("CompanyName")

    def _signer(self, path: str) -> str:
        """The publisher named in the signature inside the file ('' if there is none)."""
        store, message, found = ctypes.c_void_p(), ctypes.c_void_p(), None
        if not self._c.CryptQueryObject(1, path, 1 << 10, 1 << 1, 0, None, None, None, ctypes.byref(store),
                                        ctypes.byref(message), None):
            return ""
        try:
            size = wintypes.DWORD()
            if not self._c.CryptMsgGetParam(message, 7, 0, None, ctypes.byref(size)):       # who signed: a CERT_INFO
                return ""
            info = ctypes.create_string_buffer(size.value)
            if not self._c.CryptMsgGetParam(message, 7, 0, info, ctypes.byref(size)):
                return ""
            found = self._c.CertFindCertificateInStore(store, 0x10001, 0, 11 << 16, info, None)
            if not found:
                return ""
            name = ctypes.create_unicode_buffer(256)
            self._c.CertGetNameStringW(found, 4, 0, None, name, 256)
            return name.value.strip()
        finally:
            if found:
                self._c.CertFreeCertificateContext(found)
            self._c.CryptMsgClose(message)
            self._c.CertCloseStore(store, 0)


# ------------------------------------------------------------------ what runs here
def _folders() -> tuple[str, ...]:
    """Where installed programs live: writing there needs administrator rights, but for a few folders of Windows."""
    found = [core._known_folder(name) for name in ("ProgramFiles", "ProgramFilesX86", "Windows")]
    return tuple(str(f).casefold().rstrip("\\") + "\\" for f in found if f)


def _which(path: str) -> str:
    """Which file is at this path now: its number on the disk, its size and the time of its last change. Another file
    that is saved there later has others. '' if they are not known: nothing is fetched over the network for this."""
    if re.match(r"[A-Za-z]:\\", path):
        with contextlib.suppress(OSError, ValueError):
            stat = os.stat(path)
            return f"#{stat.st_ino:x}-{stat.st_size:x}-{stat.st_mtime_ns:x}"
    return ""


class RemoteTools:
    # A file that takes longer than SLOW to be read is a slow one, and one look loses no more than LOST with those
    SLOW, LOST = 0.3, 5.0           # seconds
    SAVE_AGAIN = 30.0

    def __init__(self, windows=None, clock=time.time, folders: tuple[str, ...] | None = None):
        self._windows, self._clock = windows, clock
        self._folders = folders
        self._lock, self._looking = threading.RLock(), threading.Lock()
        self._early: set[int] = set()   # ran at the first look, and could not be read then
        self._seen: dict[int, str] = {}
        self._rows: dict[tuple[str, str], dict] = {}
        self._by_pid: dict[int, tuple[str, str]] = {}
        self._all: dict[int, tuple[str, Facts]] = {}        # every program that runs: its file, what that says
        self._facts: dict[tuple, Facts] = {}
        self._unread: dict[int, int] = {}
        self._asked: dict[int, float] = {}                  # when the file of a program was last read, or tried
        self._lost = 0.0                                    # with slow files, in this look
        self._first = True
        self._mine: set[tuple[str, str]] = set()
        self._stopped: dict[str, dict] = {}
        self.problem = ""
        self._fault = ""                # one program could not be looked at
        self.unsaved, self._tried = False, float("-inf")        # when that was tried again
        self.path = core.DATA / "remote-tools.json"
        self.readable = False
        self._load()

    # -- what the owner said, on file
    def _load(self) -> bool:
        """Read it. While it cannot be read every tool is told about again, and it is tried at each look.
        True if it was read now."""
        data, self.readable = core.read_kept(self.path, "your choices about remote-control programs")
        if data is None:
            return False
        with self._lock:                # read late, what was chosen since then counts
            stopped, mine = data.get("stopped"), data.get("mine")
            for ident, row in (stopped.items() if isinstance(stopped, dict) else ()):
                if ident in NAMES and isinstance(row, dict) and ident not in self._stopped:
                    at = row.get("at")
                    self._stopped[ident] = {"at": at if isinstance(at, int) else 0, "read": row.get("read") is True}
            for row in mine if isinstance(mine, list) else ():
                if (isinstance(row, list) and len(row) == 2 and all(isinstance(x, str) for x in row)
                        and row[0] in NAMES and row[0] not in self._stopped):
                    self._mine.add((row[0], row[1]))
            if self.unsaved:
                with contextlib.suppress(OSError):
                    self._save()
        return True

    def _save(self) -> None:
        if not self.readable:           # what it holds is not known, and would be lost
            raise OSError(errno.EBUSY, "the file with your choices is held by another program, try again")
        core._atomic_write(self.path, json.dumps({
            "mine": sorted(map(list, self._mine)),
            "stopped": {k: {"at": r["at"], "read": r["read"]} for k, r in self._stopped.items()}}))
        self.unsaved = False

    def _saved_late(self) -> bool:
        """What could not be saved is tried again: else a program that is kept closed runs again after a restart."""
        with self._lock:
            if not self.unsaved or 0 <= self._clock() - self._tried < self.SAVE_AGAIN:
                return False
            self._tried = self._clock()
            with contextlib.suppress(OSError):
                self._save()
            return not self.unsaved

    # -- looking
    def _place(self, path: str, which: str = "") -> tuple[str, bool]:
        """What "I use this myself" is said about, and whether it was properly installed.

        An installed program: its folder. Any other copy: exactly that file, so
        that the next download is asked about again, also one of the same name.
        """
        low = path.casefold()
        if self._folders is None:
            self._folders = _folders()
        if not low.startswith(self._folders) or etw.describe(path)[1] == "user-writable folder":
            return (low or "?") + which, False
        store = re.search(r"\\windowsapps\\([^\\_]+)_", low)
        return (store.group(1) if store else low.rsplit("\\", 1)[0]), True

    def _about(self, path: str) -> Facts:
        try:
            stat = os.stat(path) if re.match(r"[A-Za-z]:\\", path) else None
        except OSError:
            stat = None
        # A program can give a file any size and time, which the last number shows. Where Windows keeps none, no file is
        # taken for the same for longer than half a day.
        half_day = int(self._clock() // (12 * 3600))
        key = (path, half_day, stat.st_mtime_ns, stat.st_size, stat.st_ino, last_change(path)) if stat \
            else (path, half_day)
        found = self._facts.get(key)
        if found is None:
            found = self._windows.facts(path)
            if found != Facts():
                if len(self._facts) >= 4000:
                    self._facts.clear()
                self._facts[key] = found
        return found

    def _in_turn(self, pid: int, path: str) -> Facts:
        """As _about(), but not after a look has lost its time with slow files: whoever starts many of them would keep
        the others unread for minutes. What is left is asked at the next look, before those that had their turn."""
        if self._lost > self.LOST:
            raise TimeoutError("many files take long to open. The others are read at the next looks, and until then a "
                               "new program is known by its name only")
        began = self._asked[pid] = time.monotonic()
        try:
            return self._about(path)
        finally:
            took = time.monotonic() - began
            self._lost += took if took > self.SLOW else 0.0

    def _leave(self, pid: int) -> bool:
        """Take this program out of its entry. True if the entry went with it."""
        key = self._by_pid.pop(pid, None)
        row = self._rows.get(key) if key else None
        if not key or not row:
            return False
        row["pids"].pop(pid, None)
        if not row["pids"]:
            del self._rows[key]
        return not row["pids"]

    def _enter(self, pid: int, name: str, path: str, started: int, which: str, facts: Facts, failed: bool,
               now: float) -> bool:
        """Take in what was found out about one program. True if that is something new to tell."""
        news = False
        with self._lock:
            self._seen[pid], self._all[pid] = name, (path or name, facts)
            tries = self._unread.pop(pid, 0)
            if failed or (path and facts == Facts() and tries < 3):
                self._unread[pid] = tries + (not failed)    # perhaps still being checked by an antivirus: again
                if failed and self._first:
                    self._early.add(pid)
            tool = recognise(path or name, facts)
            place, installed = self._place(path or name, which)
            key = (tool.id, place) if tool else None
            if self._by_pid.get(pid, key) != key:   # read at last, the file says that it is something else
                news = self._leave(pid) or news
            if tool is None or key is None:
                return news
            row = self._rows.get(key)
            if row is None:
                row = self._rows[key] = {"tool": tool.id, "place": place, "path": path or name, "pids": {},
                                         "installed": installed, "since": now, "out": None,
                                         "fresh": not self._first and pid not in self._early}
                news = True
            sure = certain(tool, facts)
            news = news or (pid in row["pids"] and row["pids"][pid][2] != sure)     # now it can be closed
            row["pids"][pid] = (path, started, sure)
            self._by_pid[pid] = key
        return news

    def scan(self) -> bool:
        """Look at what runs now. True if there is something new to tell."""
        if self._windows is None:
            self._windows = Windows()
        news = (not self.readable and self._load()) or self._saved_late()
        with self._looking:             # one look at a time. What is known can be asked for while a file is read
            running = self._windows.running()
            now, fault = self._clock(), ""
            with self._lock:
                for pid in [p for p, name in self._seen.items() if running.get(p) != name]:
                    del self._seen[pid]
                    self._unread.pop(pid, None)
                    self._early.discard(pid)
                    self._all.pop(pid, None)
                    news = self._leave(pid) or news
                for pid in [p for p in self._all if p not in running]:
                    del self._all[pid]
            self._lost, self._asked = 0.0, {p: at for p, at in self._asked.items() if p in running}
            # who was never asked comes first, then who was asked longest ago
            for pid, name in sorted(running.items(), key=lambda row: self._asked.get(row[0], -1.0)):
                if (pid in self._seen and pid not in self._unread) or pid <= 4 or pid == os.getpid():
                    continue
                path, started, which, facts, failed = "", 0, "", Facts(), False
                try:
                    path, started = self._windows.where(pid) or ("", 0)
                    which = _which(path)
                    facts = self._in_turn(pid, path) if path else facts
                except Exception as exc:        # known by its name until it can be read, and the others are looked at
                    failed, fault = True, f"{faults.note(exc)}: {exc}"
                news = self._enter(pid, name, path, started, which, facts, failed, now) or news
            with self._lock:
                self._first, self._fault = False, clean_text(fault, 200)
                again = {ident for ident in self._stopped if self._closable(ident)}
                for ident, kept in self._stopped.items():
                    if kept.get("left") and ident not in again:      # what would not close has ended since
                        kept["left"], news = 0, True
        for ident in again:                             # the owner said: keep it closed
            closed, left = self._end(ident)
            with self._lock:
                row = self._stopped.get(ident)
                if row is not None:
                    row["times"] = row.get("times", 0) + (closed > 0)
                    row["last"], row["left"] = int(now), left
            news = True
        return news

    def _closable(self, ident: str) -> dict[int, tuple[str, int]]:
        """Its programs that may be closed: number -> file and start time."""
        with self._lock:
            return {p: (path, started) for key, row in self._rows.items() if key[0] == ident
                    for p, (path, started, sure) in row["pids"].items() if sure}

    def only_by_name(self, ident: str) -> bool:
        """It runs, and nothing but the name of its file says that it is this program."""
        with self._lock:
            return any(key[0] == ident for key in self._rows) and not self._closable(ident)

    def _wanted(self, ident: str) -> bool:
        """Does the owner still want it closed? Asked again before each step: an undo can come at any moment."""
        with self._lock:
            return ident in self._stopped

    def _end(self, ident: str) -> tuple[int, int]:
        """Close every copy of one tool: (how many, how many would not)."""
        pids, ended = self._closable(ident), []
        # by now a number can be that of another program, and its service has done nothing
        still = {pid for pid, program in pids.items() if self._windows.where(pid) == program}
        if still and self._wanted(ident):
            self._windows.stop_services(still)
        for pid, (path, started) in pids.items():
            if self._wanted(ident) and self._windows.end(pid, path, started):
                ended.append(pid)
        with self._lock:
            for pid in ended:
                self._seen.pop(pid, None)
                self._leave(pid)
        return len(ended), len(pids) - len(ended)

    def connected(self, pid: int) -> None:
        """This program opened a connection to somewhere outside the home network."""
        key = self._by_pid.get(pid)
        if key is None:
            return
        with self._lock:
            row = self._rows.get(key)
            if row:
                row["out"] = self._clock()

    def programs(self) -> list[tuple[int, str, Facts]]:
        """Everything that runs, as the last look found it: (number, file, what the file says). For patterns.py."""
        with self._lock:
            return [(pid, path, facts) for pid, (path, facts) in self._all.items()]

    def tool_of(self, pid) -> str | None:
        key = self._by_pid.get(pid) if isinstance(pid, int) else None
        return key[0] if key else None

    # -- what the owner decides
    def mine(self, ident: str, place: str, yes: bool) -> bool:
        """Whether that changed anything."""
        with self._lock:
            before = set(self._mine)
            self._mine = before | {(ident, place)} if yes else before - {(ident, place)}
            try:
                self._save()
            except OSError:
                self._mine = before
                raise
            return self._mine != before

    def stop(self, ident: str) -> tuple[int, int]:
        """Close it now, and whenever it starts again, until `undo`."""
        with self._lock:
            self._stopped[ident] = {"at": int(self._clock()), "read": False}
            self._mine = {m for m in self._mine if m[0] != ident}
            try:
                self._save()
            except OSError:
                self.unsaved = True             # it holds until FirewallMate ends, and the page says so
        for _ in range(3):                      # one part may start another while it is being closed
            closed, left = self._end(ident)
            self.scan()
            if not self._closable(ident):
                left = 0
                break
        with self._lock:
            row = self._stopped.get(ident)
            if row is not None:                 # not undone meanwhile
                row["left"] = left
        return closed, left

    def undo(self, ident: str) -> None:
        with self._lock:
            row = self._stopped.pop(ident, None)
            try:
                self._save()
            except OSError:
                if row is not None:
                    self._stopped[ident] = row
                raise

    def read(self, ident: str) -> bool:
        """The owner has read what to do next. Whether that is news. Not while it could not be closed: that stays."""
        with self._lock:
            row = self._stopped.get(ident)
            if row is None or row["read"] or row.get("left"):
                return False
            row["read"] = True
            try:
                self._save()
            except OSError:
                self.unsaved = True
            return True

    def view(self) -> dict:
        with self._lock:
            rows = [{"tool": r["tool"], "name": NAMES[r["tool"]], "place": r["place"],
                     "path": clean_text(r["path"], 200), "since": r["since"],
                     "fresh": r["fresh"], "installed": r["installed"], "out": r["out"] is not None,
                     "mine": key in self._mine, "pids": sorted(r["pids"]),
                     "byName": not (sure := any(at[2] for at in r["pids"].values())),
                     "stopped": sure and r["tool"] in self._stopped}
                    for key, r in self._rows.items()]
            stopped = [{"tool": k, "name": NAMES[k], "at": r["at"], "read": r["read"], "times": r.get("times", 0),
                        "last": r.get("last"), "left": r.get("left", 0)} for k, r in self._stopped.items()]
            return {"running": sorted(rows, key=lambda r: (r["mine"], -r["since"])), "stopped": stopped,
                    "problem": self.problem or self._fault, "unsaved": self.unsaved}


class Watcher(threading.Thread):
    """Looks every two seconds, and calls `tell` when something changed."""

    PAUSE, LONGEST = 2.0, 10.0

    def __init__(self, tools: RemoteTools, tell: Callable[[], None]):
        super().__init__(name="remote-tools", daemon=True)
        self._tools, self._tell = tools, tell
        self._over = threading.Event()

    def run(self) -> None:
        while not self._over.is_set():
            began, took = time.monotonic(), 0.0
            try:
                news = self._tools.scan()
                took = time.monotonic() - began     # the telling can wait for a check: that is no reason to look later
                self._tools.problem = ""
                if news:
                    self._tell()
            except Exception as exc:            # the next look still comes, and the page says this one failed
                self._tools.problem = clean_text(f"{faults.note(exc)}: {exc}", 200)
            self._over.wait(min(max(self.PAUSE, 10 * took), self.LONGEST))

    def stop(self) -> None:
        self._over.set()
