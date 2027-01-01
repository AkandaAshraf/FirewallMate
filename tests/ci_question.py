"""The window "Was that you?" of the installed FirewallMate, for real (tests/ci_installer.ps1 runs this).

It is run with the installed Python and administrator rights, while the dashboard that a scheduled task started runs.
What tries to press the button from below is this file again, as a program with fewer rights (`press`). That part is
also tried by tests/test_confirm.py, on a window that is never shown.
"""
import ctypes
import json
import os
import subprocess
import sys
import threading
import time
from ctypes import wintypes

COMMAND, OK, CLOSE = 0x111, 1, 0x10
TOLD = "FirewallMate has something to say"
LEFT, ENTER, SOME_LETTER = 0x25, 0x0D, 0x41
SAID = {"sent": 11, "refused": 12, "no window": 13}         # the exit code of the program below
NOT_STARTED = 0xC0000142                                    # the one that Windows gives it if it gets no screen


class _Label(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _Startup(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("names", ctypes.c_void_p * 3), ("numbers", wintypes.DWORD * 8),
                ("words", wintypes.WORD * 2), ("rest", ctypes.c_void_p * 4)]


class _Process(ctypes.Structure):
    _fields_ = [("process", wintypes.HANDLE), ("thread", wintypes.HANDLE), ("pid", wintypes.DWORD),
                ("tid", wintypes.DWORD)]


def run_from_below(argv: list[str], level: str, member: bool = False) -> int:
    """The exit code of a program that Windows trusts less than this one, from its first moment on. One that gives up
    its rights later is no test: Windows' window system goes on with those it had when it first met it.
    What it is an administrator by is taken away too, as Windows does for the programs of an administrator, unless it
    is to stay a `member`: its level is what Windows goes by for clicks and keys."""
    advapi, kernel = ctypes.WinDLL("advapi32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    handle, dword, pointer = wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p
    kernel.GetCurrentProcess.restype = handle
    kernel.WaitForSingleObject.argtypes = [handle, dword]
    kernel.TerminateProcess.argtypes = [handle, wintypes.UINT]
    kernel.GetExitCodeProcess.argtypes = [handle, pointer]
    kernel.CloseHandle.argtypes = [handle]
    advapi.OpenProcessToken.argtypes = [handle, dword, pointer]
    advapi.CreateRestrictedToken.argtypes = [handle, dword, dword, pointer, dword, pointer, dword, pointer, pointer]
    advapi.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, pointer]
    advapi.SetTokenInformation.argtypes = [handle, ctypes.c_int, pointer, dword]
    advapi.CreateProcessAsUserW.argtypes = [handle, wintypes.LPCWSTR, wintypes.LPWSTR, pointer, pointer, wintypes.BOOL,
                                            dword, pointer, wintypes.LPCWSTR, pointer, pointer]

    def did(ok: int) -> None:
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
    mine, less, sid, code = handle(), handle(), pointer(), dword()
    did(advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x8B, ctypes.byref(mine)))
    flags = 0 if member else 0x4                 # LUA_TOKEN
    did(advapi.CreateRestrictedToken(mine, flags, 0, None, 0, None, 0, None, ctypes.byref(less)))
    did(advapi.ConvertStringSidToSidW(level, ctypes.byref(sid)))
    label = _Label(sid.value, 0x20)
    did(advapi.SetTokenInformation(less, 25, ctypes.byref(label), ctypes.sizeof(label)))
    start, made = _Startup(cb=ctypes.sizeof(_Startup)), _Process()
    line = ctypes.create_unicode_buffer(subprocess.list2cmdline(argv))
    did(advapi.CreateProcessAsUserW(less, argv[0], line, None, None, False, 0x08000000, None, None,
                                    ctypes.byref(start), ctypes.byref(made)))
    try:
        if kernel.WaitForSingleObject(made.process, 60_000):
            kernel.TerminateProcess(made.process, 1)
            raise TimeoutError("the program below did not end")
        did(kernel.GetExitCodeProcess(made.process, ctypes.byref(code)))
        return code.value
    finally:
        for one in (made.process, made.thread, less, mine):
            kernel.CloseHandle(one)


def user32():
    user = ctypes.WinDLL("user32", use_last_error=True)
    user.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user.FindWindowW.restype = wintypes.HWND
    user.FindWindowExW.argtypes = [wintypes.HWND, wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR]
    user.FindWindowExW.restype = wintypes.HWND
    user.GetDlgCtrlID.argtypes = [wintypes.HWND]
    user.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    return user


def press(title: str) -> str:
    """What a click on OK would send: 'sent', 'refused' by Windows, or 'no window'."""
    user = user32()
    window = user.FindWindowW(None, title)
    if not window:
        return "no window"
    button = user.FindWindowExW(window, None, "Button", None)       # the first one. Where OK is the only one it has
    number = user.GetDlgCtrlID(button) if button else OK            # the number of Cancel, and no other one counts
    if user.PostMessageW(window, COMMAND, number, 0):
        return "sent"
    return "refused" if ctypes.get_last_error() == 5 else f"error {ctypes.get_last_error()}"


def press_from_below(title: str, level: str = "S-1-16-8192") -> str:        # what an ordinary program has
    """The same by a program with fewer rights than this one."""
    argv = [getattr(sys, "_base_executable", "") or sys.executable, "-E", "-s", "-B", __file__, "press", title]
    code = run_from_below(argv, level)
    if code == NOT_STARTED:                     # where only administrators get to the screen, as on GitHub's machines
        code = run_from_below(argv, level, member=True)
    return next((word for word, number in SAID.items() if number == code), f"exit code {code}")


def type_keys(title: str, *keys: int) -> str:
    """Real keys, as from the keyboard: 'typed', or 'not in front' if the window does not have the keyboard."""
    user = user32()
    user.GetForegroundWindow.restype = wintypes.HWND
    user.SetForegroundWindow.argtypes = [wintypes.HWND]
    window = user.FindWindowW(None, title)
    if user.GetForegroundWindow() != window:
        user.SetForegroundWindow(window)
        time.sleep(3)                           # so soon after it got the keyboard no key counts
    for key in keys:
        if not window or user.GetForegroundWindow() != window:
            return "not in front"
        for up in (0, 2):
            user.keybd_event(key, 0, up, 0)
        time.sleep(0.3)
    return "typed"


def in_front(title: str) -> bool:
    user = user32()
    user.GetForegroundWindow.restype = wintypes.HWND
    return bool(user.GetForegroundWindow()) and user.GetForegroundWindow() == user.FindWindowW(None, title)


def end_from_below(pid: int) -> dict[str, bool | None]:
    """Whether an ordinary program can end the dashboard: by its task, and by its process."""
    system, ended = os.path.join(os.environ["SystemRoot"], "System32"), {}
    for name, argv in (("process", ["taskkill.exe", "/F", "/PID", str(pid)]),
                       ("task", ["schtasks.exe", "/End", "/TN", "\\FirewallMate"])):
        if run_from_below([os.path.join(system, argv[0]), *argv[1:]], "S-1-16-8192") == NOT_STARTED:
            ended[name] = None                  # not tried
            continue
        time.sleep(3)
        listed = subprocess.run([os.path.join(system, "tasklist.exe"), "/FI", f"PID eq {pid}", "/NH", "/FO", "CSV"],
                                capture_output=True, timeout=60, check=True).stdout
        ended[name] = f'"{pid}"'.encode() not in listed
        if ended[name]:
            break
    return ended


def rights_are_kept_apart() -> bool:
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System") as key:
            return winreg.QueryValueEx(key, "EnableLUA")[0] != 0
    except FileNotFoundError:
        return True                             # what Windows does unless told otherwise


def main() -> None:
    os.environ.pop("OPENSSL_CONF", None)        # this script is not on trial, and the next lines would read it
    import urllib.error
    import urllib.request

    from ztmon import alive, confirm, core, threat, web
    key, said = web.key_path().read_text(encoding="ascii").strip(), {}
    line = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def switch(on: bool) -> int:
        ask = urllib.request.Request("http://127.0.0.1:5055/api/notify", json.dumps({"on": on}).encode(),
                                     {web.HEADER: key, "Content-Type": "application/json"})
        try:
            with line.open(ask, timeout=120) as got:
                return got.status
        except urllib.error.HTTPError as refused:
            return refused.code

    def while_asked(act) -> tuple[int, object]:
        """Switches the notifications off, and does `act` as soon as the window is there."""
        answer: list[int] = []
        one = threading.Thread(target=lambda: answer.append(switch(False)))
        one.start()
        user, end = user32(), time.monotonic() + 40
        while not user.FindWindowW(None, confirm.TITLE) and one.is_alive() and time.monotonic() < end:
            time.sleep(0.2)
        time.sleep(confirm.TYPING + 1)
        did = act()
        one.join(150)
        return (answer or [0])[0], did

    def told(seconds: float, act) -> tuple[object, object]:
        """The window that has nothing but OK: whether it counts as read after `act`."""
        answer: list[bool] = []
        one = threading.Thread(target=lambda: answer.append(confirm.tell(TOLD, "This is a test.", seconds)))
        one.start()
        user, end = user32(), time.monotonic() + 40
        while not user.FindWindowW(None, TOLD) and one.is_alive() and time.monotonic() < end:
            time.sleep(0.1)
        time.sleep(confirm.READ + 1)
        did = act()
        one.join(150)
        return (answer or ["no answer"])[0], did

    said["apart"] = rights_are_kept_apart()
    said["told"] = told(60, lambda: (press_from_below(TOLD) if said["apart"] else "not tried", press(TOLD)))
    said["told nobody"] = told(6, lambda: None)
    user = user32()
    said["told and closed"] = told(60, lambda: bool(user.PostMessageW(user.FindWindowW(None, TOLD), CLOSE, 0, 0)))
    said["shows notifications"] = threat.toast("check", "check", check=True)
    said["on"] = switch(True)
    if said["apart"]:
        began = time.monotonic()
        said["below"] = while_asked(lambda: press_from_below(confirm.TITLE))
        said["waited"] = round(time.monotonic() - began)
    else:                                       # there is no below: then only that waiting means no
        said["below"] = while_asked(lambda: "not tried")
    said["still on"] = core.load_settings()["notify"]
    said["yes"] = while_asked(lambda: press(confirm.TITLE))
    said["off"] = not core.load_settings()["notify"]
    said["on again"] = switch(True)
    said["in front"] = while_asked(
        lambda: (in_front(confirm.TITLE), type_keys(confirm.TITLE, LEFT, SOME_LETTER, ENTER)))
    said["on after typing"] = core.load_settings()["notify"]
    said["keys"] = while_asked(lambda: type_keys(confirm.TITLE, LEFT, ENTER))
    said["off by keys"] = not core.load_settings()["notify"]
    switch(True)
    said["history"] = [e["title"] for e in core.read_events()][:12]
    said["ended from below"] = end_from_below(int(alive.Board().read()["pid"]))         # last: it may be gone then
    print(json.dumps(said))


if __name__ == "__main__":
    if sys.argv[1:2] == ["press"]:
        sys.exit(SAID.get(press(sys.argv[2]), 1))
    else:
        main()
