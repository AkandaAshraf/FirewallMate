"""What no test may do to the PC it runs on, whatever it forgot to replace.

A test that makes its own Detector has a real one: it notifies. Then whoever works on this PC hears an alarm about
an attack that was made up. So it is refused here, where every start of a program passes, and the test that tried
fails. Replacing the notification in each test is still right, but nothing depends on it.
"""
import re
import sys
import threading

tried: list[str] = []               # what was refused and is not told yet

TOAST = "ToastNotificationManager"
_LOUD = re.compile(r"[\\/ \"]sentinel_app\.py\b(?!.*--(?:no-notify|help)\b)", re.DOTALL)


def _wrong(event: str, args: tuple) -> str:
    if event == "webbrowser.open":
        return "would have opened a page in the browser of whoever uses this PC"
    if event == "ctypes.dlsym" and str(args[1]).startswith("MessageBox"):
        return "would have shown a message box and waited for a click"
    if event != "subprocess.Popen":
        return ""
    _, command, _, env = args
    command = command if isinstance(command, str) else " ".join(map(str, command))
    if TOAST in command and not (env or {}).get("ZTS_TOAST_CHECK"):
        return f"would have shown a real notification: {(env or {}).get('ZTS_TOAST_TITLE', '')}"
    if "schtasks" in command.lower() and re.search(r"/(run|create|change|end|delete)\b", command, re.IGNORECASE):
        return "would have started or changed a scheduled task of this PC"
    if "--app=" in command and "--headless" not in command:
        return "would have opened a browser window"
    if "staged_app.py" not in command and _LOUD.search(command):        # that one has a pretend Windows of its own
        return "started the dashboard without --no-notify, so it could show real notifications"
    return ""


def _watch(event: str, args: tuple) -> None:
    if event in ("subprocess.Popen", "webbrowser.open", "ctypes.dlsym") and (what := _wrong(event, args)):
        tried.append(what)
        raise PermissionError(f"refused in a test, which {what}")


def begin() -> None:
    sys.addaudithook(_watch)        # for the whole run: a thread can outlive the test that started it


def told() -> list[str]:
    """What was refused since the last time. Waits for the notifications that are still on their way."""
    for thread in threading.enumerate():
        if "_toast_report" in thread.name:
            thread.join(5)
    found = tried[:]
    tried.clear()
    return found
