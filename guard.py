"""Starts FirewallMate again if it does not run, and says so if that does not help. Windows starts this every five
minutes, and it ends at once if all is well (see ztmon/alive.py).

    pythonw.exe -E -s guard.py

It needs administrator rights for one thing only: to end a FirewallMate that stands still before it starts another.
"""
from ztmon import clean_start  # noqa: F401 - before anything else, as in every program here

# isort: split
import sys

from ztmon import alive


def tell() -> bool:
    """It does not run, so it cannot say so itself, and the page does not open."""
    from ztmon import confirm  # here, since it is a lot to load and hardly ever needed
    from ztmon.threat import toast
    title = "FirewallMate does not run"
    text = ("Nobody watches this PC: FirewallMate could not be started again, or it ended at once. Restart the PC. If "
            "this comes again, install FirewallMate again.")
    # Windows ends the guard after four minutes. If nobody reads the window, it comes again with the next look.
    return toast(f"⚠️ {title}", text) or confirm.tell(title, text, 45)


if __name__ == "__main__":
    sys.exit(1 if alive.guard(tell) == "in vain" else 0)
