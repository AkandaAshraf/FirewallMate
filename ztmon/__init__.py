"""FirewallMate - local network intrusion monitoring for this PC."""
import platform as _platform
import sys as _sys

__version__ = "2.1.0"

if _sys.version_info < (3, 11):       # started by hand: setup does not take such a Python
    raise SystemExit("FirewallMate needs Python 3.11 or newer. An older one is not safe for it.")


def _as_given(system: str = "", release: str = "", version: str = "", *_: object) -> tuple[str, str, str]:
    return system, release, version


# Asked which Windows this is, Python starts cmd.exe: up to 3.11 always, later
# when WMI gives no answer. waitress asks. cmd.exe first runs what AutoRun in the
# account's registry says, which any program of theirs can write, and the
# dashboards are administrators. Without it Python uses sys.getwindowsversion().
_platform._syscmd_ver = _as_given     # type: ignore[attr-defined,unused-ignore]
