"""FirewallMate - local network intrusion monitoring for this PC."""
import platform as _platform

__version__ = "2.0.1"


def _as_given(system: str = "", release: str = "", version: str = "", *_: object) -> tuple[str, str, str]:
    return system, release, version


# Asked which Windows this is, Python starts cmd.exe: up to 3.11 always, later
# when WMI gives no answer. waitress asks. cmd.exe first runs what AutoRun in the
# account's registry says, which any program of theirs can write, and the
# dashboards are administrators. Without it Python uses sys.getwindowsversion().
_platform._syscmd_ver = _as_given     # type: ignore[attr-defined,unused-ignore]
