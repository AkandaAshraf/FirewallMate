"""One-click IP blocking via Windows Firewall.

Detection alone can tell you a peer is reaching in but not stop it. This adds
a single explicit action - block one address - implemented as an inbound
Windows Firewall Block rule tagged with a known name prefix, so the dashboard
can list and undo exactly the rules it created and nothing else.

Deliberately inbound-only. The point is to stop a peer reaching this machine;
an outbound block would also sever sessions this PC legitimately initiated,
and the logs cannot tell the two apart after the fact.

Needs elevation (New-NetFirewallRule does). The scheduled task runs elevated,
so the dashboard launched from the desktop shortcut can do this; a bare
`python sentinel_app.py` cannot, and says so instead of failing silently.

Every value reaches PowerShell through an environment variable, never as
script text - see core.run_powershell.
"""
from __future__ import annotations

import ipaddress
import json
import subprocess
import threading

from . import plain
from .core import norm_ip, run_powershell

# Every rule this app creates carries this prefix, so listing and removal can
# never touch a rule the user (or Windows) made.
RULE_PREFIX = "FirewallMate Block"
# The program was called ZeroTier Sentinel up to 1.6.0. Rules it made then keep
# working, are listed, and can be removed here like the new ones.
OLD_RULE_PREFIX = "ZTSentinel Block"

_LIST = r"""
$ErrorActionPreference='Stop'
$out = @()
foreach ($r in @(Get-NetFirewallRule -DisplayName @(($env:ZTS_PREFIX + ' *'), ($env:ZTS_OLD_PREFIX + ' *')) -EA Stop)) {
  $ips = @(($r | Get-NetFirewallAddressFilter -EA Stop).RemoteAddress)
  $out += [ordered]@{
    ip = ($ips -join ', '); rule = $r.DisplayName
    enabled = [bool]($r.Enabled -eq 'True'); description = [string]$r.Description
  }
}
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""

_BLOCK = r"""
$ErrorActionPreference='Stop'
$name = $env:ZTS_RULE
# A rule of this name may have been changed since: into one that blocks only
# part, or into an Allow rule that is off. So it is never switched on, but
# replaced. The new one first, so that the address is not let in meanwhile.
$new = New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block `
    -RemoteAddress $env:ZTS_IP -Profile Any -Enabled True -Description $env:ZTS_NOTE
foreach ($old in @(Get-NetFirewallRule -DisplayName $name -EA Stop)) {
  if ($old.Name -cne $new.Name) { $old | Remove-NetFirewallRule -Confirm:$false -EA Stop }
}
$rule = Get-NetFirewallRule -Name $new.Name -EA Stop
if ([string]$rule.Enabled -ne 'True' -or [string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Block') {
  throw 'Windows did not keep the block rule as it was made'
}
'ok'
"""

_UNBLOCK = r"""
$ErrorActionPreference='Stop'
function Find-Rule($name) {
  # Only "no such rule" means that there is none; any other error is one.
  try { Get-NetFirewallRule -DisplayName $name -EA Stop }
  catch { if ([string]$_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } }
}
foreach ($name in $env:ZTS_RULE, $env:ZTS_OLD_RULE) {
  foreach ($rule in @(Find-Rule $name)) { $rule | Remove-NetFirewallRule -Confirm:$false -EA Stop }
  if (@(Find-Rule $name).Count) { throw 'the block rule is still there' }
}
'ok'
"""


NO_POWERSHELL = "Windows PowerShell could not be started"


class BlockError(Exception):
    """A block/unblock could not be carried out; the message is user-facing."""


def rule_name(ip: str) -> str:
    return f"{RULE_PREFIX} {ip}"


_RESERVED_V4 = ipaddress.ip_network("240.0.0.0/4")


def validate(ip, protected: set[str] | None = None) -> str:
    """Normalise `ip` and refuse addresses that must never be blocked.

    Blocking one of this machine's own addresses, or loopback, would cut the
    PC off from its own services - including these dashboards. A peer can also
    never *be* our own address, so anything in `protected` is a mistake.
    """
    raw = ip.strip() if isinstance(ip, str) else ""
    if not raw:
        raise BlockError("no address given")
    try:
        addr = ipaddress.ip_address(raw.split("%")[0])
    except ValueError:
        raise BlockError(f"'{raw[:60]}' is not a valid IP address") from None
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped:
        addr = mapped
    if addr.is_loopback:
        raise BlockError(f"{addr} is loopback - blocking it would cut this PC off from itself")
    if addr.is_unspecified or addr.is_multicast:
        raise BlockError(f"{addr} is not a single host address")
    if protected and str(addr) in {norm_ip(p) for p in protected}:
        raise BlockError(f"{addr} is this PC's own address, not a remote party")
    return str(addr)


def _fail(proc: subprocess.CompletedProcess) -> str:
    err = (proc.stderr or proc.stdout or "").strip()
    if "Access is denied" in err or "requires elevation" in err.lower():
        return ("blocking needs admin rights - launch the dashboard from the "
                "FirewallMate desktop shortcut")
    return err.splitlines()[0][:300] if err else "the firewall command failed"


def list_blocks() -> list[dict]:
    """The addresses currently blocked by rules this app created.

    Raises if that could not be read: no answer is not "nothing is blocked".
    """
    try:
        proc = run_powershell(_LIST, {"ZTS_PREFIX": RULE_PREFIX, "ZTS_OLD_PREFIX": OLD_RULE_PREFIX}, timeout=40)
    except subprocess.TimeoutExpired:
        raise BlockError("listing firewall rules timed out") from None
    except OSError as exc:
        raise BlockError(f"{NO_POWERSHELL} ({exc.strerror or 'a Windows error'})") from None
    if proc.returncode != 0:
        raise BlockError(_fail(proc))
    try:
        data = plain.loads((proc.stdout or "").strip())
    except json.JSONDecodeError:
        raise BlockError("Windows gave no usable list of firewall rules") from None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise BlockError("Windows gave no usable list of firewall rules")
    return [d for d in data if isinstance(d, dict) and d.get("ip")]


# One change at a time: two at once for the same address could each take the
# other's new rule for an old one, and remove it.
_changing = threading.Lock()


def _apply(script: str, values: dict[str, str]) -> None:
    try:
        with _changing:
            proc = run_powershell(script, values)
    except subprocess.TimeoutExpired:
        raise BlockError("the firewall command timed out") from None
    except OSError as exc:
        raise BlockError(f"{NO_POWERSHELL}, so nothing was changed ({exc.strerror or 'a Windows error'})") from None
    if proc.returncode != 0 or "ok" not in (proc.stdout or ""):
        raise BlockError(_fail(proc))


def block(ip, reason: str = "", protected: set[str] | None = None) -> dict:
    """Add an inbound Block rule for `ip`. Idempotent."""
    ip = validate(ip, protected)
    if ipaddress.ip_address(ip) in _RESERVED_V4:        # 255.255.255.255, everybody at once, is one of them
        raise BlockError(f"{ip} is not the address of a device")
    name = rule_name(ip)
    note = reason if isinstance(reason, str) else ""
    note = " ".join(note.split())[:200] or "blocked from the FirewallMate dashboard"
    _apply(_BLOCK, {"ZTS_RULE": name, "ZTS_IP": ip, "ZTS_NOTE": note})
    return {"ip": ip, "rule": name}


def unblock(ip) -> dict:
    """Remove the rule this app created for `ip`. Idempotent."""
    ip = validate(ip)
    name = rule_name(ip)
    _apply(_UNBLOCK, {"ZTS_RULE": name, "ZTS_OLD_RULE": f"{OLD_RULE_PREFIX} {ip}"})
    return {"ip": ip, "rule": name}
