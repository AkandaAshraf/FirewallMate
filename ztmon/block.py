"""One-click IP blocking via Windows Firewall.

Detection alone can tell you a peer is reaching in but not stop it. This adds
a single explicit action - block one address - implemented as an inbound
Windows Firewall Block rule with a known name, so the dashboard can list the
rules it created, and with a mark that only it gives, so that it replaces and
removes those and nothing else.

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

# What a rule is called in Windows' own list. Anybody can call a rule so.
RULE_PREFIX = "FirewallMate Block"
# The name that Windows itself knows a rule by begins so. It is given when the rule is
# made and cannot be changed later. ztmon/install.py and setup.ps1 look for the same.
MARK = "FirewallMate-Block-"
# The program was called ZeroTier Sentinel up to 1.6.0. Rules it made then keep
# working, are listed, and can be removed here like the new ones.
OLD_RULE_PREFIX = "ZTSentinel Block"

# setup.ps1 has the same function.
_OURS = r"""
function Test-OurBlock($rule, $ip) {
  # Is it a rule that this program made, whatever was changed in it since?
  if ([string]$rule.Name -clike ($env:ZTS_MARK + '*')) { return $true }
  # Up to version 2.2.0 they had no mark, only a number that Windows gave them. One of
  # those counts if it is still the kind of rule that was made: it blocks this one address.
  if ([string]$rule.Name -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { return $false }
  if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Block') { return $false }
  $there = @(($rule | Get-NetFirewallAddressFilter -EA Stop).RemoteAddress)
  $one = $two = $null
  return ($there.Count -eq 1 -and [Net.IPAddress]::TryParse([string]$there[0], [ref]$one) -and
          [Net.IPAddress]::TryParse([string]$ip, [ref]$two) -and $one.Equals($two))
}
"""

_LIST = r"""
$ErrorActionPreference='Stop'
$out = @()
$found = @(Get-NetFirewallRule -DisplayName @(($env:ZTS_PREFIX + ' *'), ($env:ZTS_OLD_PREFIX + ' *')) -EA Stop)
# and one of ours that somebody gave another name since: it still blocks
$known = @($found | ForEach-Object { [string]$_.Name })
$found += @(Get-NetFirewallRule -Name ($env:ZTS_MARK + '*') -EA Stop | Where-Object { [string]$_.Name -notin $known })
# Asked one by one, a hundred rules take longer than the time there is. All at once needs
# administrator rights; what is not found that way is asked one by one.
$all = @{}
if ($found.Count -gt 10) {
  try {
    foreach ($f in @(Get-NetFirewallAddressFilter -All -EA Stop)) {
      $id = [string]$f.InstanceID
      # the same id twice: no telling which filter is whose
      if ($all.ContainsKey($id)) { $all[$id] = $null } else { $all[$id] = $f }
    }
  } catch { $all = @{} }
}
foreach ($r in $found) {
  $filter = $all[[string]$r.InstanceID]
  if ($null -eq $filter) { $filter = $r | Get-NetFirewallAddressFilter -EA Stop }
  $ips = @($filter.RemoteAddress)
  $out += [ordered]@{
    ip = ($ips -join ', '); rule = $r.DisplayName
    # one that was changed may let in, or be for the way out: it blocks nobody then
    enabled = [bool]($r.Enabled -eq 'True' -and $r.Direction -eq 'Inbound' -and $r.Action -eq 'Block')
    description = [string]$r.Description
  }
}
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""

_BLOCK = r"""
$ErrorActionPreference='Stop'
""" + _OURS + r"""
$name = $env:ZTS_RULE
# A rule of this name may have been changed since: into one that blocks only
# part, or into an Allow rule that is off. So it is never switched on, but
# replaced. The new one first, so that the address is not let in meanwhile.
$new = New-NetFirewallRule -Name ($env:ZTS_MARK + [guid]::NewGuid()) -DisplayName $name `
    -Direction Inbound -Action Block -RemoteAddress $env:ZTS_IP -Profile Any -Enabled True -Description $env:ZTS_NOTE
foreach ($old in @(Get-NetFirewallRule -DisplayName $name -EA Stop)) {
  if ($old.Name -ceq $new.Name -or -not (Test-OurBlock $old $env:ZTS_IP)) { continue }
  $old | Remove-NetFirewallRule -Confirm:$false -EA Stop
}
$rule = Get-NetFirewallRule -Name $new.Name -EA Stop
if ([string]$rule.Enabled -ne 'True' -or [string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Block') {
  throw 'Windows did not keep the block rule as it was made'
}
'ok'
"""

_UNBLOCK = r"""
$ErrorActionPreference='Stop'
""" + _OURS + r"""
function Find-Rule($name) {
  # Only "no such rule" means that there is none; any other error is one.
  try { Get-NetFirewallRule -DisplayName $name -EA Stop }
  catch { if ([string]$_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } }
}
$others = 0
$said = 'ok'
foreach ($name in $env:ZTS_RULE, $env:ZTS_OLD_RULE) {
  foreach ($rule in @(Find-Rule $name)) {
    if (Test-OurBlock $rule $env:ZTS_IP) {
      $rule | Remove-NetFirewallRule -Confirm:$false -EA Stop
      $said = 'ok, ours is gone'
    }
  }
  foreach ($rule in @(Find-Rule $name)) {
    if (Test-OurBlock $rule $env:ZTS_IP) { throw 'the block rule is still there' }
    $others++
  }
}
if ($others) { $said + ', but others stay' } else { $said }
"""


NO_POWERSHELL = "Windows PowerShell could not be started"
CHANGED = ("{} is still blocked by the rule '{}' in Windows Firewall. Its name or its addresses were changed since "
           "FirewallMate made it, so it was left as it is. Look at it in Windows Defender Firewall")
NOT_OURS = ("a rule called '{}' stays, because FirewallMate did not make it, or it was changed since. It may still "
            "block this address. Look at it in Windows Defender Firewall")


class BlockError(Exception):
    """A block/unblock could not be carried out; the message is user-facing.

    `uncertain` is set when the command may still have done its work (it
    timed out), and `removed` when our own rule went before it failed.
    """

    def __init__(self, message: str, uncertain: bool = False, removed: bool = False):
        super().__init__(message)
        self.uncertain, self.removed = uncertain, removed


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
        proc = run_powershell(_LIST, {"ZTS_PREFIX": RULE_PREFIX, "ZTS_OLD_PREFIX": OLD_RULE_PREFIX, "ZTS_MARK": MARK},
                              timeout=40)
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


def _covers(place: str, address) -> bool:
    """Whether what Windows calls the remote address of a rule takes in this one."""
    first, dash, last = place.partition("-")
    try:
        if dash:
            low, high = ipaddress.ip_address(first), ipaddress.ip_address(last)
            return low.version == high.version == address.version and int(low) <= int(address) <= int(high)
        return address in ipaddress.ip_network(place, strict=False)
    except ValueError:                                  # a word: "Any" is everybody, "LocalSubnet" is not known here
        return place.lower() == "any"


def still_blocked(ip: str, rows: list[dict]) -> str:
    """Which rule of `list_blocks` blocks this address after `unblock`, or ''. Rules are looked up there by the
    name they were given, and somebody may have changed that, or the address, in Windows' own list."""
    address = ipaddress.ip_address(norm_ip(ip))
    return next((CHANGED.format(ip, row.get("rule")) for row in rows if row.get("enabled")
                 and any(_covers(place.strip(), address) for place in str(row["ip"]).split(","))), "")


def took_effect(ip: str, blocking: bool, rows: list[dict]) -> bool:
    """Whether `list_blocks`, read after a command that was cut off, shows what was asked for."""
    rules = [row for row in rows if row.get("rule") in (rule_name(ip), f"{OLD_RULE_PREFIX} {ip}")]
    return bool(still_blocked(ip, rules)) if blocking else not rules


# One change at a time: two at once for the same address could each take the
# other's new rule for an old one, and remove it.
_changing = threading.Lock()


def _apply(script: str, values: dict[str, str]) -> str:
    values = {**values, "ZTS_MARK": MARK}
    try:
        with _changing:
            proc = run_powershell(script, values)
    except subprocess.TimeoutExpired:
        raise BlockError("the firewall command timed out", uncertain=True) from None
    except OSError as exc:
        raise BlockError(f"{NO_POWERSHELL}, so nothing was changed ({exc.strerror or 'a Windows error'})") from None
    if proc.returncode != 0 or "ok" not in (proc.stdout or ""):
        raise BlockError(_fail(proc))
    return proc.stdout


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
    """Remove the rule this app created for `ip`. Idempotent. One of the same name that it did not make stays,
    and then this fails, because the address may still be blocked. `removed` is there if a rule was."""
    ip = validate(ip)
    name = rule_name(ip)
    said = _apply(_UNBLOCK, {"ZTS_RULE": name, "ZTS_OLD_RULE": f"{OLD_RULE_PREFIX} {ip}", "ZTS_IP": ip})
    removed = "ours is gone" in said
    if "others stay" in said:
        raise BlockError(NOT_OURS.format(name), removed=removed)
    return {"ip": ip, "rule": name, **({"removed": True} if removed else {})}
