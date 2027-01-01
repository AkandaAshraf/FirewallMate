<#
  One-pass collector for FirewallMate / FirewallMate Active Sessions.

  Emits a SINGLE JSON object on stdout and nothing else - the Python side
  (ztmon/core.py) parses stdout wholesale, so every diagnostic has to go into
  the `errors` map instead of being written out. Each section is independently
  guarded: a section that needs elevation we do not have degrades to an empty
  list plus an entry in `errors`, never a hard failure.
#>
[CmdletBinding()]
param(
  [int]$LogonLookbackMinutes = 1440,
  [int]$MaxEvents = 400,
  [switch]$IncludeFirewallRules
)

# Must stay the first statement. Windows PowerShell looks for modules in the
# user's Documents folder first, and this runs elevated: load them only from
# where administrators alone can write. (ztmon/core.py: PS_MODULE_PATH.)
$env:PSModulePath = $PSHOME + '\Modules;' + [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules'

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
# Account and share names are not always ASCII. Without this PowerShell writes
# stdout in the console's legacy code page and the Python side reads mojibake.
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

# The two Windows programs run below, by full path. By name alone they would be
# looked for along the PATH, and with the PATHEXT, that this account can change.
$sys32 = [Environment]::GetFolderPath('System')
$netshExe = Join-Path $sys32 'netsh.exe'
$auditpolExe = Join-Path $sys32 'auditpol.exe'

$errors = [ordered]@{}
function Note($key, $msg) { if (-not $errors.Contains($key)) { $errors[$key] = [string]$msg } }
# That a part was left out weighs more than one file that could not be opened.
function Note-LeftOut($key, $msg) { $errors[$key] = [string]$msg }

# PowerShell renders a 1-element array as a bare object and an empty one as {};
# core.py normalises that, but emitting real arrays keeps the payload honest.
function AsArray($v) {
  if ($null -eq $v) { return @() }
  # @() around a generic list fails in Windows PowerShell 5.1 ("Argument
  # types do not match"); its own ToArray does not.
  if ($v -is [System.Collections.Generic.List[object]]) { return ,$v.ToArray() }
  return @($v)
}

# Rows are gathered in lists. `$rows += $row` copies the whole array each time,
# which is fine for ten rows and takes minutes for the tens of thousands a
# flood of connections or sign-in events produces - exactly when a pass must
# not be late.
function NewList { return ,(New-Object System.Collections.Generic.List[object]) }

$elevated = $false
try {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $elevated = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { Note 'elevated' $_.Exception.Message }

# ---------------------------------------------------------------- interfaces
# Every address this host owns. threat.py treats traffic whose remote end is
# one of these as the PC talking to itself, so this list must be complete. An
# address still being tried out, found to be somebody else's, or left on an
# unplugged card is not one this PC can be reached at or call from.
$localIps = @()
$localNets = @()
$allAddrs = @()
try {
  $allAddrs = @(Get-NetIPAddress -EA Stop |
    Where-Object { $_.IPAddress -and [string]$_.AddressState -in 'Preferred', 'Deprecated' })
  $localIps = @($allAddrs |
    ForEach-Object { ($_.IPAddress -split '%')[0] } | Sort-Object -Unique)
  # the same with the size of the network around each, which says what is a
  # broadcast address there, and which devices sit on a virtual switch
  $localNets = @($allAddrs |
    ForEach-Object { '{0}/{1}' -f ($_.IPAddress -split '%')[0], [int]$_.PrefixLength } | Sort-Object -Unique)
} catch { Note 'localIps' $_.Exception.Message }

# NetworkCategory names differ from firewall profile names; the detector keys
# exposure decisions off the firewall's vocabulary.
$catToProfile = @{ 'Public' = 'Public'; 'Private' = 'Private'; 'DomainAuthenticated' = 'Domain' }

# What Windows calls the network behind each card, and so behind each own
# address. In a public one the neighbours are strangers. Windows does not say it
# of every card (not of a virtual switch), and then it is left out.
$profileByIf = @{}
try {
  foreach ($p in @(Get-NetConnectionProfile -EA Stop)) {
    $cat = [string]$p.NetworkCategory
    if ($cat) {
      $prof = $catToProfile[$cat]
      if (-not $prof) { $prof = $cat }
      $profileByIf[[int]$p.InterfaceIndex] = $prof
    }
  }
} catch { Note 'netKinds' $_.Exception.Message }
$netKinds = @($allAddrs | Where-Object { $profileByIf[[int]$_.InterfaceIndex] } | ForEach-Object {
    [ordered]@{ ip = ($_.IPAddress -split '%')[0]; profile = $profileByIf[[int]$_.InterfaceIndex] } })

$ztInterfaces = NewList
$nwidByIf = @{}
try {
  foreach ($a in @(Get-NetAdapter -EA Stop |
      Where-Object { $_.InterfaceDescription -like '*ZeroTier*' -or $_.Name -like 'ZeroTier*' })) {
    # The adapter name carries the 16-hex-digit network id in square brackets.
    $nwid = $null
    if ($a.Name -match '\[([0-9a-fA-F]{16})\]') { $nwid = $matches[1].ToLower() }
    # Addresses plus their real prefix lengths: a ZeroTier network is not
    # always a /24, and the detector decides "is this peer on my mesh" from it.
    $ips = NewList
    $nets = NewList
    try {
      foreach ($addr in @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -EA Stop |
          Where-Object { $_.IPAddress })) {
        $bare = ($addr.IPAddress -split '%')[0]
        # as above: one that Windows found at another machine is not this PC's. The network around it is still known
        if ([string]$addr.AddressState -in 'Preferred', 'Deprecated') { $ips.Add($bare) }
        $nets.Add(('{0}/{1}' -f $bare, [int]$addr.PrefixLength))
      }
    } catch { }
    $nwidByIf[[int]$a.ifIndex] = $nwid
    $ztInterfaces.Add([ordered]@{
      name = $a.Name; ifIndex = [int]$a.ifIndex; nwid = $nwid
      ips = AsArray $ips; nets = AsArray $nets; profile = $profileByIf[[int]$a.ifIndex]; status = [string]$a.Status
    })
  }
} catch { Note 'ztInterfaces' $_.Exception.Message }

# Lookups by key, not `-contains` over an array: these are asked once per
# connection, and there can be thousands of connections.
$nwidByIp = @{}
foreach ($i in $ztInterfaces) { foreach ($ip in $i.ips) { $nwidByIp[[string]$ip] = $i.nwid } }

# A peer that signs in over IPv6 link-local shows up as fe80::..., an address
# every adapter has and no subnet test can place. The neighbour table of the
# ZeroTier adapter can: an fe80 address seen there is a ZeroTier peer.
# And the card address there says which ZeroTier device has an address (mesh.py).
$ztNeighbors = NewList
$ztCards = NewList
function Read-ZtNeighbours($rows, $networks, $linkLocal, $cards) {
  foreach ($n in $rows) {
    $i = [int]$n.ifIndex
    if (-not $networks.ContainsKey($i)) { continue }
    $ip = ([string]$n.IPAddress -split '%')[0]
    $state = [string]$n.State
    if ($state -eq 'Unreachable' -or $state -eq 'Incomplete') { continue }
    if ($ip -like 'fe80:*') { $linkLocal.Add([ordered]@{ ip = $ip; nwid = $networks[$i] }) }
    $card = [string]$n.LinkLayerAddress
    if (-not $card) { continue }
    if ($cards.Count -ge 5000) { throw 'more than 5000 neighbours on ZeroTier, so not all were looked at' }
    $cards.Add([ordered]@{ ip = $ip; nwid = $networks[$i]; mac = $card })
  }
}
if ($ztInterfaces.Count -gt 0) {
  try {
    Read-ZtNeighbours @(Get-NetNeighbor -EA Stop) $nwidByIf $ztNeighbors $ztCards
  } catch { Note 'ztNeighbors' $_.Exception.Message }
}

# ------------------------------------------------- other VPNs and overlays
# Raw facts only: which adapters, built-in VPN profiles and running services
# exist. Deciding which of them is a VPN happens in ztmon/vpn.py, where the
# matching can be unit-tested without a Windows machine.
$vpnConnections = NewList
if (Get-Command Get-VpnConnection -EA SilentlyContinue) {
  foreach ($allUsers in @($false, $true)) {
    try {
      $profiles = @()
      if ($allUsers) { $profiles = @(Get-VpnConnection -AllUserConnection -EA Stop) }
      else { $profiles = @(Get-VpnConnection -EA Stop) }
      foreach ($v in $profiles) {
        $vpnConnections.Add([ordered]@{
          name = [string]$v.Name; server = [string]$v.ServerAddress
          status = [string]$v.ConnectionStatus; tunnelType = [string]$v.TunnelType
          allUsers = [bool]$allUsers
        })
      }
    } catch { Note 'vpnConnections' $_.Exception.Message }
  }
} else {
  Note 'vpnConnections' 'this edition of Windows has no built-in VPN client to list'
}

# Interfaces that carry a default route. A VPN that takes all traffic either
# owns 0.0.0.0/0 (or ::/0) or splits it into two halves that together cover
# everything, which outranks the real default route without replacing it.
# Several may have one; for IPv4 the metric says which of them Windows uses.
$defaultRouteIf = @{}
$defaultMetricIf = @{}
try {
  $halves = @{}
  foreach ($r in @(Get-NetRoute -EA Stop)) {
    $prefix = [string]$r.DestinationPrefix
    $i = [int]$r.ifIndex
    if ($prefix -eq '0.0.0.0/0' -or $prefix -eq '::/0') {
      $defaultRouteIf[$i] = $true
      $metric = [long]$r.RouteMetric + [long]$r.InterfaceMetric
      if ($prefix -eq '0.0.0.0/0' -and ($null -eq $defaultMetricIf[$i] -or $metric -lt $defaultMetricIf[$i])) {
        $defaultMetricIf[$i] = $metric
      }
    }
    elseif ($prefix -eq '0.0.0.0/1' -or $prefix -eq '128.0.0.0/1') {
      if (-not $halves.ContainsKey($i)) { $halves[$i] = @{} }
      $halves[$i][$prefix] = $true
      if ($halves[$i].Count -eq 2) { $defaultRouteIf[$i] = $true; $defaultMetricIf[$i] = [long]-1 }
    }
  }
} catch { Note 'netRoutes' $_.Exception.Message }

$netAdapters = NewList
try {
  $ipsByIf = @{}
  foreach ($addr in $allAddrs) {
    $i = [int]$addr.InterfaceIndex
    if (-not $ipsByIf.ContainsKey($i)) { $ipsByIf[$i] = NewList }
    $ipsByIf[$i].Add(($addr.IPAddress -split '%')[0])
  }
  $adapterNames = @{}
  # Get-NetAdapter leaves out the loopback interface and the hidden WAN
  # miniports every PC has, which is exactly the list wanted here.
  foreach ($a in @(Get-NetAdapter -EA Stop)) {
    $i = [int]$a.ifIndex
    $adapterNames[[string]$a.Name] = $true
    $netAdapters.Add([ordered]@{
      name = [string]$a.Name; description = [string]$a.InterfaceDescription
      status = [string]$a.Status; ifIndex = $i
      ips = AsArray $ipsByIf[$i]; defaultRoute = [bool]$defaultRouteIf[$i]; defaultMetric = $defaultMetricIf[$i]
    })
  }
  # A connected built-in VPN is a dial-up style interface, not an adapter, so
  # it is missing from the list above. Windows names that interface after the
  # profile; report its addresses and routing under the profile's name.
  foreach ($v in $vpnConnections) {
    if ($v.status -ne 'Connected' -or $adapterNames.ContainsKey($v.name)) { continue }
    $own = @($allAddrs | Where-Object { [string]$_.InterfaceAlias -eq $v.name })
    if ($own.Count -eq 0) { continue }
    $i = [int]$own[0].InterfaceIndex
    $adapterNames[$v.name] = $true
    $netAdapters.Add([ordered]@{
      name = $v.name; description = ''; status = 'Up'; ifIndex = $i
      ips = AsArray $ipsByIf[$i]; defaultRoute = [bool]$defaultRouteIf[$i]; defaultMetric = $defaultMetricIf[$i]
    })
  }
} catch { Note 'netAdapters' $_.Exception.Message }

$runningServices = NewList
try {
  foreach ($s in @(Get-Service -EA SilentlyContinue | Where-Object { $_.Status -eq 'Running' })) {
    $runningServices.Add([ordered]@{ name = [string]$s.Name; displayName = [string]$s.DisplayName })
  }
} catch { Note 'runningServices' $_.Exception.Message }

# ------------------------------------------- OpenVPN and WireGuard tunnels
# Both keep their tunnels where this collector can read them, and that says
# more than an adapter can: whether this PC waits for others to connect in.
# Only facts leave this script; ztmon/vpn.py decides what they mean.
#
# An OpenVPN config file can hold private keys and certificates between
# <tags>. Nothing between tags leaves this script (only the tag's name does,
# so the Python side knows a static key is there), and of the settings outside
# tags only those named below. Of some only the name and how many words follow
# it: those can name a password file or carry a plugin's settings.
#
# The file is read the way OpenVPN reads it (options.c), because a config that
# reads one way here and another way to OpenVPN would let a server pass for a
# client: 255 bytes at a time, so a longer line is several lines; words split
# by parse_line's rules; a block opened by a line that is one word in <>,
# however quoted, and closed only by a line starting with exactly </name>;
# setting names matched exactly, case included. White space is what C calls so:
# to .NET it is more, such as the non-breaking space. And -ceq, -ccontains and
# StartsWith pass over a soft hyphen, so names are matched as patterns, or only
# after it is known that they hold nothing unusual.
function Split-OvpnLine([string]$line) {
  # One line as OpenVPN's parse_line splits it: words between whitespace,
  # "double quotes" with backslash escapes, 'single quotes' without, a
  # backslash escaping the next character, and a # or ; at the start of a word
  # ending the line. $null for a line OpenVPN refuses (an unclosed quote).
  # not New-Object, which takes many times as long: a file can have thousands of lines
  $words = [Collections.Generic.List[string]]::new()
  $blank = [char[]](9, 10, 11, 12, 13, 32)
  if ($line.IndexOfAny([char[]]'"''\') -lt 0) {
    foreach ($w in $line.Split($blank)) {
      if ($w.Length -eq 0) { continue }
      if ($w[0] -eq '#' -or $w[0] -eq ';') { break }
      $words.Add($w)
    }
    return ,$words.ToArray()
  }
  $state = 0      # 0 between words, 1 in "quotes", 2 in a plain word, 4 in 'quotes'
  $escape = $false
  $word = New-Object Text.StringBuilder
  foreach ($ch in ($line + ' ').ToCharArray()) {
    if (-not $escape -and $ch -eq '\' -and $state -ne 4) { $escape = $true; continue }
    $out = $null
    $space = $blank -contains $ch
    if ($state -eq 0) {
      if (-not $space) {
        if ($ch -eq '#' -or $ch -eq ';') { break }
        if (-not $escape -and $ch -eq '"') { $state = 1 }
        elseif (-not $escape -and $ch -eq "'") { $state = 4 }
        else { $out = $ch; $state = 2 }
      }
    } elseif ($state -eq 2) {
      if (-not $escape -and $space) { $state = 3 } else { $out = $ch }
    } elseif ($state -eq 1) {
      if (-not $escape -and $ch -eq '"') { $state = 3 } else { $out = $ch }
    } else {
      if ($ch -eq "'") { $state = 3 } else { $out = $ch }
    }
    if ($state -eq 3) { $words.Add($word.ToString()); [void]$word.Clear(); $state = 0 }
    if ($null -ne $out) { [void]$word.Append($out) }
    $escape = $false
  }
  if ($state -eq 1 -or $state -eq 4) { return $null }
  return ,$words.ToArray()
}

function Read-OvpnText([string]$text) {
  # The settings of one config file that say what it sets up, each as its
  # words, at the place of its last appearance (the last one is the one that
  # counts); the last few `local` and the first few `remote` lines; the names of its blocks; and whether
  # OpenVPN may have read something else. The same setting with another number
  # of words is kept as well: OpenVPN takes only one of them, and which one is
  # for the Python side to say. `waits` is set when any place it names, in a
  # <connection> or after the first few too, is one where it waits for TCP.
  $keepWords = @('client', 'tls-client', 'tls-server', 'pull', 'mode', 'server', 'server-ipv6',
                 'server-bridge', 'port', 'lport', 'proto', 'dev', 'dev-type', 'local',
                 'management', 'verify-client-cert', 'client-cert-not-required', 'duplicate-cn',
                 'client-to-client', 'redirect-gateway', 'nobind', 'float')
  $nameOnly = @('secret', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'auth-user-pass-verify',
                'plugin', 'management-client-auth', 'config')
  $settings = New-Object Collections.Specialized.OrderedDictionary
  $remotes = NewList
  $locals = NewList
  $blocks = NewList
  $blank = [char[]](9, 10, 11, 12, 13, 32)
  $block = $null
  $nested = $null
  # OpenVPN stops reading a line at the first of these and may stop reading the
  # file at the second. Neither belongs in a config.
  $unclear = $text.IndexOfAny([char[]](0, 26)) -ge 0
  $waits = $false
  foreach ($raw in $text.Split("`n")) {
    if ($ovpnClock -and $ovpnClock.ElapsedMilliseconds -gt $ovpnMs) {
      throw "reading the OpenVPN config files took more than $($ovpnMs / 1000) seconds, so not all of them were read"
    }
    for ($at = 0; $at -eq 0 -or $at -lt $raw.Length; $at += 255) {
      $chunk = ''
      if ($raw.Length -gt $at) { $chunk = $raw.Substring($at, [Math]::Min(255, $raw.Length - $at)) }
      $trimmed = $chunk.TrimStart($blank)
      if ($null -ne $block) {
        if ($trimmed.StartsWith("</$block>", [StringComparison]::Ordinal)) {
          if ($null -ne $nested) { $unclear = $true }
          $block = $null; $nested = $null
          continue
        }
        # key or certificate material; only a <connection> holds settings
        if ($block -cnotmatch '^connection\z') { continue }
        if ($null -ne $nested) {
          if ($trimmed.StartsWith("</$nested>", [StringComparison]::Ordinal)) { $nested = $null }
          continue
        }
      }
      $words = Split-OvpnLine $chunk.Trim($blank)
      if ($null -eq $words -or $words.Count -eq 0) { continue }
      # OpenVPN drops a leading -- before it looks for a tag or a setting
      if ($words[0] -cmatch '^--.') { $words[0] = $words[0].Substring(2) }
      $first = $words[0]
      if ($words.Count -eq 1 -and $first -cmatch '^<.*>\z') {
        $tag = $first.Substring(1, $first.Length - 2)
        # a closing tag where nothing is open: OpenVPN takes it for the start of a block, and so does this
        if ($tag -cmatch '^/') { $unclear = $true }
        if ($null -ne $block) { $nested = $tag }
        else {
          $block = $tag
          if ($blocks.Count -lt 32 -and $tag -cmatch '^[a-z0-9-]{1,32}\z') { $blocks.Add($tag) }
        }
        continue
      }
      # "setenv opt" applies the setting after it, if OpenVPN knows it
      if ($words.Count -gt 2 -and $first -cmatch '^setenv\z' -and $words[1] -cmatch '^opt\z') {
        $words = @($words[2..($words.Count - 1)])
      }
      $name = $words[0]
      if ($name -cnotmatch '^[a-z0-9-]+\z') { continue }
      if (($name -ceq 'remote' -and $words.Count -eq 4 -and $words[3] -cmatch '-server\z') -or
          ($block -and $name -ceq 'proto' -and $words.Count -eq 2 -and $words[1] -cmatch '-server\z')) { $waits = $true }
      $kept = $null
      if ($name -ceq 'remote' -or ($name -ceq 'float' -and $block) -or
          ($keepWords -ccontains $name -and -not $block)) {
        $kept = NewList
        $kept.Add($name)
        foreach ($w in @($words | Select-Object -Skip 1 -First 6)) {
          $kept.Add($(if ($w.Length -gt 96) { $w.Substring(0, 96) } else { $w }))
        }
      } elseif ($nameOnly -ccontains $name -and -not $block) {
        $kept = NewList
        $kept.Add($name)
        foreach ($w in @($words | Select-Object -Skip 1 -First 6)) { $kept.Add('') }
      }
      if ($null -eq $kept) { continue }
      if ($name -ceq 'remote') {
        if ($remotes.Count -lt 8) { $remotes.Add($kept.ToArray()) }
        continue
      }
      if ($name -ceq 'local') {       # OpenVPN 2.7 waits at each of them
        if ($locals.Count -ge 8) { $locals.RemoveAt(0) }
        $locals.Add($kept.ToArray())
        continue
      }
      $key = "$name $($kept.Count)"
      if ($settings.Contains($key)) { $settings.Remove($key) }
      $settings.Add($key, $kept.ToArray())
    }
  }
  if ($null -ne $block) { $unclear = $true }      # never closed: OpenVPN refuses such a file
  $lines = NewList
  foreach ($v in $settings.Values) { $lines.Add($v) }
  foreach ($v in $locals) { $lines.Add($v) }
  foreach ($v in $remotes) { $lines.Add($v) }
  return [ordered]@{ lines = AsArray $lines; blocks = AsArray $blocks; unclear = $unclear; waits = $waits }
}

function Read-OvpnFile([string]$path, [int]$maxBytes, [string]$top) {
  # The file's text, one character per byte as OpenVPN counts them, opened so
  # that a program holding it open for writing does not stop the read. The way
  # to it is looked at once more while it is open, before anything is read.
  $stream = New-Object IO.FileStream $path, 'Open', 'Read', 'ReadWrite, Delete'
  try {
    if (-not (Test-NoLinkBetween $top $path)) { throw 'a config folder became a link while it was looked through, so the file was not read' }
    if ($stream.Length -gt $maxBytes) { return $null }
    $bytes = New-Object byte[] ([int]$stream.Length)
    $read = 0
    while ($read -lt $bytes.Length) {
      $n = $stream.Read($bytes, $read, $bytes.Length - $read)
      if ($n -le 0) { break }
      $read += $n
    }
  } finally { $stream.Dispose() }
  $start = 0
  if ($read -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $start = 3 }
  return [Text.Encoding]::GetEncoding(28591).GetString($bytes, $start, $read - $start)
}

function Test-NoLinkBetween([string]$base, [string]$path) {
  # True if no folder from $base down to $path, nor $path itself, is a link.
  # Checked again right before a file is opened and right after, not only when
  # its folder was listed: a folder can be swapped for a link in between.
  $at = $path
  while ($at.Length -ge $base.Length) {
    $attrs = [IO.File]::GetAttributes($at)
    if ($attrs -band [IO.FileAttributes]::ReparsePoint) { return $false }
    if ($at.Length -eq $base.Length) { break }
    $at = [IO.Path]::GetDirectoryName($at)
    if (-not $at) { return $false }
  }
  return $true
}

# Compared as text: nothing outside is touched to find that out.
function Test-Below([string]$path, [string]$above) {
  if (-not $path -or -not $above) { return $false }
  try { $path = [IO.Path]::GetFullPath($path); $above = [IO.Path]::GetFullPath($above) } catch { return $false }
  return $path.StartsWith($above.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Read-OvpnFolder([string]$dir, [string]$kind, $into, [string[]]$extensions = @('.ovpn'),
                         [string]$top = $dir) {
  # Config files two folders deep, as OpenVPN GUI finds them. A link (file
  # or folder) is never followed: this runs elevated, and a link planted in
  # a folder the user can write could point at a file only administrators
  # may read. A file that cannot be read is still listed, as unreadable.
  # $ovpnSkipped says that a folder was passed over, a link or one further
  # down: a config that runs and is not in the list may lie there.
  # $top is the first folder on the way to $dir that the user can swap for a
  # link; everything from there down is checked, not only what is in $dir.
  if (-not $dir) { return }
  $maxFiles = 64
  $maxEntries = 2000
  $maxBytes = 262144
  $base = (New-Object IO.DirectoryInfo $dir).FullName.TrimEnd('\')
  $top = (New-Object IO.DirectoryInfo $top).FullName.TrimEnd('\')
  if ([IO.Directory]::Exists($base) -and -not (Test-NoLinkBetween $top $base)) {
    Note 'openvpnConfigs' "the $kind config folder is reached through a link, so it was not read"
    return
  }
  $pending = New-Object Collections.Queue
  $pending.Enqueue(@($base, 0))
  while ($pending.Count -gt 0) {
    if ($ovpnClock -and $ovpnClock.ElapsedMilliseconds -gt $ovpnMs) {
      Note-LeftOut 'openvpnConfigs' "looking through the OpenVPN config folders took more than $($ovpnMs / 1000) seconds, so not all of them were read"
      return
    }
    $item = $pending.Dequeue()
    $info = New-Object IO.DirectoryInfo ([string]$item[0])
    if (-not $info.Exists -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
    $entries = NewList
    try {
      foreach ($entry in $info.EnumerateFileSystemInfos()) {
        if ($entries.Count -ge $maxEntries) {
          Note-LeftOut 'openvpnConfigs' "more than $maxEntries files in one config folder; the rest were not looked at"
          break
        }
        $entries.Add($entry)
      }
    } catch { Note 'openvpnConfigs' $_.Exception.Message; continue }
    $entries = @($entries | Sort-Object Name)
    foreach ($entry in $entries) {
      $link = $entry.Attributes -band [IO.FileAttributes]::ReparsePoint
      if ($entry -is [IO.DirectoryInfo]) {
        if ($link -or [int]$item[1] -ge 2) { $script:ovpnSkipped = $true }
        else { $pending.Enqueue(@($entry.FullName, ([int]$item[1] + 1))) }
        continue
      }
      if ($extensions -notcontains $entry.Extension) { continue }
      if ($link) { Note 'openvpnConfigs' "a config in the $kind config folder is a link, so it was not read"; continue }
      if ($into.Count -ge $maxFiles) { Note-LeftOut 'openvpnConfigs' "more than $maxFiles config files; the rest were not read"; return }
      $row = [ordered]@{
        folder = $kind; name = $entry.BaseName
        file = $entry.FullName.Substring($base.Length).TrimStart('\'); path = $entry.FullName
        lines = @(); blocks = @(); unclear = $false; waits = $false; tooBig = $false; late = $false; unreadable = $false
      }
      try {
        if (-not (Test-NoLinkBetween $top $entry.FullName)) { continue }
        $text = Read-OvpnFile $entry.FullName $maxBytes $top
        if ($null -eq $text) { $row.tooBig = $true }
        else {
          $parsed = Read-OvpnText $text
          $row.lines = $parsed.lines; $row.blocks = $parsed.blocks; $row.unclear = $parsed.unclear
          $row.waits = $parsed.waits
        }
      } catch {
        $row.unreadable = $true
        $row.late = [bool]($ovpnClock -and $ovpnClock.ElapsedMilliseconds -gt $ovpnMs)
        if ($row.late) { Note-LeftOut 'openvpnConfigs' $_.Exception.Message }
        else { Note 'openvpnConfigs' $_.Exception.Message }
      }
      $into.Add($row)
    }
  }
}

# Any program of the account can put files there. However many and long they
# are, the rest of this check must still be done in time.
$ovpnMs = 15000
$ovpnClock = [Diagnostics.Stopwatch]::StartNew()
$openvpnConfigs = NewList
$openvpnAutoStart = $false
$ovpnSkipped = $false
$ovpnExtensions = @('.ovpn')
try {
  $pfDir = [Environment]::GetFolderPath('ProgramFiles')
  $systemDir = Join-Path $pfDir 'OpenVPN\config'
  $autoDir = Join-Path $pfDir 'OpenVPN\config-auto'
  # Where the installer put them; HKLM is written by administrators only.
  try {
    $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey('SOFTWARE\OpenVPN')
    if ($key) {
      $v = [string]$key.GetValue('config_dir'); if ($v) { $systemDir = $v }
      $v = [string]$key.GetValue('autostart_config_dir'); if ($v) { $autoDir = $v }
      # the extension OpenVPN GUI and the service look for, if not .ovpn
      $v = [string]$key.GetValue('config_ext')
      if ($v -match '^[A-Za-z0-9]{1,8}$') { $ovpnExtensions += ".$v" }
    }
  } catch { }
  # The configs in config-auto are started by this service when Windows
  # starts, before anyone signs in.
  try {
    $svc = Get-Service -Name 'OpenVPNService' -EA Stop
    $openvpnAutoStart = ([string]$svc.StartType) -eq 'Automatic'
  } catch { }
  Read-OvpnFolder $autoDir 'auto' $openvpnConfigs $ovpnExtensions
  Read-OvpnFolder $systemDir 'system' $openvpnConfigs $ovpnExtensions
  $homeDir = [Environment]::GetFolderPath('UserProfile')
  if ($homeDir) {
    Read-OvpnFolder (Join-Path $homeDir 'OpenVPN\config') 'user' $openvpnConfigs $ovpnExtensions (Join-Path $homeDir 'OpenVPN')
  }
  # The account can name any folder there. One outside its own is not read with these rights.
  $roaming = [Environment]::GetFolderPath('ApplicationData')
  if (Test-Below $roaming $homeDir) {
    # Everything on the way there can be a link, so it is checked from the first folder below the account's own.
    $roaming = [IO.Path]::GetFullPath($roaming)
    $own = [IO.Path]::GetFullPath($homeDir).TrimEnd('\')
    $first = Join-Path $own $roaming.Substring($own.Length + 1).Split('\')[0]
    Read-OvpnFolder (Join-Path $roaming 'OpenVPN Connect\profiles') 'connect' $openvpnConfigs @('.ovpn') $first
  } elseif (Test-Path -LiteralPath (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'OpenVPN Connect')) {
    Note 'openvpnConfigs' 'The profiles of OpenVPN Connect are not in the folder of this account.'
  }
} catch { Note 'openvpnConfigs' $_.Exception.Message }

# Which configs are running: OpenVPN names its config on its command line.
# Another account's process (a config-auto tunnel runs as SYSTEM) only shows
# its command line to an elevated collector.
$openvpnProcesses = NewList
try {
  foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='openvpn.exe'" -EA Stop)) {
    $cmd = [string]$p.CommandLine
    $cut = $cmd.Length -gt 2000
    if ($cut) { $cmd = $cmd.Substring(0, 2000) }
    $openvpnProcesses.Add([ordered]@{ pid = [int]$p.ProcessId; path = [string]$p.ExecutablePath; commandLine = $cmd; cut = $cut })
  }
} catch { Note 'openvpnProcesses' $_.Exception.Message }

# Each WireGuard tunnel is a service named after it, there whether or not
# the tunnel is up; its start type says whether it comes up with Windows.
$wireguardTunnels = NewList
try {
  foreach ($s in @(Get-Service -Name 'WireGuardTunnel$*' -EA Stop)) {
    $name = [string]$s.Name
    $wireguardTunnels.Add([ordered]@{
      name = $name.Substring($name.IndexOf('$') + 1)
      status = [string]$s.Status; startType = [string]$s.StartType
    })
  }
} catch { Note 'wireguardTunnels' $_.Exception.Message }

function Invoke-Bounded([string]$exe, [string]$arguments, [int]$ms) {
  # A program's output, or an error if it does not finish in time: a tunnel
  # that does not answer must cost seconds, not the pass.
  $psi = New-Object Diagnostics.ProcessStartInfo $exe, $arguments
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $proc = [Diagnostics.Process]::Start($psi)
  $out = $proc.StandardOutput.ReadToEndAsync()
  $null = $proc.StandardError.ReadToEndAsync()
  if (-not $proc.WaitForExit($ms)) {
    try { $proc.Kill() } catch { }
    throw "$(Split-Path $exe -Leaf) did not answer within $([int]($ms / 1000)) s"
  }
  if ($proc.ExitCode -ne 0) { throw "$(Split-Path $exe -Leaf) exited with $($proc.ExitCode)" }
  return $out.Result
}

# What the running tunnels look like from inside: their listening port and
# their peers. "wg show <field>" prints one field per line and never the
# private keys ("wg show" alone and "dump" would). Only the copy in Program
# Files is run, and only elevated, which is what wg.exe needs anyway.
$wgShow = [ordered]@{}
$wgExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WireGuard\wg.exe'
if (@($wireguardTunnels | Where-Object { $_.status -eq 'Running' }).Count -gt 0) {
  if (-not $elevated) {
    Note 'wgShow' 'reading WireGuard tunnels needs an elevated collector'
  } elseif (-not (Test-Path -LiteralPath $wgExe -PathType Leaf)) {
    Note 'wgShow' 'wg.exe is not in the WireGuard folder in Program Files'
  } else {
    foreach ($field in 'listen-port', 'endpoints', 'allowed-ips', 'latest-handshakes', 'persistent-keepalive') {
      try {
        $text = Invoke-Bounded $wgExe "show all $field" 5000
        # Each line is tab-separated; it is sent as its parts, because the
        # Python side drops control characters such as tabs.
        $rows = NewList
        foreach ($line in @(($text -split "`r?`n") | Where-Object { $_ } | Select-Object -First 512)) {
          $rows.Add(@($line -split "`t"))
        }
        $wgShow[$field] = AsArray $rows
      } catch { Note 'wgShow' $_.Exception.Message; break }
    }
  }
}

# -------------------------------------------------------------- ZeroTier API
# The service keeps its API token under ProgramData (admin-only). The ZeroTier
# desktop UI keeps a copy the signed-in user can read, so an unelevated run falls
# back to that and the mesh view survives it. An elevated one never reads that copy.
#
# Without ZeroTier any account can make a folder of that name there. So the service
# is asked for first, and without it no file is opened.
#
# The token gives control of ZeroTier, whose service runs as SYSTEM. While that
# service is stopped any account on this PC can listen on its port, so the
# token is sent only if the port is held by the service itself.
# What ZeroTier says of one network. An older ZeroTier leaves some of it out: then it is null here, not "none".
function Get-ZtNetworkRow($n) {
  $dns = $n.dns
  $servers = $null
  if ($null -ne $dns) { $servers = AsArray $dns.servers }
  return [ordered]@{
    nwid = $n.id; name = $n.name; status = $n.status; type = $n.type
    assignedAddresses = AsArray $n.assignedAddresses
    routes = AsArray ($n.routes | ForEach-Object { $_.target })
    paths = AsArray ($n.routes | ForEach-Object { if ($_.via) { "$($_.target) via $($_.via)" } else { [string]$_.target } })
    dnsServers = $servers; dnsDomain = $dns.domain
    allowDefault = $n.allowDefault; allowGlobal = $n.allowGlobal; bridge = $n.bridge
    allowManaged = $n.allowManaged; allowDNS = $n.allowDNS
  }
}

function Test-ZeroTierListens([int]$port) {
  $service = Get-CimInstance Win32_Service -Filter "Name='ZeroTierOneService'" -EA Stop
  if (-not $service -or [int]$service.ProcessId -le 0) { return $false }
  $all = Get-NetTCPConnection -State Listen -LocalPort $port -EA Stop
  # Windows hands a connection to the listener with the closest address
  foreach ($address in '127.0.0.1', '0.0.0.0', '::') {
    $here = @($all | Where-Object { [string]$_.LocalAddress -eq $address })
    if ($here.Count -eq 0) { continue }
    return (@($here | Where-Object { [int]$_.OwningProcess -ne [int]$service.ProcessId }).Count -eq 0)
  }
  return $false
}

# A token or a port is a few characters; a longer file is not one, and is not read.
function Read-ZtFile([string]$path) {
  if ((Get-Item -LiteralPath $path -Force -EA Stop).Length -gt 4096) { throw "$path is too long" }
  return (Get-Content -LiteralPath $path -Raw -EA Stop).Trim()
}

$zt = [ordered]@{
  ok = $false; installed = $true; address = $null; version = $null; online = $null
  networks = @(); peers = @(); peerCount = 0; directPeers = 0
}
try {
  if ([string](Get-Service ZeroTierOneService -EA Stop).Status -ne 'Running') { throw 'the ZeroTier service does not run' }
  # asked of Windows: a variable could name a folder with another port and token
  $ztDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ZeroTier\One'
  $token = $null
  $tokenFiles = @(Join-Path $ztDir 'authtoken.secret')
  if (-not $elevated) {
    $tokenFiles += Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ZeroTier\authtoken.secret'
  }
  foreach ($tokenFile in $tokenFiles) {
    try {
      $token = Read-ZtFile $tokenFile
      if ($token) { break }
    } catch { }
  }
  if (-not $token) { throw 'no readable ZeroTier API token' }
  $port  = 9993
  try { $port = [int](Read-ZtFile (Join-Path $ztDir 'zerotier-one.port')) } catch { }
  if (-not (Test-ZeroTierListens $port)) { throw "port $port is not held by the ZeroTier service, so nothing was sent to it" }
  $hdr  = @{ 'X-ZT1-Auth' = $token }
  $base = "http://127.0.0.1:$port"
  $status = Invoke-RestMethod -Uri "$base/status" -Headers $hdr -MaximumRedirection 0 -TimeoutSec 5 -EA Stop
  $zt.ok      = $true
  $zt.address = $status.address
  $zt.version = $status.version
  $zt.online  = [bool]$status.online

  $nets = NewList
  foreach ($n in AsArray (Invoke-RestMethod -Uri "$base/network" -Headers $hdr -MaximumRedirection 0 -TimeoutSec 5 -EA Stop)) {
    $nets.Add((Get-ZtNetworkRow $n))
  }
  $zt.networks = AsArray $nets

  $peers = NewList
  foreach ($p in AsArray (Invoke-RestMethod -Uri "$base/peer" -Headers $hdr -MaximumRedirection 0 -TimeoutSec 5 -EA Stop)) {
    $active = @($p.paths | Where-Object { $_.active })
    $pathAddr = $null
    if ($active.Count -gt 0) { $pathAddr = $active[0].address }
    $peers.Add([ordered]@{
      address = $p.address; role = $p.role; version = $p.version; latency = $p.latency
      pathActive = [bool]($active.Count -gt 0); pathAddress = $pathAddr
    })
  }
  $zt.peers = AsArray $peers
  $zt.peerCount   = @($peers | Where-Object { $_.role -ne 'PLANET' }).Count
  $zt.directPeers = @($peers | Where-Object { $_.pathActive -and $_.role -ne 'PLANET' }).Count
} catch {
  $ztErr = [string]$_.Exception.Message
  $ztState = $null; $notHere = $false; $why = 'Windows gave no state'
  try { $ztState = [string](Get-Service ZeroTierOneService -EA Stop).Status }
  catch { $notHere = $_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*'; $why = $_.Exception.Message }
  # ZeroTier is one of the things watched, not something this PC must have
  if ($notHere) { $zt.installed = $false }
  elseif (-not $ztState) { Note 'zt' "whether ZeroTier is on this PC could not be read: $why" }
  elseif ($ztState -eq 'Stopped') { $zt.stopped = $true }
  elseif ($ztState -ne 'Running') { Note 'zt' "the ZeroTier service is $ztState, so there is no ZeroTier network to watch" }
  else { Note 'zt' ('the ZeroTier API did not answer: ' + $ztErr) }
}

# ------------------------------------------------------------------- sockets
# Windows gives some paths in their short form (C:\PROGRA~1\...). A rule and
# the program it is for are compared by path, so both are asked for in full.
# Only on this PC's own drives: a network path is never opened from here.
$ownDrive = @{}
function LongPath([string]$path) {
  if ($path -notmatch '^[A-Za-z]:\\.*~\d') { return $path }
  $drive = $path.Substring(0, 1).ToUpperInvariant()
  try {
    if (-not $ownDrive.ContainsKey($drive)) {
      $ownDrive[$drive] = (New-Object IO.DriveInfo $drive).DriveType -eq [IO.DriveType]::Fixed
    }
    if ($ownDrive[$drive]) { return [IO.Path]::GetFullPath($path) }
  } catch { }
  return $path
}

$procNames = @{}
try {
  foreach ($p in Get-Process -EA Stop) { $procNames[[int]$p.Id] = $p.ProcessName }
} catch { Note 'processes' $_.Exception.Message }

# The program file behind a listening port. A firewall rule made by the "Allow
# access" prompt admits a program, not a port, so whether a listener is
# reachable depends on which program owns it. Asked only for listeners; a
# protected process, or any other user's process when not elevated, gives none.
$procPaths = @{}
function ProcPath([int]$procId) {
  if ($procId -eq 4) { return 'System' }
  if ($procId -le 0) { return $null }
  if ($procPaths.ContainsKey($procId)) { return $procPaths[$procId] }
  $found = $null
  try { $found = LongPath ([Diagnostics.Process]::GetProcessById($procId).MainModule.FileName) } catch { }
  $procPaths[$procId] = $found
  return $found
}

# A desktop holds a few hundred connections. Past this many, listing each one
# costs more time than a pass has, which would make a flood of connections the
# way to blind the sentinel. Listeners are always listed; other rows stop at
# the limit and are counted per remote address instead.
$TcpRowLimit = 5000
$tcp = NewList
$tcpTotal = 0
$tcpFlood = $false
$tcpRemoteCounts = NewList
try {
  $conns = @(Get-NetTCPConnection -EA Stop)
  $tcpTotal = $conns.Count
  $tcpFlood = $tcpTotal -gt $TcpRowLimit
  if ($tcpFlood) {
    # Not everything fits: first what is open with another machine, so that
    # thousands of closed or local ones cannot push one of those out.
    $open = NewList
    $rest = NewList
    foreach ($c in $conns) {
      if ([string]$c.State -in 'Established', 'CloseWait', 'FinWait1', 'FinWait2' -and
          [string]$c.RemoteAddress -notmatch '^(127\.|::1$|::ffff:127\.)') { $open.Add($c) } else { $rest.Add($c) }
    }
    $conns = $open.ToArray() + $rest.ToArray()
  }
  $perRemote = @{}
  $listed = 0
  foreach ($c in $conns) {
    $state  = [string]$c.State
    $local  = ([string]$c.LocalAddress  -split '%')[0]
    $remote = ([string]$c.RemoteAddress -split '%')[0]
    $isListener = $state -eq 'Listen'
    if (-not $isListener) {
      if ($tcpFlood) { $perRemote[$remote] = 1 + [int]$perRemote[$remote] }
      if ($listed -ge $TcpRowLimit) { continue }
      $listed++
    }
    $onZt = $false
    $nwid = $null
    if ($nwidByIp.ContainsKey($local)) { $onZt = $true; $nwid = $nwidByIp[$local] }
    elseif ($nwidByIp.ContainsKey($remote)) { $onZt = $true; $nwid = $nwidByIp[$remote] }
    $owner = [int]$c.OwningProcess
    $row = [ordered]@{
      local = $local; lport = [int]$c.LocalPort
      remote = $remote; rport = [int]$c.RemotePort
      state = $state; pid = $owner
      proc = $procNames[$owner]; onZt = $onZt; ztNwid = $nwid
    }
    if ($isListener) { $row['path'] = ProcPath $owner }
    $tcp.Add($row)
  }
  if ($tcpFlood) {
    foreach ($e in @($perRemote.GetEnumerator() | Sort-Object -Property Value -Descending |
        Select-Object -First 20)) {
      $tcpRemoteCounts.Add([ordered]@{ remote = [string]$e.Key; count = [int]$e.Value })
    }
  }
} catch { Note 'tcp' $_.Exception.Message }

$udp = NewList
try {
  foreach ($u in @(Get-NetUDPEndpoint -EA Stop)) {
    $owner = [int]$u.OwningProcess
    $udp.Add([ordered]@{
      local = ($u.LocalAddress -split '%')[0]; lport = [int]$u.LocalPort
      pid = $owner; proc = $procNames[$owner]
    })
  }
} catch { Note 'udp' $_.Exception.Message }

# ------------------------------------------------------- Security event log
# 4625/4624 need elevation; say so plainly rather than implying "nothing found".
$failedLogons = NewList
$netLogons = NewList
$logonEventsCapped = [ordered]@{ failed = $false; succeeded = $false; cap = [int]$MaxEvents }
$since = (Get-Date).AddMinutes(-[Math]::Abs($LogonLookbackMinutes))
$lookbackMs = [int64][Math]::Abs($LogonLookbackMinutes) * 60000

# Failures and successes are read separately, each with its own budget. One
# combined query returns the newest N events of either kind, and a normal PC
# logs service and local sign-ins constantly - so the failures a brute force
# leaves behind get crowded out of the window exactly when they matter.
function Test-NoEvents($problem) {
  # "Nothing found" is an error to Get-WinEvent. Its words are in the language
  # of this Windows, its id is not.
  return [string]$problem.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'
}

function Read-SecurityEvents([string]$xpath) {
  try {
    return @(Get-WinEvent -LogName 'Security' -FilterXPath $xpath -MaxEvents $MaxEvents -EA Stop)
  } catch {
    if (Test-NoEvents $_) { return @() }
    throw
  }
}

function Get-FailedLogonXPath([int64]$ms) {
  return "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
}

# Which successful sign-ins are worth reading. Everything is decided inside the
# query, because the budget applies to what the query returns: filtering
# afterwards let SYSTEM's own sign-ins use up the budget.
#   - never SYSTEM (S-1-5-18), and ANONYMOUS LOGON (S-1-5-7) by itself below;
#   - network (3), remote desktop (10) and unlock (7) sign-ins that name a
#     source address, and the last two also as Windows records them when it
#     checked the password against its own copy (12 and 13);
#   - every cleartext network sign-in (8): a password given to an SSH or web
#     server on this PC, which often records no address at all;
#   - network sign-ins without an address that no program on this PC asked for
#     (the subject is the null SID), which is how a remote sign-in looks when
#     Windows did not keep where it came from.
# Remote desktop has a query, and so a budget, of its own: network sign-ins can
# come by the hundred within seconds, and must not push one of those out.
# So have those with a key at Windows' SSH server: it asks for the sign-in itself,
# as SYSTEM and without a password (3 or 4), and no address is recorded. Scheduled
# tasks look the same but for the program, so svchost is left out in the query,
# and the few others after it: how the path is written there is not certain.
# So have sessions without an account (ANONYMOUS LOGON), which need no password.
# They matter when they come from outside the home network; the detector knows
# which address is where.
function Get-LogonXPath([int64]$ms, [string]$which) {
  return "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]]" +
    " and EventData[Data[@Name='TargetUserSid']!='S-1-5-18' and Data[@Name='TargetUserSid']!='S-1-5-7'" +
    " and ($which)]]"
}

function Get-DesktopLogonXPath([int64]$ms) {
  return Get-LogonXPath $ms ("(Data[@Name='LogonType']='10' or Data[@Name='LogonType']='12'" +
    " or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='13')" +
    " and Data[@Name='IpAddress']!='-'")
}

function Get-NetworkLogonXPath([int64]$ms) {
  return Get-LogonXPath $ms ("Data[@Name='LogonType']='8' or (Data[@Name='LogonType']='3'" +
    " and (Data[@Name='IpAddress']!='-' or Data[@Name='SubjectUserSid']='S-1-0-0'))")
}

function Get-NamelessLogonXPath([int64]$ms) {
  return "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]]" +
    " and EventData[Data[@Name='TargetUserSid']='S-1-5-7' and Data[@Name='LogonType']='3'" +
    " and Data[@Name='IpAddress']!='-' and Data[@Name='IpAddress']!='127.0.0.1'" +
    " and Data[@Name='IpAddress']!='::1']]"
}

function Get-KeyLogonXPath([int64]$ms, [string]$svchost) {
  return Get-LogonXPath $ms ("(Data[@Name='LogonType']='3' or Data[@Name='LogonType']='4')" +
    " and Data[@Name='SubjectUserSid']='S-1-5-18' and Data[@Name='IpAddress']='-'" +
    " and Data[@Name='ProcessName']!='$svchost'")
}

function LeafName([string]$path) {
  if (-not $path -or $path -eq '-') { return '' }
  try { return [IO.Path]::GetFileName($path) } catch { return '' }
}

# Windows' own sign-in screens, the lock screen and UAC all live in the Windows
# folder. A caller recorded anywhere else is a program that asked Windows to
# check a password - a browser checking for a blank one, for instance - not a
# person at the sign-in screen.
$windowsDir = [Environment]::GetFolderPath('Windows').TrimEnd('\')
function Test-OutsideWindows([string]$path) {
  if (-not $path -or $path -eq '-' -or -not $windowsDir) { return $false }
  return -not $path.StartsWith($windowsDir + '\', [StringComparison]::OrdinalIgnoreCase)
}

try {
  # Field positions are fixed by the 4624/4625 event templates. The record id
  # lets the detector tell a new event from one it has already alerted on.
  $found = @(Read-SecurityEvents (Get-FailedLogonXPath $lookbackMs))
  $logonEventsCapped.failed = [bool]($found.Count -ge $MaxEvents)
  foreach ($r in $found) {
    $x = $r.Properties
    $failedLogons.Add([ordered]@{
      id = [int64]$r.RecordId
      time = $r.TimeCreated.ToString('o'); user = [string]$x[5].Value
      srcIp = [string]$x[19].Value; srcPort = [string]$x[20].Value
      workstation = [string]$x[13].Value; logonType = [string]$x[10].Value
      # asked for by a program on this PC (a subject other than the null SID)
      localCaller = [bool]([string]$x[0].Value -ne 'S-1-0-0')
      process = LeafName ([string]$x[18].Value)
      callerOutsideWindows = [bool](Test-OutsideWindows ([string]$x[18].Value))
      logonProcess = ([string]$x[11].Value).Trim()
    })
  }
  $nameless = Get-NamelessLogonXPath $lookbackMs
  $keyed = Get-KeyLogonXPath $lookbackMs "$windowsDir\System32\svchost.exe"
  foreach ($xpath in (Get-DesktopLogonXPath $lookbackMs), (Get-NetworkLogonXPath $lookbackMs), $keyed, $nameless) {
    $found = @(Read-SecurityEvents $xpath)
    # a chatty device at home opens hundreds without an account in a day: no news
    if ($found.Count -ge $MaxEvents -and $xpath -ne $nameless -and $xpath -ne $keyed) { $logonEventsCapped.succeeded = $true }
    foreach ($r in $found) {
      $x = $r.Properties
      if ($xpath -eq $keyed -and (LeafName ([string]$x[17].Value)) -notmatch '^sshd(-session|-auth)?\.exe$') { continue }
      $netLogons.Add([ordered]@{
        id = [int64]$r.RecordId
        time = $r.TimeCreated.ToString('o'); user = [string]$x[5].Value
        srcIp = [string]$x[18].Value; srcPort = [string]$x[19].Value
        workstation = [string]$x[11].Value; logonType = [string]$x[8].Value
        remoteCaller = [bool]([string]$x[0].Value -eq 'S-1-0-0')
        # by its number, because the name ANONYMOUS LOGON is translated
        nameless = [bool]([string]$x[4].Value -eq 'S-1-5-7')
        process = LeafName ([string]$x[17].Value)
        logonProcess = ([string]$x[9].Value).Trim()
      })
    }
  }
} catch {
  if ($elevated) { Note 'securityLog' $_.Exception.Message }
  else { Note 'securityLog' 'the Security event log needs an elevated collector' }
}

# ----------------------------------------------------------------- RDP log
# The third field is the address a session came from, or a word (LOCAL) for one
# at this PC's own screen. The Security log can write the same for both, so the
# detector needs this one to tell them apart.
$rdpEvents = NewList
try {
  $map = @{ 21 = 'logon'; 22 = 'shell-start'; 23 = 'logoff'; 24 = 'disconnect'; 25 = 'reconnect' }
  foreach ($r in @(Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
        Id = 21, 22, 23, 24, 25; StartTime = $since
      } -MaxEvents 100 -EA Stop)) {
    $kind = [string]$r.Id
    if ($map.ContainsKey([int]$r.Id)) { $kind = $map[[int]$r.Id] }
    $x = $r.Properties
    $rdpEvents.Add([ordered]@{
      id = [int64]$r.RecordId
      time = $r.TimeCreated.ToString('o'); kind = $kind
      user = $(if ($x.Count -gt 0) { [string]$x[0].Value } else { '' })
      address = $(if ($x.Count -gt 2) { [string]$x[2].Value } else { '' })
      msg  = ($r.Message -replace '\s+', ' ').Trim()
    })
  }
} catch {
  if (-not (Test-NoEvents $_)) { Note 'rdpLog' $_.Exception.Message }
}

# -------------------------------------------------------------------- SMB
$smbSessions = NewList
$smbOpenFiles = NewList
$smbShares = NewList
try {
  foreach ($s in @(Get-SmbSession -EA Stop)) {
    # an IPv6 client is written as [address]
    $ip = ([string]$s.ClientComputerName -split '%')[0].Trim('[', ']')
    $smbSessions.Add([ordered]@{
      clientIp = $ip; clientUser = [string]$s.ClientUserName
      numOpens = [int]$s.NumOpens; secondsIdle = [int]$s.SecondsIdle
      sessionId = [string]$s.SessionId; onZt = [bool]$nwidByIp.ContainsKey($ip)
    })
  }
} catch {
  if ($elevated) { Note 'smbSessions' $_.Exception.Message }
  else { Note 'smbSessions' 'file-share sessions need an elevated collector' }
}

try {
  foreach ($f in @(Get-SmbOpenFile -EA Stop)) {
    $smbOpenFiles.Add([ordered]@{
      path = [string]$f.Path; clientUser = [string]$f.ClientUserName
      clientIp = ([string]$f.ClientComputerName -split '%')[0].Trim('[', ']')
    })
  }
} catch {
  if ($elevated) { Note 'smbOpenFiles' $_.Exception.Message }
  else { Note 'smbOpenFiles' 'the open-file list needs an elevated collector' }
}

try {
  foreach ($sh in @(Get-SmbShare -EA Stop)) {
    $smbShares.Add([ordered]@{
      name = [string]$sh.Name; path = [string]$sh.Path
      type = [string]$sh.ShareType; special = [bool]$sh.Special
    })
  }
} catch {
  if ($elevated) { Note 'smbShares' $_.Exception.Message }
  else { Note 'smbShares' 'the share list needs an elevated collector' }
}

# --------------------------------------------------------- logon sessions
# quser.exe is NOT shipped on Windows 11 Home, so use CIM. Windows emits one
# row per token, so the same sign-in repeats; sessions_app.py dedupes.
$logonSessions = NewList
$userSessions = @()
$typeNames = @{
  0 = 'System'; 2 = 'Interactive'; 3 = 'Network'; 4 = 'Batch'; 5 = 'Service'
  7 = 'Unlock'; 8 = 'NetworkCleartext'; 9 = 'NewCredentials'
  10 = 'RemoteInteractive (RDP)'; 11 = 'CachedInteractive'
  12 = 'CachedRemoteInteractive (RDP)'; 13 = 'CachedUnlock'
}
try {
  $byId = @{}
  foreach ($s in @(Get-CimInstance Win32_LogonSession -EA Stop)) { $byId[[string]$s.LogonId] = $s }
  foreach ($l in @(Get-CimInstance Win32_LoggedOnUser -EA Stop)) {
    $lid = $null
    if ($l.Dependent.LogonId) { $lid = [string]$l.Dependent.LogonId }
    elseif ("$($l.Dependent)" -match 'LogonId\s*=\s*"?(\d+)"?') { $lid = $matches[1] }
    if (-not $lid -or -not $byId.ContainsKey($lid)) { continue }
    $s = $byId[$lid]
    $t = [int]$s.LogonType
    if ($t -eq 0 -or $t -eq 5) { continue }   # SYSTEM and service tokens are noise
    $tname = "Type $t"
    if ($typeNames.ContainsKey($t)) { $tname = $typeNames[$t] }
    $start = $null
    if ($s.StartTime) { $start = ([datetime]$s.StartTime).ToString('o') }
    $logonSessions.Add([ordered]@{
      account = ('{0}\{1}' -f $l.Antecedent.Domain, $l.Antecedent.Name)
      typeNum = $t; type = $tname; startTime = $start; logonId = $lid
    })
  }
  # Interactive/RDP sign-ins only: the closest stand-in for quser's output.
  $userSessions = AsArray (@($logonSessions |
    Where-Object { $_.typeNum -eq 2 -or $_.typeNum -eq 10 -or $_.typeNum -eq 11 -or $_.typeNum -eq 12 } |
    Group-Object { $_.account } | ForEach-Object {
      $first = @($_.Group | Sort-Object { $_.startTime })[0]
      [ordered]@{ user = $_.Name; type = $first.type; typeNum = $first.typeNum
                  startTime = $first.startTime; logonId = $first.logonId }
    }))
} catch { Note 'logonSessions' $_.Exception.Message }

# ---------------------------------------------------------------- firewall
# What is in force, not what the local settings page says. Group Policy or
# device management can switch a profile off or change its default while the
# local store still reads "on / not configured", so the profile is read from
# the active policy store, and netsh - which also reports what is in force -
# is asked as a second opinion. Where the two disagree the less safe answer
# is reported: saying "on" about a firewall that is off is the worse mistake.
$firewall = NewList
try {
  $netshPolicy = @{}
  $netshState = @{}
  try {
    $cur = $null
    foreach ($line in (& $netshExe advfirewall show allprofiles)) {
      if ($line -match '^(Domain|Private|Public)\s+Profile\s+Settings') { $cur = $matches[1] }
      elseif ($cur -and $line -match '^State\s+(ON|OFF)\s*$') { $netshState[$cur] = $matches[1] }
      elseif ($cur -and $line -match '^Firewall Policy\s+(.+)$') {
        $netshPolicy[$cur] = ($matches[1] -split ',')[0].Trim()
        $cur = $null
      }
    }
  } catch { Note 'netshFirewall' $_.Exception.Message }

  # netsh answers in the language of Windows, and only English is understood
  # above. The registry holds the same without words: what a policy sets counts
  # before what this PC itself has.
  $policies = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall'
  $own = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
  foreach ($name in 'Domain', 'Private', 'Public') {
    if ($netshState.ContainsKey($name) -and $netshPolicy.ContainsKey($name)) { continue }
    try {
      $places = @("$policies\${name}Profile")
      if ($name -ne 'Domain') { $places += "$policies\StandardProfile" }      # from the time of two profiles
      $places += $(if ($name -eq 'Private') { "$own\StandardProfile" } else { "$own\${name}Profile" })
      $state = $null; $inbound = $null
      foreach ($place in $places) {
        if (-not (Test-Path -LiteralPath $place)) { continue }
        $kept = Get-ItemProperty -LiteralPath $place -EA Stop
        if ($null -eq $state) { $state = $kept.EnableFirewall }
        if ($null -eq $inbound) { $inbound = $kept.DefaultInboundAction }
      }
      if ($null -eq $state) { throw "neither netsh nor the registry says whether the firewall is on for $name" }
      if (-not $netshState.ContainsKey($name)) { $netshState[$name] = $(if ($state -eq 0) { 'OFF' } else { 'ON' }) }
      if (-not $netshPolicy.ContainsKey($name)) {        # Windows blocks where nothing is set
        $netshPolicy[$name] = $(if ($null -ne $inbound -and $inbound -eq 0) { 'AllowInbound' } else { 'BlockInbound' })
      }
    } catch { Note 'netshFirewall' $_.Exception.Message }
  }

  $profileRows = @()
  $fromActiveStore = $true
  try { $profileRows = @(Get-NetFirewallProfile -PolicyStore ActiveStore -EA Stop) }
  catch {
    # Get-NetFirewallProfile reports DefaultInboundAction = NotConfigured from
    # the local store when no policy sets it; netsh then has the only answer.
    $fromActiveStore = $false
    $profileRows = @(Get-NetFirewallProfile -EA Stop)
  }
  foreach ($p in $profileRows) {
    $name = [string]$p.Name
    $on = ([string]$p.Enabled -eq 'True')
    if ($netshState.ContainsKey($name) -and $netshState[$name] -eq 'OFF') { $on = $false }
    $inbound = [string]$p.DefaultInboundAction
    $eff = $null
    if ($netshPolicy.ContainsKey($name)) { $eff = $netshPolicy[$name] }
    if ($fromActiveStore) {
      if ($inbound -eq 'Allow') { $eff = 'AllowInbound' }
      elseif (-not $eff -and $inbound -eq 'Block') { $eff = 'BlockInbound' }
    }
    $firewall.Add([ordered]@{
      profile = $name; enabled = [bool]$on
      inbound = $inbound
      effectiveInbound = $eff
      outbound = [string]$p.DefaultOutboundAction
      # False: "block all incoming", even what an Allow rule lets in
      allowRules = ([string]$p.AllowInboundRules -ne 'False')
      # False: a policy has Windows ignore every rule made on this PC itself.
      # Only the settings in force can say so; otherwise it is not known.
      localRules = $(if ($fromActiveStore) { [string]$p.AllowLocalFirewallRules -ne 'False' } else { $null })
      # adapters this profile is switched off for, one by one
      disabledInterfaces = AsArray @($p.DisabledInterfaceAliases | ForEach-Object { [string]$_ } |
        Where-Object { $_ -and $_ -ne 'NotConfigured' })
    })
  }
} catch { Note 'firewall' $_.Exception.Message }

# Who filters the traffic. An antivirus suite can register itself as the
# firewall. Windows Firewall then still reports every profile as "on" and
# lists all its rules, and applies none of them. RuleCategories says which
# jobs a product took over; 2 is the firewall rules (NET_FW_RULE_CATEGORY).
$firewallOwners = NewList
$firewallOwnersRead = $false
try {
  $unread = 0
  foreach ($product in @(New-Object -ComObject HNetCfg.FwProducts -EA Stop)) {
    foreach ($one in $product) {
      if ($null -eq $one) { continue }
      # PowerShell turns a property that fails into $null without an error
      if ($null -eq $one.RuleCategories) { $unread++; continue }
      if (@($one.RuleCategories) -notcontains 2) { continue }
      $firewallOwners.Add([ordered]@{ name = [string]$one.DisplayName; state = 'unknown' })
    }
  }
  if ($unread) { throw "$unread firewall product(s) did not say what they took over" }
  $firewallOwnersRead = $true
} catch { Note 'firewallOwners' $_.Exception.Message }
if ($firewallOwners.Count) {
  # Whether that product is switched on is kept by Windows Security Center
  # (not present on Windows Server). Bits 12-15 of productState: 0 off, 1 on,
  # 2 snoozed, 3 expired.
  $saidBefore = @{}
  try {
    foreach ($row in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -EA Stop)) {
      if ($null -eq $row.productState) { continue }
      $word = switch (([int64]$row.productState -shr 12) -band 15) { 0 { 'off' } 1 { 'on' } 2 { 'snoozed' } 3 { 'expired' } default { 'unknown' } }
      # An old entry can be left behind under the same name. Which one is old
      # is not said, so if they disagree the answer is not known.
      $name = [string]$row.displayName
      if ($saidBefore.ContainsKey($name) -and $saidBefore[$name] -ne $word) { $word = 'unknown' }
      $saidBefore[$name] = $word
      foreach ($owner in $firewallOwners) {
        if ($owner.name -eq $name) { $owner.state = $word }
      }
    }
  } catch { Note 'firewallOwnerState' $_.Exception.Message }
}

# The two services without which Windows Firewall filters nothing.
$firewallServices = [ordered]@{}
foreach ($svc in 'mpssvc', 'BFE') {
  try { $firewallServices[$svc] = [string](Get-Service -Name $svc -EA Stop).Status }
  catch { Note 'firewallServices' $_.Exception.Message }
}

# The profiles in use right now (bits: 1 Domain, 2 Private, 4 Public).
$firewallActiveProfiles = NewList
try {
  $bits = [int](New-Object -ComObject HNetCfg.FwPolicy2 -EA Stop).CurrentProfileTypes
  if ($bits -band 1) { $firewallActiveProfiles.Add('Domain') }
  if ($bits -band 2) { $firewallActiveProfiles.Add('Private') }
  if ($bits -band 4) { $firewallActiveProfiles.Add('Public') }
} catch { Note 'firewallActiveProfiles' $_.Exception.Message }

# The addresses this PC cannot do without: its routers, DNS and DHCP servers.
# A temporary block must never land on one, so "not read" is said, not guessed.
$lifelines = NewList
$routers = NewList
$lifelinesRead = $false
try {
  # A VPN that takes all traffic often does it with two routes of half the internet each
  $everything = '0.0.0.0/0', '::/0', '0.0.0.0/1', '128.0.0.0/1', '::/1', '8000::/1'
  foreach ($r in @(Get-NetRoute -EA Stop | Where-Object { $_.DestinationPrefix -in $everything })) {
    if ($r.NextHop -and $r.NextHop -notin '0.0.0.0', '::') {
      $lifelines.Add([string]$r.NextHop); $routers.Add([string]$r.NextHop)
    }
  }
  foreach ($d in @(Get-DnsClientServerAddress -EA Stop)) {
    foreach ($a in @($d.ServerAddresses)) { if ($a) { $lifelines.Add([string]$a) } }
  }
  foreach ($c in @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' -EA Stop)) {
    if ($c.DHCPServer) { $lifelines.Add([string]$c.DHCPServer) }
  }
  $lifelinesRead = $true
} catch { Note 'lifelines' $_.Exception.Message }

# Enabled inbound Allow rules, sorted by how they admit traffic, so that the
# detector can match each listener against every rule that could let a peer
# reach it:
#   firewallAllowPorts     a port or a range of ports (lo..hi), for one program
#                          or for any; a rule with no program and no port at all
#                          is the range 0..65535
#   firewallAllowPrograms  a program, on whatever port it listens (what the
#                          "Allow access" prompt and most installers create)
#   firewallAllowOther     ports named by a keyword Windows resolves at run
#                          time (RPC, IPHTTPS, ...)
#   firewallOwnedProfiles  profiles with a rule confined to one Store app or
#                          user by its Owner or Package. Those look wide open
#                          (Program=Any, LocalPort=Any) and are not.
# Of a rule with an owner, forApp says whether it is for one app of the Store.
# Without one it is for the programs of an account, whichever those are.
#   firewallUnclassified   rules whose detail could not be read. While any
#                          exist nothing on their profile is called "blocked".
# Rules come from the active policy store, so that rules pushed by Group Policy
# or device management count as well as the local ones.
$firewallAllowPorts = NewList
$firewallAllowPrograms = NewList
$firewallAllowOther = NewList
$firewallUnclassified = NewList
$firewallWideAllows = NewList
$firewallOwnedProfiles = @{}
# The same four for UDP: the port an OpenVPN or WireGuard server waits on.
$firewallUdpAllowPorts = NewList
$firewallUdpAllowPrograms = NewList
$firewallUdpAllowOther = NewList
$firewallUdpOwnedProfiles = @{}
$fwByProtocol = @{
  tcp = @{ ports = $firewallAllowPorts; programs = $firewallAllowPrograms; other = $firewallAllowOther; owned = $firewallOwnedProfiles }
  udp = @{ ports = $firewallUdpAllowPorts; programs = $firewallUdpAllowPrograms; other = $firewallUdpAllowOther; owned = $firewallUdpOwnedProfiles }
}
$firewallRulesTotal = 0
$firewallRulesScanned = $false
$skipRuleScan = $false
if ($IncludeFirewallRules) {
  try {
    $activeStore = $true
    $allInbound = @()
    try {
      $allInbound = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow -EA Stop)
    } catch {
      $activeStore = $false
      Note 'firewallPolicyStore' $_.Exception.Message
      $allInbound = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -EA Stop)
    }
    $firewallRulesTotal = $allInbound.Count

    # One call per kind of filter. The per-rule pipe over ~300 rules takes
    # minutes and would blow run_collector's timeout.
    $portFilters = @{}
    $appFilters = @{}
    $addrFilters = @{}
    $serviceFilters = @{}
    $ambiguous = @{}
    function LoadFilters($rows, $into) {
      foreach ($f in $rows) {
        $key = [string]$f.InstanceID
        # the same id in two policy sources: no telling which filter is whose
        if ($into.ContainsKey($key)) { $ambiguous[$key] = $true }
        $into[$key] = $f
      }
    }
    try {
      if ($activeStore) { LoadFilters @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore -EA Stop) $portFilters }
      else { LoadFilters @(Get-NetFirewallPortFilter -All -EA Stop) $portFilters }
    } catch {
      # -All needs elevation. The per-rule pipe does work unelevated, but over
      # ~300 rules it costs 60-110s - and unelevated the verdict stays
      # "unconfirmed" regardless, which is what the detector already reports.
      # So skip it rather than stall the poll.
      Note 'firewallPortFilters' $(if ($elevated) { $_.Exception.Message }
                                   else { 'firewall rule detail needs an elevated collector' })
      $skipRuleScan = $true
    }
    if ($skipRuleScan) {
      # The port filters could not be read, so every rule would look as if it
      # named no port. Reporting that would be a false statement about the
      # firewall; say the audit could not run instead.
      Note 'firewallWideAllows' $(if ($elevated) { 'the inbound allow rules could not be audited' }
                                  else { 'auditing inbound allow rules needs an elevated collector' })
    } else {
      try {
        if ($activeStore) { LoadFilters @(Get-NetFirewallApplicationFilter -All -PolicyStore ActiveStore -EA Stop) $appFilters }
        else { LoadFilters @(Get-NetFirewallApplicationFilter -All -EA Stop) $appFilters }
      } catch { Note 'firewallAppFilters' $_.Exception.Message }
      # RemoteAddress scopes a rule to specific peers. A rule admitting one
      # host is not the same exposure as one admitting anybody, and ranking
      # them alike puts the harmless rule at the top of the list.
      $addrRead = $true
      try {
        if ($activeStore) { LoadFilters @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore -EA Stop) $addrFilters }
        else { LoadFilters @(Get-NetFirewallAddressFilter -All -EA Stop) $addrFilters }
      } catch { $addrRead = $false; Note 'firewallAddressFilters' $_.Exception.Message }
      # A rule can be for one Windows service: nothing else is let in by it.
      try {
        if ($activeStore) { LoadFilters @(Get-NetFirewallServiceFilter -All -PolicyStore ActiveStore -EA Stop) $serviceFilters }
        else { LoadFilters @(Get-NetFirewallServiceFilter -All -EA Stop) $serviceFilters }
      } catch { Note 'firewallServiceFilters' $_.Exception.Message }

      if (-not $activeStore) {
        $firewallUnclassified.Add([ordered]@{
          rule = 'rules set by Group Policy or device management (not readable)'
          profiles = @('Any') })
      }

      foreach ($r in $allInbound) {
        $rid = [string]$r.InstanceID
        $profiles = @([string]$r.Profile -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not $profiles) { $profiles = @('Any') }
        $pf = $portFilters[$rid]
        $af = $appFilters[$rid]
        if (-not $pf -or -not $af -or $ambiguous.ContainsKey($rid)) {
          $firewallUnclassified.Add([ordered]@{ rule = [string]$r.DisplayName; profiles = AsArray $profiles })
          continue
        }
        $proto = [string]$pf.Protocol
        $program = [string]$af.Program
        if ($program -eq 'Any') { $program = '' }
        elseif ($program) { $program = LongPath ([Environment]::ExpandEnvironmentVariables($program)) }
        $package = [string]$af.Package
        $owned = [bool]$r.Owner -or [bool]$package
        # Windows names the app by its container or by its family. $null: this Windows does not have the second.
        $forApp = $null
        if ($package) { $forApp = $true }
        elseif ($r.PSObject.Properties['PackageFamilyName']) { $forApp = [bool]$r.PackageFamilyName }
        # its name, 'Any', or $null where Windows did not say
        $service = $null
        if ($serviceFilters.ContainsKey($rid)) { $service = [string]$serviceFilters[$rid].Service }
        $specs = @($pf.LocalPort | ForEach-Object { [string]$_ } |
          ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $anyPort = ($specs.Count -eq 0) -or ($specs -contains 'Any') -or @($specs -match '^[01]-65535$').Count
        $remote = @()
        if ($addrFilters.ContainsKey($rid)) {
          $remote = @($addrFilters[$rid].RemoteAddress | Where-Object { $_ } | ForEach-Object { [string]$_ })
        } elseif (-not $addrRead) {
          # unknown scope is reported as no scope: open, never "only from"
          $remote = @('Any')
        }

        # A rule that names neither a program nor a port permits unsolicited
        # inbound traffic outright, whatever the protocol. Those on Public
        # (the ZeroTier profile) are the only path in that does not require
        # this PC to open the connection first.
        if (-not $program -and $anyPort) {
          $prof = [string]$r.Profile
          if ($prof -match 'Public' -or $prof -eq 'Any') {
            $firewallWideAllows.Add([ordered]@{
              rule = [string]$r.DisplayName; name = [string]$r.Name
              profiles = AsArray $profiles
              protocol = $(if ($proto) { $proto } else { 'Any' })
              owner = [string]$r.Owner
              package = $package
              forApp = $forApp
              service = $service
              remoteAddresses = AsArray $remote
            })
          }
        }

        # The rest is about listeners: TCP ones, and the UDP port a VPN
        # server waits on. A rule for any protocol counts for both.
        $protocols = @()
        if ($proto -eq 'TCP' -or $proto -eq 'Any' -or $proto -eq '6') { $protocols += 'tcp' }
        if ($proto -eq 'UDP' -or $proto -eq 'Any' -or $proto -eq '17') { $protocols += 'udp' }
        foreach ($protocol in $protocols) {
          $fw = $fwByProtocol[$protocol]
          if ($anyPort) {
            if ($program) {
              $fw.programs.Add([ordered]@{
                program = $program; profiles = AsArray $profiles; rule = [string]$r.DisplayName; name = [string]$r.Name
                protocol = $proto; service = $service; remoteAddresses = AsArray $remote
              })
              continue
            }
            if ($owned) { foreach ($p in $profiles) { $fw.owned[$p] = $true } }
            if (-not $owned -or $forApp -eq $false) {
              $fw.ports.Add([ordered]@{
                lo = 0; hi = 65535; profiles = AsArray $profiles; rule = [string]$r.DisplayName; name = [string]$r.Name
                program = ''; owned = $owned; forApp = $forApp; service = $service; remoteAddresses = AsArray $remote
              })
            }
            continue
          }
          foreach ($spec in $specs) {
            $lo = $null; $hi = $null
            if ($spec -match '^([0-9]{1,5})-([0-9]{1,5})$') { $lo = [int]$matches[1]; $hi = [int]$matches[2] }
            elseif ($spec -match '^[0-9]{1,5}$') { $lo = [int]$spec; $hi = $lo }
            # netsh and the registry write it with a dash, the cmdlets without
            elseif ($spec -in 'RPC-EPMap', 'RPCEPMap') { $lo = 135; $hi = 135 }
            if ($null -ne $lo) {
              $row = [ordered]@{
                lo = $lo; hi = $hi; profiles = AsArray $profiles; rule = [string]$r.DisplayName; name = [string]$r.Name
                program = $program; owned = [bool]$owned; forApp = $forApp; service = $service
                remoteAddresses = AsArray $remote
              }
              if ($lo -eq $hi) { $row['port'] = $lo }
              $fw.ports.Add($row)
            } else {
              $fw.other.Add([ordered]@{
                keyword = $spec; program = $program; profiles = AsArray $profiles; service = $service
                rule = [string]$r.DisplayName; name = [string]$r.Name; owned = [bool]$owned; forApp = $forApp
                remoteAddresses = AsArray $remote
              })
            }
          }
        }
      }
    }
    $firewallRulesScanned = -not $skipRuleScan
  } catch { Note 'firewallRules' $_.Exception.Message }
}

# ------------------------------------------------- posture (audit pass only)
# Things that change when software is installed, not minute to minute. They
# ride on the audit pass and core.py carries them forward in between.
$portProxies = NewList
$auditPolicy = $null
$dynamicPortStart = $null
if ($IncludeFirewallRules) {
  # A port forwarder (netsh interface portproxy) hands whatever reaches a local
  # port to another address: a local service exposed inward, or a way through
  # this PC to somewhere else.
  try {
    foreach ($line in @(& $netshExe interface portproxy show all)) {
      if ([string]$line -match '^\s*(\S+)\s+([0-9]{1,5})\s+(\S+)\s+([0-9]{1,5})\s*$') {
        $portProxies.Add([ordered]@{
          listen = $matches[1]; lport = [int]$matches[2]
          connect = $matches[3]; cport = [int]$matches[4]
        })
      }
    }
  } catch { Note 'portProxies' $_.Exception.Message }

  # Where Windows starts handing out temporary local ports. A connection whose
  # local port is below this was not opened by this PC.
  try {
    $setting = @(Get-NetTCPSetting -EA Stop | Where-Object { $_.DynamicPortRangeStartPort } |
      Select-Object -First 1)
    if ($setting.Count -gt 0) { $dynamicPortStart = [int]$setting[0].DynamicPortRangeStartPort }
  } catch { Note 'dynamicPorts' $_.Exception.Message }

  # Is Windows recording sign-ins at all? If not, "no failed sign-ins" means
  # nothing. auditpol needs elevation. The subcategory is asked for by its
  # GUID; the answer's wording is English-only, and anything else is reported
  # as unknown rather than guessed. core.py then asks Windows itself.
  if ($elevated) {
    try {
      $rows = @(& $auditpolExe /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /r |
        Where-Object { [string]$_ -match '0CCE9215-69AE-11D9-BED3-505054503030' })
      if ($rows.Count -gt 0) {
        $setting = ([string]$rows[$rows.Count - 1] -split ',')[4]
        $success = $null; $failure = $null
        if ($setting -eq 'Success and Failure') { $success = $true; $failure = $true }
        elseif ($setting -eq 'Success') { $success = $true; $failure = $false }
        elseif ($setting -eq 'Failure') { $success = $false; $failure = $true }
        elseif ($setting -eq 'No Auditing') { $success = $false; $failure = $false }
        $auditPolicy = [ordered]@{ logonSuccess = $success; logonFailure = $failure }
      }
    } catch { Note 'auditPolicy' $_.Exception.Message }
  }
}

# ------------------------------------------------------------------ output
$console = $null
try { $console = (Get-CimInstance Win32_ComputerSystem -EA Stop).UserName } catch { }

$payload = [ordered]@{
  ok = $true
  ts = (Get-Date).ToString('o')
  host = [Environment]::MachineName    # asked of Windows: any program of the account can set a variable
  elevated = $elevated
  currentUser = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)
  consoleUser = $console
  errors = $errors
  localIps = AsArray $localIps
  localNets = AsArray $localNets
  netKinds = AsArray $netKinds
  zt = $zt
  ztInterfaces = AsArray $ztInterfaces
  ztNeighbors = AsArray $ztNeighbors
  ztCards = AsArray $ztCards
  tcp = AsArray $tcp
  tcpTotal = [int]$tcpTotal
  tcpFlood = [bool]$tcpFlood
  tcpRemoteCounts = AsArray $tcpRemoteCounts
  udp = AsArray $udp
  failedLogons = AsArray $failedLogons
  netLogons = AsArray $netLogons
  logonEventsCapped = $logonEventsCapped
  rdpEvents = AsArray $rdpEvents
  smbSessions = AsArray $smbSessions
  smbOpenFiles = AsArray $smbOpenFiles
  smbShares = AsArray $smbShares
  userSessions = AsArray $userSessions
  logonSessions = AsArray $logonSessions
  firewall = AsArray $firewall
  firewallOwners = AsArray $firewallOwners
  firewallOwnersRead = [bool]$firewallOwnersRead
  firewallServices = $firewallServices
  firewallActiveProfiles = AsArray $firewallActiveProfiles
  lifelines = AsArray @($lifelines | Select-Object -Unique)
  routers = AsArray @($routers | Select-Object -Unique)
  lifelinesRead = [bool]$lifelinesRead
  firewallAllowPorts = AsArray $firewallAllowPorts
  firewallAllowPrograms = AsArray $firewallAllowPrograms
  firewallAllowOther = AsArray $firewallAllowOther
  firewallUnclassified = AsArray $firewallUnclassified
  firewallOwnedProfiles = AsArray @($firewallOwnedProfiles.Keys | Sort-Object)
  firewallUdpAllowPorts = AsArray $firewallUdpAllowPorts
  firewallUdpAllowPrograms = AsArray $firewallUdpAllowPrograms
  firewallUdpAllowOther = AsArray $firewallUdpAllowOther
  firewallUdpOwnedProfiles = AsArray @($firewallUdpOwnedProfiles.Keys | Sort-Object)
  firewallWideAllows = AsArray $firewallWideAllows
  firewallRulesTotal = [int]$firewallRulesTotal
  firewallRulesScanned = $firewallRulesScanned
  auditPass = [bool]$IncludeFirewallRules
  netAdapters = AsArray $netAdapters
  vpnConnections = AsArray $vpnConnections
  runningServices = AsArray $runningServices
  openvpnConfigs = AsArray $openvpnConfigs
  openvpnAutoStart = [bool]$openvpnAutoStart
  openvpnSkipped = [bool]$ovpnSkipped
  openvpnProcesses = AsArray $openvpnProcesses
  wireguardTunnels = AsArray $wireguardTunnels
  wgShow = $wgShow
}
if ($IncludeFirewallRules) {
  $payload['portProxies'] = AsArray $portProxies
  $payload['auditPolicy'] = $auditPolicy
  $payload['dynamicPortStart'] = $dynamicPortStart
}

$payload | ConvertTo-Json -Depth 8 -Compress
