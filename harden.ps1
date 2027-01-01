<#
.SYNOPSIS
  Switch off the widest way into this PC: inbound Allow rules that let anyone
  reach any program. Rules for one program or one port stay on, so what they
  let in still gets in. Reversible: every change is logged and -Undo restores it.

.DESCRIPTION
  Windows Firewall is stateful and normally set to BlockInbound on all three
  profiles, so replies to connections YOU open are always allowed back in and
  are never affected by this script. What this closes is one other path in:
  enabled inbound *Allow* rules that name neither a program nor a port, and so
  let unsolicited traffic reach whatever listens here. A rule for the ports
  0-65535 or 1-65535 names every port, and counts as one that names none.

  It is not the only path. A peer can still reach this PC through a rule for
  one program or one port, and through everything on a profile that is off or
  is set to allow what no rule blocks. The script changes neither. It lists the
  state of each profile at the end and warns about those two. FirewallMate's
  Firewall card shows the rules that stay on.

  If another security product has taken over the firewall, Windows Firewall's
  rules are not applied, and what this script changes has no effect until it is
  in charge again. The script says so when that is the case, or when it cannot
  tell.

  Only rules that apply on the **Public** profile are touched, because that is
  the profile the ZeroTier adapter sits on - the untrusted perimeter. Rules
  scoped to Domain/Private only are left alone, as are every port-specific and
  program-specific rule (so an app's real, narrow rules keep working). A rule
  confined to one Store app, one user or one Windows service is left alone too,
  and so is a rule whose program, port or service could not be read; the script
  says how many there are.

  Nothing is deleted. Rules are *disabled*, and their names are written to
  harden-log.json so -Undo re-enables exactly what was changed and nothing
  else. The log is kept in C:\ProgramData\FirewallMate, which only
  administrators can write. -Undo does not take the log's word for it: a rule
  is switched back on only if it is of the kind this script, or an earlier
  version of it, switches off.

.EXAMPLE
  .\harden.ps1 -List      # show what would change, touch nothing
  .\harden.ps1            # disable them
  .\harden.ps1 -Undo      # put everything back
#>
[CmdletBinding()]
param(
  [switch]$List,
  [switch]$Undo,
  # ZeroTier writes an ICMPv4 rule so peers can ping each other. Ping exposes
  # nothing but reachability, so it stays unless you ask for it too.
  [switch]$IncludePing,
  # Set by the script itself for the window it opens.
  [switch]$OwnWindow
)

# Must stay the first statement. Windows PowerShell looks for modules in the
# user's Documents folder first and loads one the first time a command of that
# name is used; this script runs elevated, so a module planted there would run
# as administrator. Load them only from where administrators alone can write.
$env:PSModulePath = $PSHOME + '\Modules;' + [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules'

# Where PowerShell keeps its list of modules. By default that is a folder of
# the account, where a planted link could turn this write onto another file.
$env:PSModuleAnalysisCachePath = 'nul'

# Which file a command or a folder is hangs on these too, and an ordinary program can
# set them for your account. .NET alone in here: a command would itself be looked for
# on the path. Must stay before the first command.
$usual = $env:Path, $env:PATHEXT
$env:SystemRoot = $env:windir = [IO.Path]::GetDirectoryName([Environment]::SystemDirectory)
$env:SystemDrive = $env:windir.Substring(0, 2)
$env:Path = '{0};{1};{0}\Wbem;{0}\WindowsPowerShell\v1.0' -f [Environment]::SystemDirectory, $env:windir
$env:PATHEXT = '.COM;.EXE;.BAT;.CMD'
$env:ProgramData = $env:ALLUSERSPROFILE = [Environment]::GetFolderPath('CommonApplicationData')
$env:PUBLIC = [string][Microsoft.Win32.Registry]::GetValue(
    'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList', 'Public', '')

$ErrorActionPreference = 'Stop'
# The window this script opened for itself closes when it ends, so an error in
# it waits to be read.
trap {
  if ($OwnWindow) { Write-Host "`n$_" -ForegroundColor Red; try { $null = Read-Host "`nPress Enter to close" } catch { }; exit 1 }
  break
}

# Where Windows keeps its own folders is asked of Windows, not read from
# %SystemRoot% or %ProgramData%: an ordinary program can set those variables.
$sys32 = [Environment]::GetFolderPath('System')
$psExe = Join-Path $sys32 'WindowsPowerShell\v1.0\powershell.exe'

# Self-elevate, mirroring setup.ps1 - changing firewall rules needs admin.
# Started from PowerShell 7 (whose own modules were just taken off the path),
# it starts again in Windows PowerShell as well.
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -or $PSVersionTable.PSVersion.Major -gt 5) {
  if ($List -and -not $isAdmin) {
    Write-Host "Listing needs admin too (reading rule filters). Re-launching elevated..." -ForegroundColor Yellow
  }
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  if ($List)        { $argList += '-List' }
  if ($Undo)        { $argList += '-Undo' }
  if ($IncludePing) { $argList += '-IncludePing' }
  $argList += '-OwnWindow'
  # Any program running as you can set variables for your account, and Windows gives them to whatever you start as
  # administrator. These make Windows PowerShell load code that they name or that lies where they say Windows is, before
  # a script could do anything about it.
  $places = 'HKCU:\Environment', 'HKCU:\Volatile Environment', 'HKCU:\Volatile Environment\*',
              'HKCU:\Software\Microsoft\.NETFramework'
  $planted = @((Get-Item $places -ErrorAction SilentlyContinue -ErrorVariable unread).Property) -match '^((COR|COMPlus|APPDOMAIN_MANAGER)_|(SystemRoot|windir|SystemDrive)$)'
  $unread = @($unread | Where-Object { $_.CategoryInfo.Category -ne 'ObjectNotFound' } | ForEach-Object { "$($_.TargetObject)" } | Sort-Object -Unique)
  $env:Path, $env:PATHEXT = $usual      # this window may be the owner's own
  if ($planted.Count) {
    throw "Nothing was started. Your Windows account has settings that make programs with administrator rights load other code: $($planted -join ', '). If you did not set them yourself, a program did, and this PC should be looked at. To go on, remove them under 'Edit environment variables for your account' or, if they are not there, with the Registry Editor in HKEY_CURRENT_USER\Software\Microsoft\.NETFramework."
  }
  if ($unread.Count) {
    throw "Nothing was started. Settings of your Windows account can make programs with administrator rights load other code, and this script could not read them all: $($unread -join ', '). If you did not lock them yourself, a program did, and this PC should be looked at. To go on, let your account read them again, with the Registry Editor."
  }
  Start-Process $psExe -ArgumentList $argList -Verb RunAs
  return
}

# The undo log lives where only administrators can write. -Undo re-enables the
# rules it names, so a log that any program could edit would let that program
# switch firewall rules back on by waiting for you to run -Undo.
$logDir  = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FirewallMate'
$logPath = Join-Path $logDir 'harden-log.json'
# Who may own that folder: SYSTEM and the Administrators group.
$stateOwners = @('S-1-5-18', 'S-1-5-32-544')

# ------------------------------------------------------------- state folder
# The next four functions are repeated, character for character, in
# setup.ps1, so that each script still works when it is the only one you
# have. A test compares the two copies.
function Get-LockedAcl($user) {
    # SYSTEM and Administrators: full control. $user: read only, so the
    # desktop shortcut can read the access key. Nobody else, nothing
    # inherited, and Administrators as owner (an owner can always rewrite
    # permissions).
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $grants = @(@((New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'), 'FullControl'),
                @($admins, 'FullControl'))
    if ($user) { $grants += ,@((New-Object Security.Principal.NTAccount $user), 'ReadAndExecute') }
    foreach ($grant in $grants) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $grant[0], $grant[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    # Only an elevated process may name Administrators as owner. (The tests
    # run unelevated, on folders that are their own.)
    if ($isAdmin) { $acl.SetOwner($admins) }
    return $acl
}

function Test-LockedDir($path) {
    # True only if $path is a real folder that nobody but Windows itself and
    # administrators can have put anything into: they own it, it inherits no
    # permissions, and nobody else is granted any kind of write. A link to a
    # folder is never accepted, whatever it points to.
    try {
        $info = New-Object IO.DirectoryInfo $path
        if (-not $info.Exists) { return $false }
        if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        $acl = $info.GetAccessControl('Access, Owner')
        if ($stateOwners -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $false }
        if (-not $acl.AreAccessRulesProtected) { return $false }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            if (@('S-1-5-18', 'S-1-5-32-544') -contains $rule.IdentityReference.Value) { continue }
            # any write-type right, including the generic ones: see Test-WritableByNonAdmins in setup.ps1
            if (([int]$rule.FileSystemRights -band 0x500D0046) -ne 0) { return $false }
        }
        return $true
    } catch { return $false }
}

function Move-Aside($path) {
    # Renames $path out of the way and returns its new name. A link is renamed
    # itself; what it points to is not touched.
    $aside = "$path.set-aside-$(Get-Date -Format 'yyyyMMdd-HHmmss')-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    try { [IO.Directory]::Move($path, $aside) }
    catch { throw "could not move $path out of the way (is a program using it?): $($_.Exception.Message)" }
    return $aside
}

function Initialize-StateDir($path, $user) {
    # Makes sure $path is a locked-down folder whose contents can be trusted.
    # Any account can create a folder in ProgramData, and so can an ordinary
    # program running as you. A folder that is already there is therefore
    # trusted only if it is ALREADY locked down (Test-LockedDir): then only
    # administrators can have written what is in it. Anything else may hold an
    # access key someone else knows, or a list of firewall rules to switch
    # back on, so it is moved aside whole and a new folder takes its place.
    # Returns where the old one went, or nothing.
    if (Test-LockedDir $path) { return $null }
    $aside = $null
    if ([IO.Directory]::Exists($path) -or [IO.File]::Exists($path)) { $aside = Move-Aside $path }
    # Created with its permissions in one step, so there is no moment at which
    # it exists unprotected. If something appeared under this name since it
    # was moved aside, CreateDirectory returns without complaint and changes
    # nothing - so what is there now is checked: it must be locked down, which
    # only something an administrator made can be, and it must be empty.
    [void][IO.Directory]::CreateDirectory($path, (Get-LockedAcl $user))
    if (-not (Test-LockedDir $path) -or @([IO.Directory]::GetFileSystemEntries($path)).Count) {
        throw "$path could not be created as a new, empty, locked-down folder: something else put a folder there first. Try again."
    }
    return $aside
}

# ------------------------------------------------------------ which rules
function Test-OpenToPublic($ruleProfile, $program, $localPort) {
    # A rule is only a hole if it restricts neither the program nor the port,
    # and only on the untrusted perimeter: Public, or Any (which includes it).
    if ($program -and $program -ne 'Any') { return $false }
    # Every port can be written as a range as well; collect.ps1 counts it the same.
    if ($localPort -and -not @(($localPort -split '[\s,]+') -match '^(Any|[01]-65535)$').Count) { return $false }
    return ($ruleProfile -match 'Public' -or $ruleProfile -eq 'Any')
}

function Select-Targets($rules, $apps, $ports, $services, $from, $withPing) {
    # Which of the enabled inbound Allow rules to switch off. The filters are
    # looked up by the rule's InstanceID.
    $targets = @(); $unread = @(); $confined = 0; $ping = 0
    foreach ($r in $rules) {
        $key = [string]$r.InstanceID
        $prof = [string]$r.Profile
        if (-not (Test-OpenToPublic $prof ([string]$apps[$key].Program) ([string]$ports[$key].LocalPort))) { continue }
        # No filter was returned: that is "not known", not "anything".
        $service = $(if ($services.ContainsKey($key)) { [string]$services[$key].Service })
        if (-not $apps.ContainsKey($key) -or -not $ports.ContainsKey($key) -or -not $service) { $unread += [string]$r.DisplayName; continue }
        # '*' is every service, so it confines nothing
        if ([string]$r.Owner -or [string]$apps[$key].Package -or @('Any', '*') -notcontains $service) { $confined++; continue }
        $proto = [string]$ports[$key].Protocol
        if (-not $withPing -and $proto -match 'ICMP') { $ping++; continue }
        $targets += [PSCustomObject]@{
            name = $r.Name; displayName = $r.DisplayName; profile = $prof
            proto = $(if ($proto) { $proto } else { 'Any' })
            from = $(if ($from.ContainsKey($key)) { @($from[$key].RemoteAddress) -join ', ' } else { 'not known' })
        }
    }
    @{ targets = $targets; unread = $unread; confined = $confined; ping = $ping }
}

function Get-RulesOfOthers {
    # The names of rules of the same kind that policy set or a Windows feature
    # added. They are in force, and not in the settings that this script reads
    # and switches. One whose filters are not returned is among them.
    foreach ($r in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)) {
        if (@('Local', '') -contains [string]$r.PolicyStoreSourceType) { continue }
        if (-not (Test-OpenToPublic ([string]$r.Profile) '' '')) { continue }
        # one by one, because two of them can have the same InstanceID
        $key = [string]$r.InstanceID
        $apps = @{}; $ports = @{}; $services = @{}
        foreach ($f in @($r | Get-NetFirewallApplicationFilter -ErrorAction Stop)) { $apps[$key] = $f }
        foreach ($f in @($r | Get-NetFirewallPortFilter -ErrorAction Stop)) { $ports[$key] = $f }
        if (-not (Test-OpenToPublic ([string]$r.Profile) ([string]$apps[$key].Program) ([string]$ports[$key].LocalPort))) { continue }
        foreach ($f in @($r | Get-NetFirewallServiceFilter -ErrorAction Stop)) { $services[$key] = $f }
        $its = Select-Targets @($r) $apps $ports $services @{} $true
        if ($its.targets.Count -or $its.unread.Count) { [string]$r.DisplayName }
    }
}

function Show-NothingToClose($found) {
    # That no such rule applies is said only if that is known.
    $theirs = @(); $why = ''
    try { $theirs = @(Get-RulesOfOthers) } catch { $why = $_.Exception.Message }
    if (-not $found.unread.Count -and -not $found.ping -and -not $theirs.Count -and -not $why) {
        Write-Host "`nNothing to close: no unrestricted inbound Allow rule applies on Public." -ForegroundColor Green
        return
    }
    Write-Host "`nNo rule was found that this script switches off." -ForegroundColor Yellow
    if ($found.unread.Count) { Write-Host "What the $($found.unread.Count) rule(s) named above let in is not known." -ForegroundColor Yellow }
    if ($found.ping) { Write-Host "$($found.ping) rule(s) for ping (ICMP) apply on Public and stay on. -IncludePing switches them off too." -ForegroundColor Yellow }
    if ($theirs.Count) {
        Write-Host "$($theirs.Count) unrestricted rule(s) apply on Public that policy set or a Windows feature added. This script does not switch them:" -ForegroundColor Yellow
        foreach ($name in ($theirs | Select-Object -First 15)) { Write-Host "  $name" -ForegroundColor Yellow }
    }
    if ($why) { Write-Host "Whether policy or a Windows feature set such a rule could not be read: $why" -ForegroundColor Yellow }
}

function Get-UndoRefusal($rule, $program, $localPort) {
    # Why -Undo must not switch this rule on, or '' if it may. The undo log
    # only says which rules to look at. A rule is switched back on only if it
    # is still exactly what this script disables: an inbound Allow rule that
    # is off, names no program and no port, and applies on Public. So a log
    # that named something else - a port a program was deliberately denied,
    # say - could not be used to open it.
    if (-not $rule) { return 'no such rule' }
    if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Allow') { return 'not an inbound Allow rule' }
    if ([string]$rule.Enabled -eq 'True') { return 'already on' }
    if ([string]$rule.Enabled -ne 'False') { return 'cannot tell whether it is on' }
    if (-not (Test-OpenToPublic ([string]$rule.Profile) ([string]$program) ([string]$localPort))) {
        return 'names a program or a port, or does not apply on Public: not a rule this script switches off'
    }
    return ''
}

function Read-UndoLog($path) {
    # The rules an earlier run switched off. A log that is there but cannot be
    # understood stops everything: writing over it would lose its rules.
    if (-not (Test-Path -LiteralPath $path)) { return }
    try {
        $log = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $log -or -not ($log.PSObject.Properties.Name -contains 'disabled')) { throw 'it holds no list of rules' }
    } catch {
        throw "The undo log of an earlier run, $path, cannot be read: $($_.Exception.Message) No rule was changed. Move it away once you have looked at it, and run this again."
    }
    foreach ($entry in @($log.disabled)) { if ($entry.name) { $entry } }
}

function Write-UndoLog($path, $entries) {
    # Complete or not at all: written beside the old one, then put in its place.
    $new = "$path.new"
    [ordered]@{
        ts = (Get-Date).ToString('o')
        note = 'Written by harden.ps1. Run harden.ps1 -Undo to re-enable these.'
        disabled = @($entries)
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $new -Encoding UTF8 -ErrorAction Stop
    if (Test-Path -LiteralPath $path) { [IO.File]::Replace($new, $path, [NullString]::Value) }
    else { [IO.File]::Move($new, $path) }
}

function Close-Rules($path, $targets) {
    # Switches the rules off and returns those that are off now. Written down
    # first: a rule must never be off without a list that says so.
    $old = @(Read-UndoLog $path)
    $todo = @()
    foreach ($t in $targets) {
        if ([Management.Automation.WildcardPattern]::ContainsWildcardCharacters([string]$t.name)) {
            # -Name would take it for a pattern, and close other rules or none
            Write-Host "  skipped $($t.displayName): its name holds a wildcard character. Switch it off in Windows Defender Firewall." -ForegroundColor Yellow
        } else { $todo += $t }
    }
    $names = @($todo | ForEach-Object { $_.name })
    $before = @($old | Where-Object { $names -notcontains $_.name })
    if (-not $todo.Count) { return }
    Write-UndoLog $path (@($todo) + $before)
    $done = @()
    foreach ($t in $todo) {
        try {
            Disable-NetFirewallRule -Name $t.name -ErrorAction Stop
            if (@(Get-NetFirewallRule -Name $t.name -ErrorAction Stop | Where-Object { [string]$_.Enabled -eq 'True' }).Count) {
                throw 'it is still on'
            }
            Write-Host "  closed  $($t.displayName)" -ForegroundColor Green
            $done += $t
        } catch {
            Write-Host "  FAILED  $($t.displayName): $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    if ($done.Count -ne $todo.Count) {
        $wasOff = @($old | ForEach-Object { $_.name })
        $closed = @($done | ForEach-Object { $_.name })
        Write-UndoLog $path (@($todo | Where-Object { $closed -contains $_.name -or $wasOff -contains $_.name }) + $before)
    }
    $done
}

function Restore-Rules($path) {
    # Switches the logged rules back on. Returns how many; those that failed
    # stay in the log, so that it can be tried again.
    $n = 0
    $left = @()
    foreach ($entry in @(Read-UndoLog $path)) {
        $name = [string]$entry.name
        try {
            # -Name takes wildcards; a log entry is one rule's exact name or nothing.
            if ([Management.Automation.WildcardPattern]::ContainsWildcardCharacters($name)) {
                Write-Host "  skipped     an entry that is not a rule name" -ForegroundColor Yellow
                continue
            }
            $rule = @(Get-NetFirewallRule -Name $name -ErrorAction Stop)[0]
            $program = ($rule | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program
            $port    = ($rule | Get-NetFirewallPortFilter -ErrorAction Stop).LocalPort
            $why = Get-UndoRefusal $rule $program $port
            if ($why -eq 'already on') {
                Write-Host "  already on  $($rule.DisplayName)" -ForegroundColor DarkGray
                continue
            }
            if ($why) {
                Write-Host "  skipped     $($rule.DisplayName) ($why)" -ForegroundColor Yellow
                continue
            }
            Enable-NetFirewallRule -Name $rule.Name -ErrorAction Stop
            Write-Host "  re-enabled  $($rule.DisplayName)" -ForegroundColor Green
            $n++
        } catch {
            if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {
                Write-Host "  gone        $name" -ForegroundColor DarkGray
                continue
            }
            Write-Host "  could not re-enable ${name}: $($_.Exception.Message)" -ForegroundColor Red
            $left += $entry
        }
    }
    if ($left.Count) {
        Write-UndoLog $path $left
        Write-Host "`n$($left.Count) rule(s) are still off and still in $path. Run this again later." -ForegroundColor Yellow
    } else { Remove-Item -LiteralPath $path -Force }
    $n
}

function Show-OtherFirewall {
  # An antivirus suite can take over the job of Windows Firewall, which then
  # still says it is on. 2 is NET_FW_RULE_CATEGORY_FIREWALL.
  $names = @()
  $unread = $false
  try {
    foreach ($product in @(New-Object -ComObject HNetCfg.FwProducts -ErrorAction Stop)) {
      foreach ($one in $product) {
        if ($null -eq $one) { continue }
        if ($null -eq $one.RuleCategories) { $unread = $true }
        elseif (@($one.RuleCategories) -contains 2) { $names += [string]$one.DisplayName }
      }
    }
  } catch { $unread = $true }
  if ($unread -and -not $names.Count) {
    Write-Host "`nNote: could not tell whether another product has taken over the firewall. If one" -ForegroundColor Yellow
    Write-Host "has, changing Windows Firewall's rules has no effect while that lasts." -ForegroundColor Yellow
  }
  if ($names.Count) {
    Write-Host "`
Note: $($names -join ', ') has taken over the firewall. Windows Firewall's rules are" -ForegroundColor Yellow
    Write-Host "not being applied, so changing them has no effect while that lasts." -ForegroundColor Yellow
  }
}

function Show-Posture {
  Write-Host "`nCurrent inbound posture:" -ForegroundColor Cyan
  $off = @()
  $letsIn = @()
  # Not from netsh: it answers in the language of Windows.
  try {
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
      $state = 'on, blocks what no rule lets in'
      if ([string]$p.DefaultInboundAction -eq 'Allow') { $state = 'on, but lets in what no rule blocks' }
      # "Block all incoming" wins over the setting above.
      if ([string]$p.AllowInboundRules -eq 'False') { $state = 'on, blocks everything from outside' }
      if ([string]$p.Enabled -ne 'True') { $state = 'OFF' }
      if ($state -eq 'OFF') { $off += [string]$p.Name }
      if ($state -like '*no rule blocks') { $letsIn += [string]$p.Name }
      Write-Host ('  {0,-8} {1}' -f $p.Name, $state)
    }
  } catch { Write-Host "  could not be read: $($_.Exception.Message)" -ForegroundColor Yellow }
  if ($letsIn.Count) {
    Write-Host "`nWARNING: on $($letsIn -join ', ') Windows Firewall lets in everything that no rule blocks." -ForegroundColor Red
    Write-Host "Switching Allow rules off closes nothing there: whatever listens on this PC can be" -ForegroundColor Red
    Write-Host "reached. The normal setting is Block. To set it, as administrator:" -ForegroundColor Red
    Write-Host "  Set-NetFirewallProfile -Name $($letsIn -join ',') -DefaultInboundAction Block" -ForegroundColor Yellow
  }
  if ($off.Count) {
    Write-Host "`nWARNING: Windows Firewall is off on $($off -join ', '), so no rule counts there." -ForegroundColor Red
  }
}

Show-OtherFirewall

# ---------------------------------------------------------------------- undo
if ($Undo) {
  if (-not (Test-Path -LiteralPath $logPath)) {
    Write-Host "Nothing was switched on: there is no $logPath" -ForegroundColor Yellow
    Write-Host "If this script switched rules off before, they may still be off. Look for them in" -ForegroundColor Yellow
    Write-Host "Windows Defender Firewall." -ForegroundColor Yellow
    Read-Host "`nPress Enter to close"
    return
  }
  # A log in a folder that other programs can write to proves nothing.
  $logFile = New-Object IO.FileInfo $logPath
  if (-not (Test-LockedDir $logDir) -or ($logFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Write-Host "Not undoing anything: $logDir is not locked down, so the undo log in it" -ForegroundColor Red
    Write-Host "cannot be trusted. Run setup.ps1 to repair the folder, and switch the rules" -ForegroundColor Red
    Write-Host "back on by hand in Windows Defender Firewall if you need them." -ForegroundColor Red
    Read-Host "`nPress Enter to close"
    return
  }
  $n = Restore-Rules $logPath
  Write-Host "`nRestored $n rule(s)." -ForegroundColor Cyan
  Show-Posture
  Read-Host "`nPress Enter to close"
  return
}

# -------------------------------------------------------------------- survey
Write-Host "Surveying enabled inbound Allow rules (this takes a minute)..." -ForegroundColor Cyan

$rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True)
$apps = @{}; $ports = @{}; $from = @{}
foreach ($a in @($rules | Get-NetFirewallApplicationFilter)) { $apps[[string]$a.InstanceID] = $a }
foreach ($p in @($rules | Get-NetFirewallPortFilter))        { $ports[[string]$p.InstanceID] = $p }
foreach ($a in @($rules | Get-NetFirewallAddressFilter))     { $from[[string]$a.InstanceID] = $a }
# Asked only about the rules that come into question: it takes a while for each.
$wide = @($rules | Where-Object {
    $key = [string]$_.InstanceID
    Test-OpenToPublic ([string]$_.Profile) ([string]$apps[$key].Program) ([string]$ports[$key].LocalPort) })
$services = @{}
foreach ($s in @($wide | Get-NetFirewallServiceFilter))      { $services[[string]$s.InstanceID] = $s }

$found = Select-Targets $rules $apps $ports $services $from ([bool]$IncludePing)
$targets = @($found.targets)
if ($found.confined) { Write-Host "Left alone: $($found.confined) rule(s) for one Store app, one user or one Windows service only." -ForegroundColor Gray }
foreach ($name in $found.unread) { Write-Host "Left alone, because its program, port or service could not be read: $name" -ForegroundColor Yellow }

if (-not $targets.Count) {
  Show-NothingToClose $found
  Write-Host "Rules for one program or one port are not looked at here." -ForegroundColor Gray
  Show-Posture
  Read-Host "`nPress Enter to close"
  return
}

Write-Host "`n$($targets.Count) rule(s) let unsolicited traffic in on the Public profile:" -ForegroundColor Yellow
$targets | Sort-Object displayName |
  Format-Table @{n='Rule';e={$_.displayName.Substring(0, [Math]::Min(52, $_.displayName.Length))}},
               proto, profile,
               @{n='From';e={$_.from.Substring(0, [Math]::Min(40, $_.from.Length))}} -AutoSize | Out-Host

if ($List) {
  Write-Host "-List given: nothing was changed. Re-run without -List to disable these." -ForegroundColor Cyan
  Show-Posture
  Read-Host "`nPress Enter to close"
  return
}

# ------------------------------------------------------------------- disable
# The folder for the undo log first: if it cannot be made safe, nothing has
# been changed yet. A folder that is there but not locked down is moved aside,
# and any undo log in it is not used (see Initialize-StateDir).
$aside = Initialize-StateDir $logDir $id.Name
if ($aside) {
  Write-Host "NOTE: $logDir was not locked down, so nothing in it could be trusted." -ForegroundColor Yellow
  Write-Host "It was moved to $aside and a new, empty folder was created." -ForegroundColor Yellow
  Write-Host "Run setup.ps1 afterwards if FirewallMate is installed." -ForegroundColor Yellow
}

$disabled = @(Close-Rules $logPath $targets)

Write-Host "`nClosed $($disabled.Count) rule(s). Logged to $logPath" -ForegroundColor Cyan
Write-Host "Rules for one program or one port are still on, and let in what they name." -ForegroundColor Gray
Write-Host "Connections you open are unaffected - the firewall is stateful, so replies always come back in." -ForegroundColor Gray
Write-Host "Run  .\harden.ps1 -Undo  to put everything back." -ForegroundColor Gray
Show-Posture
Read-Host "`nPress Enter to close"
