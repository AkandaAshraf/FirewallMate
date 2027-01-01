<#
.SYNOPSIS
  Install, update or remove FirewallMate. Needs administrator rights.

.DESCRIPTION
  Installing copies the program to "C:\Program Files\FirewallMate", builds
  its own Python environment there, registers the dashboards as scheduled
  tasks, and puts two shortcuts on your desktop.

  Why it is copied instead of run from where you downloaded it: the dashboards
  run with administrator rights so they can read the Security log and the
  firewall. Anything that runs elevated must not be changeable by ordinary
  programs, or any program you run could rewrite it and inherit those rights.
  Program Files can only be written by administrators.

  For the same reason setup only uses a Python that is installed for all
  users, in a folder ordinary programs cannot change. -AllowUserPython lifts
  that, with a warning.

  State (alert history, the trusted list, the access key) is kept in
  "C:\ProgramData\FirewallMate", readable only by administrators and by
  the account that installed it.

  Re-running this script updates the installed copy in place. It also replaces
  ZeroTier Sentinel, as this program was called up to version 1.6.0: the alert
  history, trusted list, access key and settings are carried over.

.EXAMPLE
  .\setup.ps1                 # install or update
  .\setup.ps1 -Advisor        # also start the optional AI advisor at sign-in
  .\setup.ps1 -AllowUserPython    # accept a Python that ordinary programs can modify (not recommended)
  .\setup.ps1 -Uninstall      # remove the program; keeps your alert history
  .\setup.ps1 -Uninstall -Purge   # remove everything, including history and block rules
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$Purge,          # with -Uninstall: also delete state and firewall blocks
    [switch]$NoAutoStart,    # do not start FirewallMate at sign-in
    [switch]$Advisor,        # register the optional AI advisor task (unelevated)
    [switch]$AllowUserPython,  # accept a Python that is not admin-only (per-user installs)
    [switch]$NoPause,        # do not wait for Enter at the end (for scripted installs)
    # Filled in automatically when the script relaunches itself elevated.
    [string]$ForUser
)

# Must stay the first statement. Windows PowerShell looks for modules in the
# user's Documents folder first and loads one the first time a command of that
# name is used; this script runs elevated, so a module planted there would run
# as administrator. Load them only from where administrators alone can write.
# Setting this also drops the folders PowerShell 7 hands down, which Windows
# PowerShell cannot load its own built-in modules from.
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

# The elevated window closes the moment the script ends. If something fails,
# keep it open so the reason can be read.
trap {
    Write-Host ''
    Write-Host "  Setup stopped: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host '  Fix the problem above and run setup again; it is safe to re-run.'
    if ($script:loose) {
        # Nothing that ordinary programs can change may run as administrator, at the next
        # sign-in either. A setup that goes well registers the tasks anew, switched on.
        $off = @(@($apps | ForEach-Object { $_.Task }) + $listsTask + $guardTask + $advisorTask | Where-Object {
            Get-ScheduledTask -TaskName $_ -TaskPath '\' -ErrorAction SilentlyContinue })
        if ($off.Count) { Write-Host '  FirewallMate was switched off. It does not watch this PC until setup has gone well.' }
        foreach ($t in $off) {
            try { Disable-ScheduledTask -TaskName $t -TaskPath '\' -ErrorAction Stop | Out-Null }
            catch { Write-Host "  NOT switched off: the task $t. Switch it off in Windows Task Scheduler." }
        }
    }
    # The Python environment before goes back to its place, or what is started here could not run.
    if ($script:rebuilding) {
        try { Restore-Environment (Join-Path $dest '.venv') } catch { $script:noPython = $true }
    }
    # What watched until now goes on watching, and only that: tasks of both the
    # old and the new program would start two copies at the next sign-in. The AI
    # helper was stopped too, and would be off until then; most have none.
    $again = @()
    $old = $script:oldInUse -or $script:oldAlone
    if ($old) {
        foreach ($t in $script:registered) {
            try { Unregister-ScheduledTask -TaskName $t -TaskPath '\' -Confirm:$false -ErrorAction Stop }
            catch { Write-Host "  NOT removed: the task $t. Delete it in Windows Task Scheduler, or two copies will start." }
        }
        # Its folder can be there without its task, and then it is not what watched until now.
        $old = Test-OurTask 'ZeroTier Sentinel'
    }
    if ($old) {
        $again = 'ZeroTier Sentinel', 'ZeroTier Sentinel Advisor'
    } elseif ($script:updating -and $script:noPython) {
        Write-Host '  FirewallMate was not started: its Python environment is not complete.'
        Write-Host '  It does not watch this PC until setup has gone well.'
    } elseif ($script:updating -and -not $script:loose) {
        $again = 'FirewallMate', $advisorTask
    }
    if ($again.Count) {
        try {
            Set-OnPurpose 'started'
            Start-ScheduledTask -TaskName $again[0] -ErrorAction Stop
            Write-Host "  $($again[0]) was started again."
        } catch { Write-Host "  $($again[0]) could not be started again, so it does not watch this PC now." }
        try { Start-ScheduledTask -TaskName $again[1] -ErrorAction Stop } catch { }
    }
    Write-Host ''
    if (-not $NoPause) { try { Read-Host '  Press Enter to close' | Out-Null } catch { } }
    exit 1
}

# A 32-bit PowerShell is told other folders than the 64-bit programs use.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'This is the 32-bit PowerShell. Please use "Windows PowerShell" without "(x86)" in its name.'
}

# Where Windows keeps its own folders is asked of Windows. %SystemRoot%,
# %ProgramFiles% and %ProgramData% are environment variables, and an ordinary
# program running as you can set those for the programs you start.
$sys32 = [Environment]::GetFolderPath('System')
$psExe = Join-Path $sys32 'WindowsPowerShell\v1.0\powershell.exe'

$isAdmin = (New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Not elevated, or running in PowerShell 7 (whose own modules were just taken
# off the path): start again, elevated, in Windows PowerShell.
if (-not $isAdmin -or $PSVersionTable.PSVersion.Major -gt 5) {
    Write-Host ''
    if (-not $isAdmin) {
        Write-Host '  This script needs administrator rights. Asking Windows for them...' -ForegroundColor Yellow
    }
    # Remember who asked: if another administrator's password is typed at the
    # prompt, the install must still belong to the person who will use it.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($ForUser) { $me = $ForUser }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"",
                 '-ForUser', "`"$me`"")
    if ($Uninstall)       { $argList += '-Uninstall' }
    if ($Purge)           { $argList += '-Purge' }
    if ($NoAutoStart)     { $argList += '-NoAutoStart' }
    if ($Advisor)         { $argList += '-Advisor' }
    if ($AllowUserPython) { $argList += '-AllowUserPython' }
    if ($NoPause)         { $argList += '-NoPause' }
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
    Start-Process $psExe -Verb RunAs -ArgumentList $argList
    exit 0
}

if (-not $ForUser) { $ForUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
# The desktop that all accounts share: only administrators can change it. The
# desktop of one account is a folder its ordinary programs control, and could
# point this script's writes and deletes at something else.
$DesktopDir = [Environment]::GetFolderPath('CommonDesktopDirectory')

$src     = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest    = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'FirewallMate'
$dataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FirewallMate'
$menuDir = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'FirewallMate'
$pythonw = Join-Path $dest '.venv\Scripts\pythonw.exe'

# Well-known SIDs, so this works on a non-English Windows: SYSTEM, the
# Administrators group, and TrustedInstaller (which owns Windows' own files).
# $codeOwners may own a folder that elevated code is run from; $stateOwners
# may own the state folder.
$codeOwners  = @('S-1-5-18', 'S-1-5-32-544',
                 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$stateOwners = @('S-1-5-18', 'S-1-5-32-544')

# How the dashboards are started. -E and -s: ignore PYTHONPATH, PYTHONSTARTUP
# and the other PYTHON* variables, the per-user registry module paths and the
# per-user site-packages folder. The tasks run elevated with your environment,
# and all of those can be set by an ordinary program running as you.
$pythonFlags = '-E -s'

$apps = @(
    @{ Key = 'sentinel'; Task = 'FirewallMate';       Script = 'sentinel_app.py'; Port = 5055
       Link = 'FirewallMate.lnk'; Icon = 'sentinel.ico'; AutoStart = $true
       Desc = 'Tells you who is reaching into this PC, and what this PC connects to' },
    @{ Key = 'sessions'; Task = 'FirewallMate Active Sessions'; Script = 'sessions_app.py'; Port = 5056
       Link = 'Active Sessions.lnk';  Icon = 'sessions.ico'; AutoStart = $false
       Desc = 'Shows every sign-in, share and network session on this PC' }
)
$advisorTask = 'FirewallMate Advisor'
$listsTask  = 'FirewallMate Lists'     # downloads the threat lists when the dashboard asks for them
$guardTask  = 'FirewallMate Guard'     # starts FirewallMate again if it was ended or stands still

# What the program was called up to version 1.6.0, and what it left on a PC.
$oldDest    = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ZeroTierSentinel'
$oldDataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ZeroTierSentinel'
$oldTasks   = 'ZeroTier Sentinel', 'Active Sessions Monitor', 'ZeroTier Sentinel Advisor'
$oldInUse   = $false      # Test-OldInUse; a folder it left behind does not count
$oldAlone   = $false      # its tasks are there and FirewallMate's is not: only for what is started after a failure
$updating   = $false
$loose      = $false      # ordinary programs can change the program folder
$rebuilding = $false      # the Python environment is being made; the one before may be set aside
$noPython   = $false      # and there is none that FirewallMate could run with
$registered = @()         # tasks that this run added

function Say($text, $colour = 'Gray') { Write-Host "  $text" -ForegroundColor $colour }

function Test-OurTask([string]$Name) {
    # True if there is such a task and an administrator made it (our_task in
    # ztmon\install.py). Any account can make a task with one of our names and
    # stays in charge of it. What it starts says nothing about that. Where Windows
    # asks nobody for a yes, what an administrator makes can belong to the account.
    if (-not (Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction SilentlyContinue)) { return $false }
    try {
        $file = New-Object IO.FileInfo ([IO.Path]::Combine($sys32, 'Tasks', $Name))
        $madeBy = $file.GetAccessControl('Owner').GetOwner([Security.Principal.SecurityIdentifier]).Value
    } catch { return $false }
    return $madeBy -in 'S-1-5-18', 'S-1-5-32-544', [Security.Principal.WindowsIdentity]::GetCurrent().Owner.Value
}

function Remove-ForeignTask([string]$Name) {
    # Who made it could go on switching it off or deleting it. One of ours stays,
    # for the way back after a failure.
    if (-not (Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction SilentlyContinue) -or (Test-OurTask $Name)) { return }
    try { Unregister-ScheduledTask -TaskName $Name -TaskPath '\' -Confirm:$false -ErrorAction Stop } catch { }
    if (Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction SilentlyContinue) {
        throw "another account on this PC made a task named $Name, and it could not be deleted. Delete it in Windows Task Scheduler."
    }
    Say "removed a task $Name that another account had made" 'Yellow'
}

function Assert-OurTask([string]$Name) {
    if (Test-OurTask $Name) { return }
    try { Unregister-ScheduledTask -TaskName $Name -TaskPath '\' -Confirm:$false -ErrorAction Stop } catch { }
    throw "the task $Name does not belong to the administrators of this PC, so another account could switch FirewallMate off. Delete it in Windows Task Scheduler."
}

function Get-OldTasks {
    # The old program's tasks that are really its own: "Active Sessions Monitor"
    # is a name something else could have.
    foreach ($t in $oldTasks) {
        $task = Get-ScheduledTask -TaskName $t -TaskPath '\' -ErrorAction SilentlyContinue
        if (-not $task) { continue }
        $runs = (@($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ')
        if ($runs -match '(sentinel_app|sessions_app|advisor)\.py') { $t }
    }
}

function Get-LastUse($folder, $state) {
    # When $folder was made or a file in $state last written, whichever is
    # later. A state folder that others could write says nothing.
    $last = [IO.Directory]::GetCreationTimeUtc($folder)
    if (Test-LockedDir $state) {
        foreach ($file in (New-Object IO.DirectoryInfo $state).GetFiles()) {
            if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($file.LastWriteTimeUtc -gt $last) { $last = $file.LastWriteTimeUtc }
        }
    }
    return $last
}

function Test-OldInUse {
    # True if the old program is the one that was used until now. Its tasks do
    # not say so: any account can make a task with that name. Asked is only what
    # administrators alone can make, its program folder and the locked state
    # folders. A program folder that was left behind is older than the state of
    # FirewallMate.
    if (-not [IO.File]::Exists((Join-Path $oldDest 'sentinel_app.py')) -or -not (Test-AdminOnlyPath $oldDest)) { return $false }
    if (-not (Test-LockedDir $dataDir) -or -not [IO.File]::Exists((Join-Path $dataDir 'api.key'))) { return $true }
    return (Get-LastUse $oldDest $oldDataDir) -gt (Get-LastUse $dataDir $dataDir)
}

function Get-OurChildren {
    # The PowerShell and Python started by a Python out of our folders. The one
    # that reads the firewall outlives a dashboard that is ended, and the
    # program's folder cannot be deleted while it runs there. A process number
    # can be used again, so a child must be younger than its parent.
    $all = @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe' OR Name='powershell.exe'" -ErrorAction SilentlyContinue)
    $found = New-Object Collections.ArrayList
    foreach ($p in $all) {
        foreach ($own in @((Join-Path $dest '.venv\'), (Join-Path $dest 'python\'), (Join-Path $oldDest '.venv\'))) {
            if (([string]$p.ExecutablePath).StartsWith($own, [StringComparison]::OrdinalIgnoreCase)) { [void]$found.Add($p) }
        }
    }
    for ($i = 0; $i -lt $found.Count; $i++) {
        foreach ($p in $all) {
            if ($p.ParentProcessId -eq $found[$i].ProcessId -and $p.CreationDate -ge $found[$i].CreationDate -and
                $p.ProcessId -ne $PID -and $found -notcontains $p) { [void]$found.Add($p) }
        }
    }
    return $found.ToArray()
}

function Set-OnPurpose([string]$Why = 'setup') {
    # Else the guard would start it again in the middle of this, and the next
    # start would say that something ended it (say_stopped in ztmon\alive.py).
    # With 'started' this is over: what ends it from then on is told.
    # No such key: no version with a guard ran since the PC started.
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\FirewallMate running', $true)
        if (-not $key) { return }
        $key.SetValue('why', $Why)
        $key.SetValue('stopped', [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
        foreach ($name in 'tried', 'told') { $key.DeleteValue($name, $false) }
        $key.Close()
    } catch { }
}

function Close-Windows {
    # The windows of the dashboards: a restart signs them out for good, and nobody
    # wants to find them there after an update. ztmon\window.py knows which those
    # are; an older version does not have it. Nothing about this stops setup, and
    # no Python is started for it that an ordinary program could have changed.
    Set-OnPurpose          # here, because what follows is left out where the Python is a user's own
    $python = Join-Path $dest '.venv\Scripts\python.exe'
    if (-not [IO.File]::Exists((Join-Path $dest 'ztmon\window.py')) -or -not [IO.File]::Exists($python) -or
        -not (Test-AdminOnlyPath $dest) -or
        -not (Test-AdminOnlyPath (Get-VenvHome (Join-Path $dest '.venv')))) { return }
    Clear-PythonEnvironment
    Push-Location -LiteralPath $dest
    try { & $python -E -s -m ztmon.install --close | Out-Null } catch { } finally { Pop-Location }
}

function Stop-Dashboards {
    $family = @(Get-OurChildren)       # known only while they all run
    foreach ($t in @($guardTask) + @($apps | ForEach-Object { $_.Task }) + $listsTask + $advisorTask + @(Get-OldTasks)) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 2
    # The venv launcher starts a child interpreter, so stop anything still
    # running out of the install folder before files are replaced. An earlier
    # version ran straight from the download folder; stop that copy too, or it
    # would keep the port and the new one would never take over.
    $scripts = @($apps | ForEach-Object { $_.Script }) + 'fetch_lists.py' + 'advisor.py' + 'guard.py'
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue)) {
        $cmd = [string]$p.CommandLine
        if (-not $cmd) { continue }
        $ours = $false
        foreach ($root in @($dest, $src, $oldDest)) {
            foreach ($script in $scripts) {
                if ($cmd.IndexOf((Join-Path $root $script), [StringComparison]::OrdinalIgnoreCase) -ge 0) { $ours = $true }
            }
        }
        # our own interpreter, whatever it was started with
        foreach ($own in @((Join-Path $dest '.venv\'), (Join-Path $dest 'python\'), (Join-Path $oldDest '.venv\'))) {
            if ($cmd.IndexOf($own, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $ours = $true }
        }
        if ($ours) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    }
    foreach ($p in $family) {
        $now = Get-CimInstance Win32_Process -Filter "ProcessId=$($p.ProcessId)" -ErrorAction SilentlyContinue
        if ($now -and $now.CreationDate -eq $p.CreationDate) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    }
    # Windows keeps an event session after the program that opened it was stopped.
    # Most often there is none, and logman says so; either answer is fine.
    foreach ($name in 'FirewallMate', 'ZeroTierSentinel') {
        $null = & (Join-Path $sys32 'logman.exe') stop "$name-connections-$($apps[0].Port)" -ets
    }
}

# ------------------------------------------- who can change what runs elevated
function Test-WritableByNonAdmins($path, [switch]$SwapOnly) {
    # True if an ordinary (unelevated) program could change what is in $path,
    # or if that cannot be ruled out. With -SwapOnly the question is narrower,
    # and is the one that matters for the folders above: could it replace what
    # is in $path with something else of the same name?
    try {
        if ([IO.Directory]::Exists($path)) { $item = New-Object IO.DirectoryInfo $path }
        else                               { $item = New-Object IO.FileInfo $path }
        $acl   = $item.GetAccessControl('Access, Owner')
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    } catch { return $true }                  # missing or unreadable: not known to be safe
    # An owner can always grant itself whatever the permissions leave out.
    if ($codeOwners -notcontains $owner) { return $true }
    # Write-type rights only. (Modify and FullControl include read bits, so
    # testing against them would flag every reader.) In hexadecimal because
    # that is how they are documented: WriteData 2, AppendData 4, Delete
    # 10000, DeleteSubdirectoriesAndFiles 40, ChangePermissions 40000,
    # TakeOwnership 80000, and the generic write and generic all rights that
    # inherit-only entries are stored with, 40000000 and 10000000.
    $mask = 0x500D0046
    # Creating something new beside what is there does not replace it; deleting
    # or renaming it (or changing the permissions to allow that) does.
    if ($SwapOnly) { $mask = 0x100D0040 }
    # the CREATOR OWNER placeholder stands for whoever makes a file later, and
    # the checks above already established who can
    $trusted = @($codeOwners) + 'S-1-3-0'
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if ($trusted -contains $rule.IdentityReference.Value) { continue }
        # an inherit-only entry says nothing about this folder itself
        if ($SwapOnly -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        if (([int]$rule.FileSystemRights -band $mask) -ne 0) { return $true }
    }
    return $false
}

function Test-AdminOnlyPath($path) {
    # True if only administrators can change $path: nobody else can write to
    # it, and nobody else can swap it, or any folder above it, for another.
    # (Checking only the last folder would pass C:\Tools\Python when C:\Tools
    # itself can be renamed by anyone.)
    try { $full = [IO.Path]::GetFullPath($path) } catch { return $false }
    if (Test-WritableByNonAdmins $full) { return $false }
    $parent = [IO.Path]::GetDirectoryName($full)
    while ($parent) {
        if (Test-WritableByNonAdmins $parent -SwapOnly) { return $false }
        $parent = [IO.Path]::GetDirectoryName($parent)
    }
    return $true
}

# ------------------------------------------------------------------- Python
function Clear-PythonEnvironment {
    # Variables that change what Python or pip loads or where pip downloads
    # from. OpenSSL, which pip uses, reads its own: OPENSSL_CONF can name a
    # library to load, and SSLKEYLOGFILE a file to write. LANGUAGE and the like
    # name a file that no Python with options starts with if it is damaged.
    # Removed from this process only; nothing is written to the registry.
    foreach ($name in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
        if ($name -match '^(PYTHON|PIP_|PY_PYTHON|CONDA_|SSL_CERT_|VIRTUAL_ENV$|__PYVENV_LAUNCHER__$|REQUESTS_CA_BUNDLE$|CURL_CA_BUNDLE$|OPENSSL_|SSLKEYLOGFILE$|LANGUAGE$|LC_|LANG$|TZ$)') {
            [Environment]::SetEnvironmentVariable($name, $null, 'Process')
        }
    }
    # Windows' own socket code, and programs started from here, find libraries by these.
    $windows = [Environment]::GetFolderPath('Windows')
    foreach ($name in 'SystemRoot', 'windir') { [Environment]::SetEnvironmentVariable($name, $windows, 'Process') }
    [Environment]::SetEnvironmentVariable('SystemDrive', $windows.Substring(0, 2), 'Process')
    [Environment]::SetEnvironmentVariable('ComSpec', (Join-Path $windows 'System32\cmd.exe'), 'Process')
}

function Get-PythonCandidates([switch]$IncludeUser) {
    # Every python.exe that Windows knows as installed, best first: the
    # versions this program is tested on (3.11 to 3.14), newest first, then
    # anything newer. Nothing is run to find this out. Without -IncludeUser
    # only places that administrators control are looked in: the all-users
    # registrations (both the 64-bit and the 32-bit view) and Program Files.
    # The "py" launcher and "python" on the PATH are deliberately not used:
    # both can be pointed anywhere by an ordinary program.
    $paths = New-Object Collections.ArrayList
    $hives = @(@('LocalMachine', 'Registry64'), @('LocalMachine', 'Registry32'))
    if ($IncludeUser) { $hives += ,@('CurrentUser', 'Default') }
    foreach ($hive in $hives) {
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive[0], $hive[1])
            $core = $base.OpenSubKey('SOFTWARE\Python\PythonCore')
            if (-not $core) { continue }
            foreach ($tag in $core.GetSubKeyNames()) {
                $install = $core.OpenSubKey("$tag\InstallPath")
                if (-not $install) { continue }
                $exe = [string]$install.GetValue('ExecutablePath')
                $dir = [string]$install.GetValue('')
                if (-not $exe -and $dir) { $exe = Join-Path $dir 'python.exe' }
                if ($exe) { [void]$paths.Add($exe) }
            }
        } catch { }
    }
    $folders = @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'))
    if ($IncludeUser) {
        $folders += Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Python'
    }
    foreach ($folder in $folders) {
        if (-not $folder -or -not [IO.Directory]::Exists($folder)) { continue }
        try {
            foreach ($pythonDir in [IO.Directory]::GetDirectories($folder, 'Python3*')) {
                [void]$paths.Add((Join-Path $pythonDir 'python.exe'))
            }
        } catch { }
    }

    $seen = @{}
    $order = 0
    $found = @()
    foreach ($exe in $paths) {
        try { $exe = [IO.Path]::GetFullPath($exe) } catch { continue }
        if ($seen.ContainsKey($exe.ToLowerInvariant()) -or -not [IO.File]::Exists($exe)) { continue }
        $seen[$exe.ToLowerInvariant()] = $true
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
        if ($version.FileMajorPart -ne 3 -or $version.FileMinorPart -lt 11) { continue }
        $found += [PSCustomObject]@{
            Exe    = $exe
            Minor  = $version.FileMinorPart
            Tested = [int]($version.FileMinorPart -le 14)
            Order  = $order++           # as found: 64-bit before 32-bit, all users before per-user
        }
    }
    return @($found | Sort-Object @{ Expression = 'Tested'; Descending = $true },
                                  @{ Expression = 'Minor';  Descending = $true },
                                  @{ Expression = 'Order';  Descending = $false })
}

function Test-PythonRuns($exe) {
    # -I: ignore the PYTHON* variables and the per-user site folder, and do
    # not look for modules in the current folder.
    # Not 3.10: a program on the account can get its own code loaded as it
    # starts, before anything of FirewallMate runs that could prevent it.
    $ErrorActionPreference = 'Continue'      # here only: anything on stderr must not count as a failure
    try {
        & $exe -I -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) and sys.maxsize > 2**32 else 1)" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}

function Get-VenvHome($venv) {
    # The folder of the Python an environment was built from, as it records it.
    try {
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $venv 'pyvenv.cfg'))) {
            if ($line -match '^\s*home\s*=\s*(.+?)\s*$') { return $matches[1].TrimEnd('\') }
        }
    } catch { }
    return ''
}

# ------------------------------------------------------------- state folder
# The next four functions are repeated, character for character, in
# harden.ps1, so that each script still works when it is the only one you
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

function Test-ReadByOthers($path, $user) {
    # Whether an account other than $user may read $path, and so may have kept
    # a copy of an access key in it. $true if that cannot be told.
    try {
        $mine = (New-Object Security.Principal.NTAccount $user).Translate([Security.Principal.SecurityIdentifier]).Value
        $acl = (New-Object IO.DirectoryInfo $path).GetAccessControl('Access')
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and
                @('S-1-5-18', 'S-1-5-32-544', $mine) -notcontains $rule.IdentityReference.Value) { return $true }
        }
        return $false
    } catch { return $true }
}

function Get-StateOwner($path) {
    # The SID of the account that a state folder belongs to: the one that may
    # read it. Only if the folder is locked down, so that an administrator has
    # said so; any account can make a task with our name. Nothing if the reader
    # is one of Windows' own groups, or an account that is gone.
    if (-not (Test-LockedDir $path)) { return '' }
    $found = @()
    $acl = (New-Object IO.DirectoryInfo $path).GetAccessControl('Access')
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $who = $rule.IdentityReference
        if ($rule.AccessControlType -ne 'Allow' -or $who.Value -notmatch '^S-1-(5-21|12-1)-') { continue }
        try { [void]$who.Translate([Security.Principal.NTAccount]); $found += $who.Value } catch { }
    }
    $found = @($found | Sort-Object -Unique)
    if ($found.Count -eq 1) { return $found[0] }
    return ''
}

function Remove-Keys($path) {
    # Another account may have kept a copy: these must open nothing any more.
    foreach ($name in 'api.key', 'helper.key', 'lists.key') { [IO.File]::Delete((Join-Path $path $name)) }
    Say 'another Windows account could read the access key until now, so a new one is made at the next start' 'Yellow'
}

function Protect-DataDir {
    # Re-applies the permissions to a folder Initialize-StateDir has accepted
    # or made, and makes everything inside inherit them.
    if (-not (Test-LockedDir $dataDir)) { throw "$dataDir is not locked down; refusing to use it" }
    try { [IO.Directory]::SetAccessControl($dataDir, (Get-LockedAcl $ForUser)) }
    catch { throw "could not lock down ${dataDir}: $($_.Exception.Message)" }
    # Everything inside drops its own permissions and inherits the folder's.
    # The folder is walked here, one entry at a time, and a link (junction or
    # symbolic link) is never followed or changed: "icacls /T" and
    # "takeown /R" follow them, and would re-permission whatever a link
    # planted in here points to.
    $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $files = @()
    $pending = New-Object Collections.Stack
    $pending.Push($dataDir)
    while ($pending.Count) {
        foreach ($entry in (New-Object IO.DirectoryInfo $pending.Pop()).GetFileSystemInfos()) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                Say "NOTE: $($entry.FullName) is a link; it was left alone and is not used." 'Yellow'
                continue
            }
            if ($entry -is [IO.DirectoryInfo]) { $inherit = New-Object Security.AccessControl.DirectorySecurity }
            else                               { $inherit = New-Object Security.AccessControl.FileSecurity }
            $inherit.SetAccessRuleProtection($false, $false)
            if ($isAdmin) { $inherit.SetOwner($admins) }
            try { $entry.SetAccessControl($inherit) }
            catch {
                # Not ours to change yet. An administrator can take it, this
                # one entry only; it has just been checked not to be a link.
                if (-not $isAdmin) { throw "could not reset permissions on $($entry.FullName): $($_.Exception.Message)" }
                & (Join-Path $sys32 'takeown.exe') /F $entry.FullName /A | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "could not take ownership of $($entry.FullName) (takeown exit $LASTEXITCODE)" }
                # Administrators own it now, and an owner may always rewrite
                # permissions - but may not name an owner again unless the
                # old permissions said so. So: permissions only this time.
                if ($entry -is [IO.DirectoryInfo]) { $inherit = New-Object Security.AccessControl.DirectorySecurity }
                else                               { $inherit = New-Object Security.AccessControl.FileSecurity }
                $inherit.SetAccessRuleProtection($false, $false)
                $entry.SetAccessControl($inherit)
            }
            if ($entry -is [IO.DirectoryInfo]) { $pending.Push($entry.FullName) } else { $files += $entry.FullName }
        }
    }
    # Prove it: a state file the dashboards cannot open means lost history.
    foreach ($f in $files) {
        try { [IO.File]::OpenRead($f).Dispose() }
        catch { throw "state file $(Split-Path $f -Leaf) cannot be read after setting permissions: $($_.Exception.Message)" }
    }
}

function Copy-History($fromDir, $toDir) {
    # Alert history from a folder that was not locked down is carried over as
    # data: the dashboards only ever display it. The access key, the trusted
    # list (which silences alerts) and the firewall undo log are NOT carried
    # over, because whoever could write that folder could have written them.
    # They could also have put a link there, to a file only administrators may
    # read, and the copy is readable by the installing account. A link can be
    # in any folder above, or appear after a check, so what counts is what was
    # read: only lines that are alerts or notes of this program are kept.
    # They may have been made up, so each is marked: at its end, because of two
    # values with the same name the last one counts.
    # Returns $true if a file was copied.
    $line = '^\{(?=.*"ts": ?")(?=.*"kind": ?")(?=.*"severity": ?"(critical|warning|info)").*\}$'
    $utf8 = New-Object Text.UTF8Encoding $false
    $copied = $false
    $most = 16MB                                            # the program caps it at 5 MB
    foreach ($name in 'events.jsonl', 'alerts.jsonl') {   # notes and alerts
        try {
            $from = New-Object IO.FileInfo (Join-Path $fromDir $name)
            $to = Join-Path $toDir $name
            if (-not $from.Exists -or [IO.File]::Exists($to)) { continue }
            if ($from.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }   # a link: not followed
            # What is read counts: it can grow, or become another file, after somebody asked its size
            $read = New-Object byte[] ($most + 1); $count = 0
            $stream = $from.OpenRead()
            try { while ($part = $stream.Read($read, $count, $read.Length - $count)) { $count += $part } }
            finally { $stream.Dispose() }
            if ($count -gt $most) { continue }
            $lines = $utf8.GetString($read, 0, $count).TrimStart([char]0xFEFF) -split '\r\n|\r|\n'
            $kept = @($lines -cmatch $line |
                ForEach-Object { $_.Substring(0, $_.Length - 1) + ', "unverified": true}' })
            if (-not $kept.Count) { continue }
            [IO.File]::WriteAllLines($to, [string[]]$kept, $utf8)
            $copied = $true
        } catch { }
    }
    return $copied
}

function Copy-OldState($fromDir, $toDir) {
    # Carries the state of ZeroTier Sentinel over. Only from a folder that is
    # locked down: then administrators alone can have written what is in it, and
    # the key, the trusted list and the undo logs are as good as they were. The
    # old folder is left as it is, so going back to the old version finds
    # everything as it was on the day of the change.
    # The access key goes last. A copy that was cut short has none, which is how
    # the next run knows to finish it. Returns how many files were copied.
    if (-not (Test-LockedDir $fromDir) -or -not (Test-LockedDir $toDir)) { return 0 }
    $files = @((New-Object IO.DirectoryInfo $fromDir).GetFiles() | Where-Object {
        -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        Sort-Object @{ Expression = { [int]($_.Name -eq 'api.key') } }, Name)
    $copied = 0
    foreach ($file in $files) {
        $to = Join-Path $toDir $file.Name
        if ([IO.File]::Exists($to)) { continue }
        # under another name first: a half-written file must not count as copied
        [IO.File]::Copy($file.FullName, "$to.copying", $true)
        [IO.File]::Move("$to.copying", $to)
        $copied++
    }
    return $copied
}

function Remove-OldProgram {
    # The old tasks and program folder. Its state folder stays, and its shortcuts
    # go when launch.ps1 first runs, without administrator rights.
    foreach ($t in @(Get-OldTasks)) {
        try { Unregister-ScheduledTask -TaskName $t -TaskPath '\' -Confirm:$false; Say "removed task      $t" 'DarkGray' }
        catch { Say "NOT removed: the task $t. Delete it in Task Scheduler, or two copies will start." 'Yellow' }
    }
    if ([IO.Directory]::Exists($oldDest)) {
        if (Test-AdminOnlyPath $oldDest) {
            # FirewallMate is in place, so a folder in use must not stop it.
            Remove-Soon $oldDest 'program'
        } else { Say "NOT removed: ordinary programs can change $oldDest. Delete it yourself." 'Yellow' }
    }
}

function Remove-Soon($path, $what) {
    # What a program had started outlives it for a moment and keeps its folder open, and
    # any program can hold a file open that it may read: ten seconds of patience, and then
    # it is said what stays. What comes after this must not be left out because of it.
    for ($try = 1; $try -le 20; $try++) {
        try { Remove-Tree $path; Say "removed $($what.PadRight(9)) $path" 'DarkGray'; return }
        catch {
            if ($try -eq 20) { Say "NOT removed completely: $path ($($_.Exception.Message)). Delete it yourself." 'Yellow' }
            else { Start-Sleep -Milliseconds 500 }
        }
    }
}

function Remove-Tree($path) {
    # Deletes a folder and what is in it. Only for folders that administrators
    # alone can write: elsewhere a folder could be swapped for a link between
    # the look and the delete. A link inside is removed as a link;
    # what it points to is left alone.
    $info = New-Object IO.DirectoryInfo $path
    if (-not $info.Exists) { return }
    if (-not ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        foreach ($entry in $info.GetFileSystemInfos()) {
            if ($entry -is [IO.DirectoryInfo]) { Remove-Tree $entry.FullName; continue }
            if (($entry.Attributes -band [IO.FileAttributes]::ReadOnly) -and
                -not ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $entry.Attributes = 'Normal' }
            $entry.Delete()
        }
    }
    $info.Delete()
}

function Move-Soon($from, $to) {
    # Windows moves no folder while a scanner has a file in it open.
    for ($i = 1; ; $i++) {
        try { [IO.Directory]::Move($from, $to); return } catch { if ($i -ge 40) { throw } }
        Start-Sleep -Milliseconds 250
    }
}

function Restore-Environment($venv) {
    # A new Python environment is made while the one before is set aside, as
    # .venv-old. It goes back if the new one was not finished, now or by a setup
    # that was cut off. The new one says itself that it was finished: whether the
    # old one could be deleted then says nothing, any program can hold a file open.
    $old = "$venv-old"
    if (-not [IO.Directory]::Exists($old)) { return }
    if ([IO.File]::Exists((Join-Path $venv 'setup-done'))) { try { Remove-Tree $old } catch { }; return }
    for ($i = 1; ; $i++) {
        try { Remove-Tree $venv; break } catch { if ($i -ge 40) { throw } }
        Start-Sleep -Milliseconds 250
    }
    Move-Soon $old $venv
}

function Install-Parts($src, $dest, [string[]]$parts) {
    # Everything is copied to a folder beside it first, and only then takes the
    # place of the old files: a copy that fails, on a full disk for example,
    # leaves the version before whole. Moved, and not written into the old
    # files: a new one would keep whatever permissions somebody once gave that.
    $new = Join-Path $dest 'new'
    $old = Join-Path $dest 'old'
    $done = @()
    try {
        Remove-Tree $new
        [void][IO.Directory]::CreateDirectory($new)
        foreach ($part in $parts) {
            Copy-Item -LiteralPath (Join-Path $src $part) -Destination (Join-Path $new $part) -Recurse -Force
        }
        Get-ChildItem -LiteralPath $new -Recurse -Directory -Filter '__pycache__' | Remove-Item -Recurse -Force
        Remove-Tree $old
        [void][IO.Directory]::CreateDirectory($old)
        foreach ($part in $parts) {
            $at = Join-Path $dest $part
            $done = @($part) + $done
            if (Test-Path -LiteralPath $at) { Move-Soon $at (Join-Path $old $part) }
            Move-Soon (Join-Path $new $part) $at
        }
    } catch {
        $why = $_
        foreach ($part in $done) {
            $at = Join-Path $dest $part
            try {
                # the last one may have gone only half of the way, or not at all
                if (-not (Test-Path -LiteralPath (Join-Path $new $part))) { Move-Soon $at (Join-Path $new $part) }
                if (-not (Test-Path -LiteralPath $at) -and (Test-Path -LiteralPath (Join-Path $old $part))) {
                    Move-Soon (Join-Path $old $part) $at
                }
            } catch { Write-Host "  $at could not be put back. The one before is in $old" }
        }
        try { Remove-Tree $new } catch { }
        # only if it is empty: what could not be put back is not deleted
        try { [IO.Directory]::Delete($old) } catch { }
        throw $why
    }
    foreach ($folder in $new, $old) { try { Remove-Tree $folder } catch { } }
}

function Get-OffRules([string]$file, [string]$key) {
    # A record of switched-off rules: the Firewall card's or harden.ps1's. One
    # that is there and cannot be read is said to be so, not taken for empty.
    $path = Join-Path $dataDir $file
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try {
        $all = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $all -or $all.PSObject.Properties.Name -notcontains $key) { throw 'not such a record' }
        return @($all.$key | Where-Object { $_ })
    } catch {
        Say "The record of firewall rules switched off with FirewallMate ($file) could not be read." 'Yellow'
        Say 'Some may still be off. Look for them in Windows Defender Firewall.' 'Yellow'
        return @()
    }
}

function Show-SwitchedOffRules {
    # Uninstalling never switches a firewall rule on: whether a rule is still
    # the one that was switched off is checked by the dashboard, and a rule
    # turned back on here unchecked could let in more than it did. So the
    # rules stay off, and this says which they are.
    $entries = @(Get-OffRules 'firewall-off.json' 'off')
    if (-not $entries.Count) { return }
    Say "$($entries.Count) firewall rule(s) switched off on the dashboard stay off:" 'Yellow'
    foreach ($entry in ($entries | Select-Object -First 30)) {
        $label = ([string]$entry.displayName) -replace '[^\x20-\x7E]', '?'
        if ($label.Length -gt 100) { $label = $label.Substring(0, 100) }
        Say "  $label" 'Yellow'
    }
    Say 'Switch them back on in Windows Defender Firewall if you want them.' 'Yellow'
    if (-not $Purge) { Say 'Or reinstall, and switch them on from the dashboard.' 'Yellow' }
}

function Show-HardenedRules {
    # The same for the rules harden.ps1 switched off. Its undo log is in the
    # state folder, so once that is gone "harden.ps1 -Undo" has nothing to go by.
    # Without -Purge only the script is gone, and a new install brings it back.
    $entries = @(Get-OffRules 'harden-log.json' 'disabled')
    if (-not $entries.Count) { return }
    Say "$($entries.Count) firewall rule(s) switched off by harden.ps1 stay off:" 'Yellow'
    foreach ($entry in ($entries | Select-Object -First 30)) {
        $label = ([string]$entry.displayName) -replace '[^\x20-\x7E]', '?'
        if ($label.Length -gt 100) { $label = $label.Substring(0, 100) }
        Say "  $label" 'Yellow'
    }
    if ($Purge) { Say 'harden.ps1 -Undo cannot restore them after this; use Windows Defender Firewall.' 'Yellow' }
    else { Say 'Reinstall to restore them with harden.ps1 -Undo, or use Windows Defender Firewall.' 'Yellow' }
}

function Get-RoamingFolder($account) {
    # The settings folder of $account. Not of whoever runs this: another
    # administrator may have approved it.
    try {
        $sid = (New-Object Security.Principal.NTAccount $account).Translate([Security.Principal.SecurityIdentifier]).Value
        $key = "Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
        $folder = [string](Get-ItemProperty -LiteralPath $key -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath
        if ($folder) { return (Join-Path $folder 'AppData\Roaming') }
    } catch { }
    return [Environment]::GetFolderPath('ApplicationData')
}

function Test-OurBlock($rule, $ip) {
    # The same question as in ztmon\block.py: did this program make the rule?
    if ([string]$rule.Name -clike 'FirewallMate-Block-*') { return $true }
    # Up to version 2.2.0 they had no mark, only a number that Windows gave
    # them. One of those counts if it still blocks this one address.
    if ([string]$rule.Name -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { return $false }
    if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Block') { return $false }
    $there = @(($rule | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress)
    $one = $two = $null
    return ($there.Count -eq 1 -and [Net.IPAddress]::TryParse([string]$there[0], [ref]$one) -and
            [Net.IPAddress]::TryParse([string]$ip, [ref]$two) -and $one.Equals($two))
}

function Remove-OurBlocks {
    $removed = 0
    $found = @(Get-NetFirewallRule -DisplayName 'FirewallMate Block *', 'ZTSentinel Block *' -ErrorAction SilentlyContinue)
    # and one of ours that somebody gave another name since: it still blocks
    $known = @($found | ForEach-Object { [string]$_.Name })
    $found += @(Get-NetFirewallRule -Name 'FirewallMate-Block-*' -ErrorAction SilentlyContinue | Where-Object { [string]$_.Name -notin $known })
    foreach ($rule in $found) {
        $name = [string]$rule.DisplayName
        if (Test-OurBlock $rule ($name -split ' ')[-1]) {
            $rule | Remove-NetFirewallRule -Confirm:$false
            $removed++
        } else {
            Say "NOT removed: the firewall rule $name. FirewallMate did not make it, or it was changed since." 'Yellow'
            Say 'Look at it in Windows Defender Firewall.' 'Yellow'
        }
    }
    if ($removed) { Say "removed $removed firewall block rule(s)" 'DarkGray' }
}

function Show-WhatStays {
    # Named, not deleted: these are where ordinary programs can write, and a
    # link planted there could turn a delete made with administrator rights
    # onto something else. Only a folder that the AI helper worked in, left when
    # it was ended while it was answering, goes if it is empty: of a link that
    # delete takes the link and nothing else.
    $left = @()
    foreach ($work in @([IO.Directory]::GetDirectories((Split-Path -Parent $dataDir), 'FirewallMate-ai-*'))) {
        if ($work -notmatch '-ai-[0-9a-f]{16}$') { continue }
        try { [IO.Directory]::Delete($work) } catch { $left += $work }
    }
    Say 'Not removed, because other programs can change these folders. Delete them yourself:' 'Yellow'
    foreach ($state in $dataDir, $oldDataDir) {
        foreach ($old in @([IO.Directory]::GetDirectories((Split-Path -Parent $state), "$(Split-Path -Leaf $state).set-aside-*"))) {
            Say "  $old  (an earlier state folder; can hold old alerts and an old access key)" 'Yellow'
        }
    }
    foreach ($work in $left) { Say "  $work  (a folder that the AI helper worked in)" 'Yellow' }
    Say "  %APPDATA%\FirewallMate  of $ForUser, if there (AI settings)" 'Yellow'
    Say "  %LOCALAPPDATA%\FirewallMate  of $ForUser, if there (the dashboards' browser profile)" 'Yellow'
    Say '  The same two with ZeroTierSentinel instead of FirewallMate, from version 1.6.0 and older.' 'Yellow'
    Say '  Shortcuts of version 2.0.0 and older on your own desktop, if there.' 'Yellow'
}

# ---------------------------------------------------------------- uninstall
if ($Uninstall) {
    Write-Host ''
    Say 'FirewallMate - uninstall' 'Cyan'
    # A folder that is a process's current one cannot be deleted, and this may have been started in the program's.
    [Environment]::CurrentDirectory = $sys32
    $ownUninstaller = Join-Path $dest 'unins000.exe'
    if (Test-Path -LiteralPath $ownUninstaller) {
        # Installed with the one-file installer: its own uninstaller also removes
        # the entry in Windows' list of apps, and does what is below by itself.
        # What it has to say goes to no window here, so that is said below too,
        # and which rules stay off while their record is still there.
        $how = @('/SILENT', '/SUPPRESSMSGBOXES')
        if ($Purge) { $how += '/PURGE'; Show-SwitchedOffRules; Show-HardenedRules }
        # -NoNewWindow so that Windows starts this very file: otherwise the account's settings can say what starts
        # an .exe. -Wait also waits for the copy of itself that the uninstaller goes on in.
        $run = Start-Process $ownUninstaller -ArgumentList $how -Wait -PassThru -NoNewWindow
        if ($run.ExitCode -ne 0) { throw "the uninstaller stopped with code $($run.ExitCode)" }
        if ($Purge) { Remove-OurBlocks }
    } else {
        Close-Windows
        Stop-Dashboards
        foreach ($t in @($guardTask) + @($apps | ForEach-Object { $_.Task }) + $listsTask + $advisorTask) {
            if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
                Unregister-ScheduledTask -TaskName $t -Confirm:$false
                Say "removed task      $t" 'DarkGray'
            }
        }
        foreach ($a in $apps) {
            $lnk = Join-Path $DesktopDir $a.Link
            if (-not (Test-Path -LiteralPath $lnk)) { continue }
            try { Remove-Item -LiteralPath $lnk -Force -ErrorAction Stop; Say "removed shortcut  $($a.Link)" 'DarkGray' }
            catch { Say "NOT removed: $lnk ($($_.Exception.Message)). Delete it yourself." 'Yellow' }
        }
        Remove-Item -LiteralPath 'HKLM:\SOFTWARE\Classes\AppUserModelId\FirewallMate' -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath 'HKLM:\SOFTWARE\FirewallMate running' -Recurse -Force -ErrorAction SilentlyContinue
        if ((Test-Path -LiteralPath $menuDir) -and (Test-AdminOnlyPath $menuDir)) { Remove-Soon $menuDir 'menu' }
        # The blocks before the program: if this fails, setup is still there to be run again.
        if ($Purge) { Remove-OurBlocks }
        if (Test-Path -LiteralPath $dest) { Remove-Soon $dest 'program' }
    }
    foreach ($name in 'FirewallMate', 'ZeroTierSentinel') {
        if (Test-Path -LiteralPath (Join-Path (Get-RoamingFolder $ForUser) "$name\claude-key.bin")) {
            Say "the Claude API key of $ForUser is still stored: delete %APPDATA%\$name\claude-key.bin there," 'Yellow'
            Say 'and delete the key itself in the Claude Console if you no longer need it' 'Yellow'
        }
    }
    if ($Purge) {
        Show-SwitchedOffRules
        Show-HardenedRules
        if (Test-LockedDir $dataDir) { Remove-Soon $dataDir 'state' }
        elseif (Test-Path -LiteralPath $dataDir) {
            Say "NOT removed: $dataDir is not locked down, so what is in it may be links. Delete it yourself." 'Yellow'
        }
        # what version 1.6.0 and older left behind, unless that program is still installed
        if (-not [IO.Directory]::Exists($oldDest) -and (Test-LockedDir $oldDataDir)) {
            Remove-Soon $oldDataDir 'state'
        }
        Show-WhatStays
    } else {
        Say ''
        Say "Kept your alert history and trusted list in $dataDir"
        Say 'The firewall blocks you added stay ACTIVE. Use -Uninstall -Purge to remove those too.'
        Show-SwitchedOffRules
        Show-HardenedRules
        Show-WhatStays
    }
    Write-Host ''
    Say 'Uninstalled.' 'Green'
    Write-Host ''
    if (-not $NoPause) { Read-Host '  Press Enter to close' | Out-Null }
    exit 0
}

# ------------------------------------------------------------------ install
Write-Host ''
Say 'FirewallMate - setup' 'Cyan'
Say "from        : $src"
Say "program     : $dest"
Say "state       : $dataDir"
Say "for account : $ForUser"
Write-Host ''

if ($env:OS -ne 'Windows_NT') { throw 'FirewallMate only runs on Windows.' }

# --- find Python ----------------------------------------------------------
# The dashboards run with administrator rights and load Python from wherever
# it is installed. So before any python.exe is even started here, its folder
# and every folder above it must be changeable by administrators only.
if (Test-Path -LiteralPath (Join-Path $dest 'unins000.exe')) {
    throw 'FirewallMate was installed with its one-file installer. Update it with the newer installer, or uninstall it first (Windows Settings, Installed apps).'
}
Clear-PythonEnvironment
$basePython = $null
$userPython = $false
$rejected = @()
foreach ($candidate in Get-PythonCandidates -IncludeUser:$AllowUserPython) {
    $exe = $candidate.Exe
    if (-not (Test-AdminOnlyPath (Split-Path -Parent $exe)) -or (Test-WritableByNonAdmins $exe)) {
        $rejected += $exe
        continue
    }
    if (Test-PythonRuns $exe) { $basePython = $exe; break }
}
if (-not $basePython -and $AllowUserPython) {
    foreach ($exe in $rejected) {
        if (Test-PythonRuns $exe) { $basePython = $exe; $userPython = $true; break }
    }
}
if (-not $basePython) {
    if ((Test-Path -LiteralPath (Join-Path $dest 'sentinel_app.py')) -or (Test-Path -LiteralPath (Join-Path $oldDest 'sentinel_app.py'))) {
        Say 'Nothing was changed. An older copy that is installed here stays open to security' 'Yellow'
        Say 'faults: a program on your account could get its own code loaded as administrator.' 'Yellow'
        Say 'To close them, install Python 3.11 or newer for all users and run setup again,' 'Yellow'
        Say 'or use the one-file installer, which brings its own Python.' 'Yellow'
        Write-Host ''
    }
    if ($rejected.Count -and -not $AllowUserPython) {
        Say 'Python was found, but only where ordinary programs can modify it:' 'Yellow'
        foreach ($exe in $rejected) { Say "    $exe" 'Yellow' }
        Say 'The dashboards run with administrator rights and load Python from there,' 'Yellow'
        Say 'so a program running as you could tamper with it to gain those rights.' 'Yellow'
        Write-Host ''
        throw 'No 64-bit Python that only administrators can change was found. Install Python 3.11 or newer (64-bit) from https://www.python.org/downloads/ and choose "Install for all users" (it then lives under C:\Program Files), then run setup again. To use the Python above regardless, run setup with -AllowUserPython.'
    }
    throw 'Python 3.11 or newer (64-bit), installed for all users, was not found. Install it from https://www.python.org/downloads/ and choose "Install for all users", then run setup again.'
}
Say "python      : $basePython"
if (Get-PythonCandidates -IncludeUser:$AllowUserPython | Where-Object { $_.Exe -eq $basePython -and -not $_.Tested }) {
    Say 'That Python is newer than those this program is tested on (3.11 to 3.14). If' 'Yellow'
    Say 'something does not work, install one of those for all users and run setup again.' 'Yellow'
}
if ($userPython) {
    Write-Host ''
    Say 'WARNING: that Python is installed where ordinary programs can modify it.' 'Yellow'
    Say 'The dashboards run with administrator rights and load Python from there,' 'Yellow'
    Say 'so a program running as you could tamper with it to gain those rights.' 'Yellow'
    Say 'Continuing because -AllowUserPython was given. For a clean install,' 'Yellow'
    Say 'reinstall Python with "Install for all users" (it then lives under' 'Yellow'
    Say 'C:\Program Files) and run setup again without that switch.' 'Yellow'
    Write-Host ''
}

# --- copy the program -----------------------------------------------------
$oldInstalled = [IO.Directory]::Exists($oldDest) -or @(Get-OldTasks).Count -gt 0
if ($oldInstalled) { Say 'ZeroTier Sentinel (the old name) is installed; it is being replaced.' 'Cyan' }
$oldInUse = Test-OldInUse
$updating = Test-OurTask 'FirewallMate'
$oldAlone = -not $updating -and @(Get-OldTasks).Count -gt 0
Close-Windows
# Whose it is. An update stays with whom the program belongs to, whoever runs it now.
$askedFor = $ForUser
$owner = ''
if ($oldInUse) { $owner = Get-StateOwner $oldDataDir }
if (-not $owner -and $updating) { $owner = Get-StateOwner $dataDir }
if ($owner -and $owner -ne (New-Object Security.Principal.NTAccount $ForUser).Translate([Security.Principal.SecurityIdentifier]).Value) {
    $ForUser = (New-Object Security.Principal.SecurityIdentifier $owner).Translate([Security.Principal.NTAccount]).Value
    Say "stays with  : $ForUser" 'Yellow'
}
Stop-Dashboards
New-Item -ItemType Directory -Force $dest | Out-Null
# Administrators own the install folder, whichever of them ran this. (Windows
# usually arranges that by itself; with User Account Control switched off it
# names the account instead, and the check below would then refuse.)
$destInfo = New-Object IO.DirectoryInfo $dest
$destAcl = $destInfo.GetAccessControl('Owner')
$destAcl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
$destInfo.SetAccessControl($destAcl)
if (-not (Test-AdminOnlyPath $dest)) {
    $loose = $true
    throw "$dest is writable by non-administrators; refusing to register an elevated task that runs from it."
}
if ((Resolve-Path $src).Path -ne (Resolve-Path $dest).Path) {
    $files = 'sentinel_app.py', 'sessions_app.py', 'fetch_lists.py', 'advisor.py', 'guard.py', 'launch.ps1',
             'restart.ps1', 'harden.ps1', 'setup.ps1', 'requirements.txt',
             'README.md', 'SECURITY.md', 'LICENSE' | Where-Object { Test-Path -LiteralPath (Join-Path $src $_) }
    Install-Parts $src $dest (@('ztmon', 'static', 'templates') + $files)
}
Say 'program files in place' 'Green'

# --- its own Python environment -------------------------------------------
# Python and pip unpack what they install through a temporary folder. The
# usual one is yours, and writable by every program you run; use one inside
# the install folder for as long as this takes.
$safeTemp = Join-Path $dest '.setup-tmp'
if (Test-Path -LiteralPath $safeTemp) { Remove-Tree $safeTemp }
New-Item -ItemType Directory -Force $safeTemp | Out-Null
$oldTemp = @($env:TEMP, $env:TMP)
$env:TEMP = $safeTemp
$env:TMP  = $safeTemp
try {
    $venv = Join-Path $dest '.venv'
    $venvPython = Join-Path $venv 'Scripts\python.exe'
    $venvOk = $false
    $rebuilding = $true
    Restore-Environment $venv          # if a setup was cut off
    $noPython = -not ([IO.File]::Exists("$(Get-VenvHome $venv)\python.exe") -and
                      [IO.Directory]::Exists((Join-Path $venv 'Lib\site-packages\flask')))
    # An environment built from a different Python (an earlier install may
    # have used a per-user one) is rebuilt, not reused.
    $sameBase = [string]::Equals((Get-VenvHome $venv), (Split-Path -Parent $basePython).TrimEnd('\'),
                                 [StringComparison]::OrdinalIgnoreCase)
    if ($sameBase -and (Test-Path -LiteralPath $venvPython)) { $venvOk = Test-PythonRuns $venvPython }
    if (-not $venvOk) {
        if (Test-Path -LiteralPath $venv) { Move-Soon $venv "$venv-old" }
        & $basePython -I -m venv --without-pip $venv
        if ($LASTEXITCODE -ne 0) { throw 'could not create the Python environment' }
    }
    # Python runs the line in a .pth file at every start, before the program.
    # This one drops the variables that would make OpenSSL load a library of
    # the caller's choosing; the -E and -s the tasks use do not cover those.
    # (See ztmon\clean_start.py. Not sitecustomize.py: the Python that the
    # environment is built from can have one of its own, which would win.)
    $sitePackages = Join-Path $venv 'Lib\site-packages'
    Copy-Item -LiteralPath (Join-Path $dest 'ztmon\clean_start.py') (Join-Path $sitePackages 'zts_clean_start.py') -Force
    [IO.File]::WriteAllText((Join-Path $sitePackages 'zts_clean_start.pth'), "import zts_clean_start`n")
    # pip only now, from the copy that comes with Python: it asks which Windows
    # this is, and without the lines above Python may start cmd.exe for that.
    if (-not (Test-Path -LiteralPath (Join-Path $sitePackages 'pip'))) {
        & $venvPython -I -m ensurepip --default-pip | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'could not add pip to the Python environment' }
    }
    Say 'installing dependencies (needs internet the first time)...'
    # Exactly the files that were tested, or nothing: every wheel must match a
    # SHA-256 recorded in requirements.txt, come from pypi.org, and be a wheel
    # (a source package would run its own build script as administrator).
    # --isolated and the empty configuration file keep out pip.ini files
    # (one of the places pip reads, C:\ProgramData\pip, can be created by any
    # account) and the PIP_* variables; nothing comes from a download cache.
    $env:PIP_CONFIG_FILE = 'nul'
    & $venvPython -I -m pip install --isolated --require-hashes --only-binary :all: --no-cache-dir `
        --index-url https://pypi.org/simple --disable-pip-version-check --no-input --quiet `
        -r (Join-Path $dest 'requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'pip could not install the dependencies - check your internet connection and run setup again' }
    [IO.File]::WriteAllText((Join-Path $venv 'setup-done'), '')
    $rebuilding = $noPython = $false
    Restore-Environment $venv          # it is finished, so this deletes the one before
} finally {
    $env:TEMP = $oldTemp[0]
    $env:TMP  = $oldTemp[1]
    [Environment]::SetEnvironmentVariable('PIP_CONFIG_FILE', $null, 'Process')
    try { Remove-Tree $safeTemp } catch { }
}
Say 'python environment ready' 'Green'
Close-Windows           # once more: the version before may not have known how

# --- state folder ---------------------------------------------------------
if ($oldInUse -and (Test-LockedDir $oldDataDir) -and (Test-LockedDir $dataDir) -and
    [IO.File]::Exists((Join-Path $dataDir 'api.key'))) {
    # Both have been used, and the old program was the one in use until now.
    Say 'ZeroTier Sentinel was the one used last, so its history, trusted list and' 'Yellow'
    Say "settings count now. Those of FirewallMate were moved to $(Move-Aside $dataDir)" 'Yellow'
}
$aside = Initialize-StateDir $dataDir $ForUser
# asked before the keys go: a folder in use takes nothing old over
$used = [IO.File]::Exists((Join-Path $dataDir 'api.key'))
if (Test-ReadByOthers $dataDir $ForUser) { Remove-Keys $dataDir }
Protect-DataDir
if (-not $used) {
    $count = Copy-OldState $oldDataDir $dataDir
    if ($count) { Say "carried over $count file(s) from ZeroTier Sentinel: history, trusted list, access key and settings" 'Green' }
    if ($count -and (Test-ReadByOthers $oldDataDir $ForUser)) { Remove-Keys $dataDir }
}
if ($aside) {
    Say "NOTE: $dataDir already existed and was not locked down, so nothing in" 'Yellow'
    Say 'it could be trusted: any program could have put an access key or a' 'Yellow'
    Say "trusted list there. It was moved to $aside" 'Yellow'
    Say 'and a new, empty folder was created. The trusted list starts empty.' 'Yellow'
}
# Places ordinary programs can write: the folder just moved aside, and the
# download folder (an earlier version kept its state there).
$carryFrom = @()
if ($aside) { $carryFrom += $aside }
if ($oldInUse -and -not (Test-LockedDir $oldDataDir)) { $carryFrom += $oldDataDir }
$carryFrom += Join-Path $src 'data'
foreach ($from in $carryFrom) {
    if (Copy-History $from $dataDir) {
        Say "carried over the alert history from $from, marked as unverified: others could write there" 'DarkGray'
    }
}
Protect-DataDir   # re-apply so carried-over files inherit the locked-down ACL

# --- scheduled tasks and shortcuts ----------------------------------------
# Whoever had the advisor task, the old one or this, gets it anew.
if ((Test-OurTask 'ZeroTier Sentinel Advisor') -or (Test-OurTask $advisorTask)) { $Advisor = $true }
foreach ($t in @($apps | ForEach-Object { $_.Task }) + $listsTask + $guardTask + $advisorTask) { Remove-ForeignTask $t }
$shell = New-Object -ComObject WScript.Shell
[void][IO.Directory]::CreateDirectory($menuDir)
foreach ($a in $apps) {
    # Runs elevated, in your interactive session, with no UAC prompt per launch.
    $action = New-ScheduledTaskAction -Execute $pythonw `
        -Argument "$pythonFlags `"$(Join-Path $dest $a.Script)`" --port $($a.Port)" `
        -WorkingDirectory $dest
    $principal = New-ScheduledTaskPrincipal -UserId $ForUser -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -MultipleInstances IgnoreNew -StartWhenAvailable `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    $params = @{
        TaskName = $a.Task; Action = $action; Principal = $principal
        Settings = $settings; Description = $a.Desc; Force = $true
    }
    if ($a.AutoStart -and -not $NoAutoStart) {
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $ForUser
        $trigger.Delay = 'PT30S'      # let the desktop settle before polling starts
        $params.Trigger = $trigger
    }
    $new = -not (Get-ScheduledTask -TaskName $a.Task -TaskPath '\' -ErrorAction SilentlyContinue)
    Register-ScheduledTask @params | Out-Null
    if ($new) { $registered += $a.Task }
    Assert-OurTask $a.Task
    $auto = 'on demand'
    if ($params.ContainsKey('Trigger')) { $auto = 'starts at sign-in' }
    Say "task      $($a.Task.PadRight(26)) port $($a.Port)  ($auto)" 'Green'

    foreach ($folder in $DesktopDir, $menuDir) {
        $lnk = $shell.CreateShortcut((Join-Path $folder $a.Link))
        $lnk.TargetPath = $psExe
        $lnk.Arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$(Join-Path $dest 'launch.ps1')`" -App $($a.Key)"
        $lnk.WorkingDirectory = $dest
        $lnk.IconLocation = Join-Path $dest "static\$($a.Icon)"
        $lnk.Description = $a.Desc
        $lnk.WindowStyle = 7       # start minimised; the browser window is the UI
        $lnk.Save()
    }
    Say "shortcut  $($a.Link)" 'Green'
}

# --- the part that downloads patterns and threat lists: unelevated, on demand
# It does nothing until the dashboard starts it: for the detection patterns once
# a day unless the owner switched that off, for the lists only after a yes.
$action = New-ScheduledTaskAction -Execute $pythonw `
    -Argument "$pythonFlags `"$(Join-Path $dest 'fetch_lists.py')`" --port $($apps[0].Port)" -WorkingDirectory $dest
$principal = New-ScheduledTaskPrincipal -UserId $ForUser -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -MultipleInstances IgnoreNew
if (-not (Get-ScheduledTask -TaskName $listsTask -TaskPath '\' -ErrorAction SilentlyContinue)) { $registered += $listsTask }
Register-ScheduledTask -TaskName $listsTask -Action $action -Principal $principal -Settings $settings -Force `
    -Description 'Downloads the threat lists when FirewallMate asks for them (runs without admin rights)' | Out-Null
Assert-OurTask $listsTask
Say "task      $($listsTask.PadRight(26)) (unelevated, on demand)" 'Green'

# --- the guard: starts FirewallMate again if it was ended or stands still ---
# Not where FirewallMate is not to start by itself.
if ($NoAutoStart) {
    if (Get-ScheduledTask -TaskName $guardTask -TaskPath '\' -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $guardTask -TaskPath '\' -Confirm:$false
    }
} else {
    $action = New-ScheduledTaskAction -Execute $pythonw `
        -Argument "$pythonFlags `"$(Join-Path $dest 'guard.py')`"" -WorkingDirectory $dest
    $principal = New-ScheduledTaskPrincipal -UserId $ForUser -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -MultipleInstances IgnoreNew -StartWhenAvailable
    $trigger = New-ScheduledTaskTrigger -Once -At ([datetime]'2026-01-01') -RepetitionInterval (New-TimeSpan -Minutes 5)
    if (-not (Get-ScheduledTask -TaskName $guardTask -TaskPath '\' -ErrorAction SilentlyContinue)) { $registered += $guardTask }
    Register-ScheduledTask -TaskName $guardTask -Action $action -Principal $principal `
        -Settings $settings -Trigger $trigger -Force `
        -Description 'Starts FirewallMate again if it was ended or stands still, and does nothing else' | Out-Null
    Assert-OurTask $guardTask
    Say "task      $($guardTask.PadRight(26)) (every five minutes)" 'Green'
}

# --- optional AI advisor: an ordinary, unelevated task ---------------------
if ($Advisor) {
    $action = New-ScheduledTaskAction -Execute $pythonw `
        -Argument "$pythonFlags `"$(Join-Path $dest 'advisor.py')`"" -WorkingDirectory $dest
    $principal = New-ScheduledTaskPrincipal -UserId $ForUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $ForUser
    $trigger.Delay = 'PT2M'
    if (-not (Get-ScheduledTask -TaskName $advisorTask -TaskPath '\' -ErrorAction SilentlyContinue)) { $registered += $advisorTask }
    Register-ScheduledTask -TaskName $advisorTask -Action $action -Principal $principal `
        -Settings $settings -Trigger $trigger -Force `
        -Description 'Optional AI second opinion on FirewallMate findings (runs without admin rights)' | Out-Null
    Assert-OurTask $advisorTask
    Say "task      $($advisorTask.PadRight(26)) (unelevated, starts at sign-in)" 'Green'
    Say '          choose an AI on the dashboard, under Set up the AI' 'DarkGray'
}

# The name and picture Windows shows on the notifications
$toastKey = 'HKLM:\SOFTWARE\Classes\AppUserModelId\FirewallMate'
New-Item -Path $toastKey -Force | Out-Null
Set-ItemProperty -LiteralPath $toastKey -Name DisplayName -Value 'FirewallMate'
Set-ItemProperty -LiteralPath $toastKey -Name IconUri -Value (Join-Path $dest 'static\sentinel.ico')

if ($oldInstalled) {
    Remove-OldProgram
    $oldInUse = $oldAlone = $false
}

if ($ForUser -ne $askedFor) {
    Write-Host ''
    Say "NOTE: FirewallMate stays with $ForUser. It watches while that account is" 'Yellow'
    Say "signed in, and only that account can open it. To give it to $askedFor," 'Yellow'
    Say 'uninstall it first and then install it again.' 'Yellow'
}

$isAdminAccount = $false
try {
    $isAdminAccount = [bool](Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop |
        Where-Object { $_.Name -eq $ForUser })
} catch { $isAdminAccount = $true }   # cannot tell (domain, older Windows): do not nag
if (-not $isAdminAccount) {
    Write-Host ''
    Say "NOTE: $ForUser is not an administrator, so the dashboards will run without" 'Yellow'
    Say 'admin rights and cannot read sign-in history or change the firewall.' 'Yellow'
}

try {
    Set-OnPurpose 'started'
    Start-ScheduledTask -TaskName 'FirewallMate' -ErrorAction Stop
    # Windows says only that it was asked, not how the program fares, nor whether that account is signed in.
    Write-Host ''
    Say 'Windows was asked to start FirewallMate.' 'Cyan'
    if ($ForUser -eq $askedFor) { Say 'Open it with its shortcut to see whether it watches this PC.' 'Cyan' }
} catch {
    Write-Host ''
    Say "Could not start FirewallMate automatically: $($_.Exception.Message)" 'Yellow'
}
# Setup stopped the advisor along with everything else; start it again rather
# than leave it off until the next sign-in. With no provider chosen it exits.
if (Test-OurTask $advisorTask) {
    try { Start-ScheduledTask -TaskName $advisorTask } catch { }
}

Write-Host ''
Say 'Done. Two shortcuts are on your desktop and in the Start menu:' 'Green'
Say '"FirewallMate" shows who is reaching in; "Active Sessions" shows who is signed in.'
if ($oldInstalled) {
    Say "ZeroTier Sentinel was replaced. Its old state is still in $oldDataDir,"
    Say 'in case you want to go back; -Uninstall -Purge deletes that too.'
}
Say 'You can delete what you downloaded - the installed copy does not use it.'
Write-Host ''
if (-not $NoPause) { Read-Host '  Press Enter to close' | Out-Null }
