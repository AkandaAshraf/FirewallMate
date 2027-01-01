<#
  launch.ps1 - opens a dashboard.

  Starts the scheduled task if the dashboard is not already up, waits for it
  to answer, then opens it in a browser window of its own (a separate browser
  profile, isolated from your everyday browsing).

  The dashboard only answers a browser that has signed in. This script reads
  the access key from the state folder - which only your account and
  administrators can read - and uses it twice, without ever sending it:

  1. it asks whatever is listening on the port to prove that it holds the
     same key (a random number goes out, a keyed hash of it must come back).
     If the proof is wrong, another program has the port: the script says so
     and stops, and that program is sent nothing;
  2. it makes a one-time sign-in ticket from the key and opens the browser
     with that. The ticket works once, for a minute, on this port only.
#>
[CmdletBinding()]
param(
    [ValidateSet('sentinel', 'sessions')]
    [string]$App = 'sentinel',
    [switch]$NoBrowser
)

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
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$cfg = @{
    sentinel = @{ Port = 5055; Task = 'FirewallMate';        Title = 'FirewallMate' }
    sessions = @{ Port = 5056; Task = 'FirewallMate Active Sessions';  Title = 'Active Sessions' }
}[$App]

$port = $cfg.Port

# Same rule as ztmon/core.py: an installed copy keeps state in ProgramData, a
# checkout keeps it beside the code. ZTSENTINEL_DATA moves a checkout's state
# and is ignored by an installed copy, whose key must come from the folder
# setup locked down and from nowhere a stray environment variable points.
function Get-DataDir {
    foreach ($pf in @([Environment]::GetFolderPath('ProgramFiles'),
                      [Environment]::GetFolderPath('ProgramFilesX86'), $env:ProgramW6432)) {
        if ($pf -and ($root.TrimEnd('\') + '\').StartsWith($pf.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
            return (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FirewallMate')
        }
    }
    if ($env:ZTSENTINEL_DATA) { return $env:ZTSENTINEL_DATA }
    return (Join-Path $root 'data')
}

function Show-Message($text, $title, $icon) {
    [void][Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
    [Windows.Forms.MessageBox]::Show($text, $title, 'OK', $icon) | Out-Null
}

# The access key, or nothing if it is missing, unreadable or not a key.
function Read-AccessKey {
    param([string]$Path)
    try {
        $text = (Get-Content -LiteralPath $Path -Raw -ErrorAction Stop).Trim()
        if ($text -cmatch '^[A-Za-z0-9_-]{32,}$') { return $text }
    } catch { }
    return $null
}

function New-Nonce {
    $bytes = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Get-HmacHex {
    param([string]$Key, [string]$Message)
    $mac = New-Object Security.Cryptography.HMACSHA256 (, [Text.Encoding]::UTF8.GetBytes($Key))
    try {
        return -join ($mac.ComputeHash([Text.Encoding]::UTF8.GetBytes($Message)) | ForEach-Object { $_.ToString('x2') })
    } finally { $mac.Dispose() }
}

# Windows says no to one request for a port now and then, although thousands are free (ztmon/again.py).
function Test-NoPort {
    param($Problem)
    for ($why = $Problem.Exception; $why; $why = $why.InnerException) {
        if ($why -is [Net.Sockets.SocketException] -and (10048, 10055) -contains $why.ErrorCode) { return $true }
    }
    return $false
}

# What is listening on the port: 'free' (nothing), 'ours' (a dashboard that
# proved it holds the key) or 'stranger' (anything else). Only a random number
# is sent - no key, no ticket, no cookie - so asking a stranger costs nothing.
function Test-Dashboard {
    param([int]$Port, [string]$Key, [int]$TimeoutMs = 4000)
    for ($try = 1; $try -le 5; $try++) {
        $found = Read-Dashboard -Port $Port -Key $Key -TimeoutMs $TimeoutMs
        if ($found -ne 'again') { return $found }
        Start-Sleep -Milliseconds (50 * $try)
    }
    return 'stranger'
}

# One try of it. Also 'again': Windows had no port for the question.
function Read-Dashboard {
    param([int]$Port, [string]$Key, [int]$TimeoutMs)
    try {
        $probe = New-Object Net.Sockets.TcpClient
        try { $probe.Connect('127.0.0.1', $Port) } finally { $probe.Close() }
    } catch { if (Test-NoPort $_) { return 'again' }; return 'free' }
    if (-not $Key) { return 'stranger' }      # without the key nothing can be proved
    $nonce = New-Nonce
    $answer = ''
    try {
        $req = [Net.HttpWebRequest]::Create("http://127.0.0.1:$Port/hello?n=$nonce")
        $req.Proxy = $null                    # loopback, never through a proxy
        $req.AllowAutoRedirect = $false
        $req.KeepAlive = $false
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        # One time limit for the whole answer: the two above are for each read,
        # so a byte now and then would keep this waiting for minutes.
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $asked = $req.GetResponseAsync()
        if (-not $asked.Wait($TimeoutMs)) { $req.Abort(); return 'stranger' }
        $resp = $asked.Result
        try {
            if ([int]$resp.StatusCode -ne 200) { return 'stranger' }
            $stream = $resp.GetResponseStream()
            $buffer = New-Object byte[] 65
            $count = 0
            while ($count -lt $buffer.Length) {
                $left = $TimeoutMs - [int]$clock.ElapsedMilliseconds
                if ($left -le 0) { $req.Abort(); return 'stranger' }
                $part = $stream.ReadAsync($buffer, $count, $buffer.Length - $count)
                if (-not $part.Wait($left)) { $req.Abort(); return 'stranger' }
                if ($part.Result -eq 0) { break }
                $count += $part.Result
            }
            $answer = [Text.Encoding]::ASCII.GetString($buffer, 0, $count).Trim()
        } finally { $resp.Close() }
    } catch { if (Test-NoPort $_) { return 'again' }; return 'stranger' }
    if ($answer -ceq (Get-HmacHex -Key $Key -Message "zts-hello|$Port|$nonce")) { return 'ours' }
    return 'stranger'
}

# A one-time sign-in ticket: <milliseconds>.<nonce>.<keyed hash of both and the port>
function New-Ticket {
    param([int]$Port, [string]$Key)
    $ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $nonce = New-Nonce
    return "$ms.$nonce." + (Get-HmacHex -Key $Key -Message "zts-ticket|$Port|$ms|$nonce")
}

$keyFile = Join-Path (Get-DataDir) 'api.key'
$key = Read-AccessKey -Path $keyFile

# 1. bring the dashboard up if nothing is listening
$state = Test-Dashboard -Port $port -Key $key
if ($state -eq 'free') {
    try {
        Start-ScheduledTask -TaskName $cfg.Task -ErrorAction Stop
    } catch {
        Show-Message ("The scheduled task '$($cfg.Task)' is not there, or was switched off.`n`n" +
            "Right-click setup.ps1 and choose 'Run with PowerShell' to finish installing.") `
            'FirewallMate - setup needed' 'Warning'
        exit 1
    }
    # The app writes the key on its first start, so keep looking for it too.
    $deadline = (Get-Date).AddSeconds(45)
    do {
        Start-Sleep -Milliseconds 500
        if (-not $key) { $key = Read-AccessKey -Path $keyFile }
        $state = Test-Dashboard -Port $port -Key $key
    } while ($state -ne 'ours' -and (Get-Date) -lt $deadline)
}

if ($state -eq 'free') {
    Show-Message ("$($cfg.Title) did not start within 45 seconds.`n`n" +
        "Check Task Scheduler for '$($cfg.Task)', or run restart.ps1. If this comes again, Windows may have " +
        "set port $port aside for Hyper-V, WSL or Docker; restarting the PC often helps.") `
        'FirewallMate - start failed' 'Error'
    exit 1
}

if ($state -ne 'ours' -and -not $key) {
    Show-Message ("The access key could not be read from`n$keyFile`n`n" +
        "Without it this shortcut cannot tell whether the program on port $port is the " +
        "dashboard, so nothing was opened. If FirewallMate belongs to a different Windows " +
        "account, sign in as that one. To change whose it is, uninstall it and install it again.") `
        'FirewallMate - locked' 'Warning'
    exit 1
}

$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
# Whether somebody gave them to this script alone ("Run as administrator"), so that the account's
# other programs do not have them. Not so without Windows' prompts, nor for the built-in Administrator,
# who gets prompts only if a second setting says so.
$prompts = 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$builtIn = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -like '*-500'
$lent = $isAdmin -and (0 -ne [Microsoft.Win32.Registry]::GetValue($prompts, 'EnableLUA', 1)) -and
    (-not $builtIn -or (1 -eq [Microsoft.Win32.Registry]::GetValue($prompts, 'FilterAdministratorToken', 0)))

# 2. never hand anything to a listener that could not prove it is the dashboard
if ($state -ne 'ours') {
    # ztmon/open.py asks again, and can tell whether it is another program or
    # FirewallMate that does not answer, and whether alerts still come.
    $teller = Join-Path $root '.venv\Scripts\pythonw.exe'
    # Not with rights of its own: what starts an .exe can be said in the account's settings
    if (-not $NoBrowser -and -not $lent -and [IO.File]::Exists($teller)) {
        try {
            Start-Process -FilePath $teller -ArgumentList "-E -s -m ztmon.open $App" -WorkingDirectory $root
            exit 0
        } catch { }
    }
    Show-Message ("The dashboard was not opened.`n`n" +
        "Something is listening on 127.0.0.1:$port that could not prove that it holds the access key: " +
        "another program, or $($cfg.Title) itself, if it does not answer now.`n`n" +
        "Use this shortcut again in a minute. If this comes again, look which program has the port " +
        "(netstat -ano | findstr :$port shows its process id) and close it, or restart the PC.") `
        'FirewallMate - port in use' 'Error'
    exit 1
}

if ($NoBrowser) { exit 0 }

# The shortcuts of an earlier version on this account's own desktop. Here and
# not in setup.ps1: that has administrator rights, and any program of the account
# can say where its desktop is. Only once the ones on the shared desktop are
# there, and only those that start this script. (ztmon/open.py: tidy_desktop.)
$shared = [Environment]::GetFolderPath('CommonDesktopDirectory')
if (-not $isAdmin -and [IO.File]::Exists((Join-Path $shared 'FirewallMate.lnk'))) {
    foreach ($name in 'ZeroTier Sentinel.lnk', 'Active Sessions.lnk', 'FirewallMate.lnk') {
        try {
            $link = Join-Path ([Environment]::GetFolderPath('Desktop')) $name
            if ([IO.File]::Exists($link)) {
                # its text is in two bytes a letter: without the empty ones it reads as plain letters
                $made = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($link)).Replace("`0", '')
                if ($made -match 'launch\.ps1') { [IO.File]::Delete($link) }
            }
        } catch { }
    }
}

# ztmon/open.py does the rest where it can: it leaves one window for each
# dashboard, and brings a signed-in one to the front. It asks for the proof and
# makes the ticket by itself, so nothing is handed over. Without it a new
# window is opened here, whatever is open already.
$pythonw = Join-Path $root '.venv\Scripts\pythonw.exe'
if (-not $lent -and [IO.File]::Exists($pythonw)) {
    try {
        $env:Path, $env:PATHEXT = $usual        # for the browser, and what the owner opens from it
        Start-Process -FilePath $pythonw -ArgumentList "-E -s -m ztmon.open $App" -WorkingDirectory $root
        exit 0
    } catch { }
}

# 3. sign the browser in with a ticket. The key itself never leaves this script.
$url = "http://127.0.0.1:$port/?t=" + (New-Ticket -Port $port -Key $key)

# 4. open in a browser profile reserved for these dashboards
# Where to look is asked of Windows, not of variables that any program can set.
# Somebody may start the shortcut as administrator: then a browser in the
# account's own folder, which any program of theirs can replace, is not used.
$own = [Environment]::GetFolderPath('LocalApplicationData')
# A new folder each time: in an old one the browser may have stored pages of another program that had the port
# for a while. ztmon/open.py removes the ones that are left.
$profileDir = Join-Path $own ('FirewallMate\' + @{ sentinel = 'browser-'; sessions = 'browser-sessions-' }[$App] +
    [Guid]::NewGuid().ToString('N').Substring(0, 8))
$places = @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'))
if (-not $isAdmin) { $places += $own }
$browsers = foreach ($program in 'BraveSoftware\Brave-Browser\Application\brave.exe', 'Google\Chrome\Application\chrome.exe',
                                 'Chromium\Application\chrome.exe', 'Microsoft\Edge\Application\msedge.exe') {
    foreach ($place in $places) { if ($place) { Join-Path $place $program } }
}
$exe = $browsers | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

if ($lent) {
    # a browser takes its settings and extensions from places that any program of the account can write to
    Show-Message ("FirewallMate is running, but this was started with administrator rights, and a browser " +
        "must not have those. So nothing was opened. Open FirewallMate with a double-click on its shortcut.") `
        'FirewallMate - not opened' 'Warning'
    exit 1
}
if (-not $exe -and $isAdmin) {
    # nor the usual browser: which one that is, any program of the account can set
    Show-Message ("No browser was found that is safe to start with administrator rights, so " +
        "nothing was opened. Use the shortcut without administrator rights.") `
        'FirewallMate - not opened' 'Warning'
    exit 1
}

$env:Path, $env:PATHEXT = $usual
if ($exe) {
    Start-Process -FilePath $exe -ArgumentList @(
        "--user-data-dir=`"$profileDir`"",
        "--app=$url",
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-background-networking',
        '--window-size=1500,980'
    )
} else {
    # No Chromium-family browser: fall back to whatever the system default is.
    # That browser keeps the address in its history and may sync it, which is
    # harmless here: the address holds a ticket, not the key. The ticket is
    # spent by this first visit and expires after a minute regardless, and the
    # dashboard answers it with a redirect to the bare address. What the
    # browser is left holding is a session cookie that dies with the
    # dashboard process.
    Start-Process $url
}
