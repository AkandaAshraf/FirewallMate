<#
  restart.ps1 - stop both dashboards cleanly and start them again.

  A clean stop-kill-start is the quickest way back to a known-good state when
  a dashboard is stuck, and this reports whether the first collector pass
  actually succeeded instead of leaving you to guess from a blank page.

  Note on process counts: the Python environment's pythonw.exe is a launcher
  that starts a child interpreter, so ONE dashboard shows up as TWO pythonw.exe
  processes. Two per dashboard is correct, not a duplicate.
#>
[CmdletBinding()]
param(
  [switch]$StopOnly,
  # The sessions dashboard is on-demand by design; -All starts it too.
  [switch]$All,
  # Set by the script itself for the window it opens.
  [switch]$OwnWindow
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
# The window this script opened for itself closes when it ends, so an error in
# it waits to be read.
trap {
  if ($OwnWindow) { Write-Host "`n$_" -ForegroundColor Red; try { $null = Read-Host "`nPress Enter to close" } catch { }; exit 1 }
  break
}
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# A 32-bit PowerShell is told other folders than the 64-bit programs use.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
  throw 'This is the 32-bit PowerShell. Please use "Windows PowerShell" without "(x86)" in its name.'
}

# Started from PowerShell 7 (whose own modules were just taken off the path), it
# starts again in Windows PowerShell as well: without the commands for tasks it
# would end FirewallMate and could not start it.
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -or $PSVersionTable.PSVersion.Major -gt 5) {
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  if ($StopOnly) { $argList += '-StopOnly' }
  if ($All)      { $argList += '-All' }
  # Where Windows is, asked of Windows: %SystemRoot% can be set by any program
  # running as you, and what is started here gets administrator rights.
  $psExe = Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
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

# Same rule as launch.ps1 and ztmon/core.py. An installed copy ignores
# ZTSENTINEL_DATA: this script runs elevated and sends the access key, so the
# key must come from the folder setup locked down.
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
# is sent - never the key - so asking a stranger costs nothing. The same
# function as in launch.ps1.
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
    $req.Proxy = $null                      # loopback, never through a proxy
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

# The key alone proves little: every program of your account can read it. So FirewallMate also writes down which process
# has the port, where only administrators can write (ztmon\alive.py). Nothing written down is not held against it.
function Test-Holder {
  param([int]$Port, [string]$Said)
  if (-not $Said) { return $true }
  $there = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
      Where-Object { $_.LocalAddress -eq '127.0.0.1' } | ForEach-Object { $_.OwningProcess } | Select-Object -Unique)
  foreach ($id in $there) {
    $process = Get-Process -Id $id -ErrorAction SilentlyContinue
    if (-not $process -or "$id $($process.StartTime.ToFileTimeUtc())" -ne $Said) { return $false }
  }
  return $there.Count -gt 0
}

$tasks = 'FirewallMate', 'FirewallMate Active Sessions'

# Else the guard would start it again within five minutes, and the next start would say that it was ended
# (ztmon\alive.py). 'owner' counts until the next sign-in.
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\FirewallMate running', $true)
if ($key) {
  $key.SetValue('why', $(if ($StopOnly) { 'owner' } else { 'setup' }))
  $key.SetValue('stopped', [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
  $key.Close()
}

foreach ($t in $tasks) {
  try { Stop-ScheduledTask -TaskName $t -ErrorAction Stop; Write-Host "stopped task  $t" }
  catch { Write-Host "task not running: $t" -ForegroundColor DarkGray }
}
Start-Sleep -Seconds 2

# Kill leftovers. Match on this folder in the command line, so a pythonw.exe
# belonging to anything else on the machine is never touched.
$killed = 0
foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" -ErrorAction SilentlyContinue)) {
  $cmd = [string]$p.CommandLine
  if ($cmd -and $cmd.IndexOf($root, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
      ($cmd -like '*sentinel_app.py*' -or $cmd -like '*sessions_app.py*')) {
    Write-Host ("killed PID {0}" -f $p.ProcessId) -ForegroundColor Yellow
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    $killed++
  }
}
Write-Host "cleaned up $killed leftover process(es)"

if ($StopOnly) {
  Write-Host "`nBoth dashboards are stopped. FirewallMate starts again at your next sign-in." -ForegroundColor Cyan
  Read-Host "Press Enter to close"
  return
}

Start-Sleep -Seconds 2
# The restart is over: what ends FirewallMate from here on is told
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\FirewallMate running', $true)
if ($key) {
  $key.SetValue('why', 'started')
  $key.SetValue('stopped', [string][DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
  $key.Close()
}
Start-ScheduledTask -TaskName 'FirewallMate'
Write-Host "started  FirewallMate (port 5055)" -ForegroundColor Green
if ($All) {
  Start-ScheduledTask -TaskName 'FirewallMate Active Sessions'
  Write-Host "started  FirewallMate Active Sessions (port 5056)" -ForegroundColor Green
}

# The first pass audits firewall rules, which is the slow one.
Write-Host "`nWaiting for the first collector pass (can take a minute or two)..." -ForegroundColor Cyan
$keyFile = Join-Path (Get-DataDir) 'api.key'
$deadline = (Get-Date).AddSeconds(240)
$ok = $false
$stranger = $false
$strangerAnswers = 0
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Seconds 5
  try {
    $key = (Get-Content -LiteralPath $keyFile -Raw -ErrorAction Stop).Trim()
    # The key is sent only to a listener that has just proved it holds it.
    $listener = Test-Dashboard -Port 5055 -Key $key
    if ($listener -eq 'ours') {
      $said = [Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\FirewallMate running', 'port 5055', '')
      if (-not (Test-Holder -Port 5055 -Said $said)) { $listener = 'stranger' }
    }
    if ($listener -eq 'free') { Write-Host "  not answering yet" -ForegroundColor DarkGray; continue }
    if ($listener -ne 'ours') {
      if (-not $stranger) {
        Write-Host ("  what is listening on port 5055 could not prove that it is FirewallMate;" +
          " the access key was not sent to it") -ForegroundColor Yellow
      }
      $stranger = $true
      $strangerAnswers++
      if ($strangerAnswers -ge 6) { break }     # half a minute of it is not a slow start
      continue
    }
    $stranger = $false
    $strangerAnswers = 0
    $r = Invoke-RestMethod 'http://127.0.0.1:5055/api/state' -Headers @{ 'X-ZTS-Key' = $key } -MaximumRedirection 0 -TimeoutSec 20
    if ($r.ok) {
      Write-Host ("healthy: poll {0}ms, threat level {1}, elevated {2}" -f
        $r.pollDurationMs, $r.threatLevel, $r.elevated) -ForegroundColor Green
      $ok = $true
      break
    }
    Write-Host ("  still starting: {0}" -f $r.fatal) -ForegroundColor DarkGray
  } catch { Write-Host "  not answering yet" -ForegroundColor DarkGray }
}
if (-not $ok -and $stranger) {
  # Whether alerts still come is not known here: FirewallMate may run without its page, or not at all.
  Write-Host ("Something is listening on port 5055 that could not prove that it holds the access key: another program," +
    " or FirewallMate itself, if it does not answer now. So it is not known whether FirewallMate watches this PC." +
    " Use its shortcut in a minute. If that does not open it, look which program has the port" +
    " (netstat -ano | findstr :5055 shows its process id) and close it, or restart the PC.") -ForegroundColor Red
} elseif (-not $ok) { Write-Host "did not come up healthy in 4 minutes - check Task Scheduler" -ForegroundColor Red }

Read-Host "`nPress Enter to close"
