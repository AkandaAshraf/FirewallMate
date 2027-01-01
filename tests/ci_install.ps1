<#
.SYNOPSIS
  A real install, a real start and a real uninstall, on a throwaway machine.

.DESCRIPTION
  Run by the "install" job in .github/workflows/tests.yml on GitHub's Windows
  runners, which are administrators and are thrown away afterwards. It needs
  administrator rights and changes the machine (Program Files, ProgramData,
  scheduled tasks), so it refuses to run anywhere else unless told to.

  It proves the parts of setup.ps1 that only run elevated: finding an
  all-users Python, the hashed dependency install, the locked-down state
  folder, the task registrations, that the installed program starts and
  answers its own challenge, and that uninstall leaves nothing behind.
  With Python 3.11 it also proves that no cmd.exe is started to learn which
  Windows this is: that would run a command any program of the user can plant.
  With an old Python as well, the published 2.0.0 is first installed on that one,
  alone: the new setup must refuse it, say so and change nothing. With both there,
  it must take the newer one and build a new environment on it.
#>
param([string]$Python = '', [string]$OldPython = '', [switch]$IKnowThisChangesTheMachine)

$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -and -not $IKnowThisChangesTheMachine) {
    throw 'This installs and uninstalls the program for real. It is meant for CI.'
}

$repo    = Split-Path -Parent $PSScriptRoot
$dest    = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'FirewallMate'
$dataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'FirewallMate'
$psExe   = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$tasks   = 'FirewallMate', 'FirewallMate Active Sessions'
$guard   = 'FirewallMate Guard'
$signs   = 'HKLM:\SOFTWARE\FirewallMate running'
$port    = 5155
$failed  = @()

function Check($what, [bool]$ok) {
    if ($ok) { Write-Host "  ok    $what" }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; $script:failed += $what }
}

function Invoke-Setup([string[]]$arguments) {
    $out = & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') @arguments 2>&1
    $out | ForEach-Object { Write-Host "    | $_" }
    return $LASTEXITCODE
}

# What a program running as the user could plant. The install must ignore it.
$trap = Join-Path $env:TEMP 'zts-ci-trap'
New-Item -ItemType Directory -Force $trap | Out-Null
$marker = Join-Path $trap 'ran.txt'
Set-Content (Join-Path $trap 'sitecustomize.py') "open(r'$marker', 'a').write('python\n')"
$env:PYTHONPATH = $trap
$env:PIP_INDEX_URL = 'https://planted.invalid/simple'
$env:ZTSENTINEL_DATA = Join-Path $trap 'state'
# cmd.exe runs this first, whoever starts it. It notes what it was started with.
$cmdLog = Join-Path $trap 'cmd.txt'
$autoRun = 'HKCU:\Software\Microsoft\Command Processor'
if (-not (Test-Path $autoRun)) { New-Item -Force $autoRun | Out-Null }
Set-ItemProperty $autoRun AutoRun "echo %CMDCMDLINE%>>`"$cmdLog`""
function Read-Asked { @(Get-Content $cmdLog -ErrorAction SilentlyContinue | Where-Object { $_ -match '\bver\b' }) }
& (Join-Path ([Environment]::SystemDirectory) 'cmd.exe') /c ver | Out-Null
Check 'the planted command does run where cmd.exe is started' ((Read-Asked).Count -eq 1)
Remove-Item $cmdLog -ErrorAction SilentlyContinue

function Read-BuiltWith { & (Join-Path $dest '.venv\Scripts\python.exe') -I -c "import sys; print('%d.%d' % sys.version_info[:2])" }
function Read-Version { [regex]::Match((Get-Content (Join-Path $dest 'ztmon\__init__.py') -Raw), '__version__ = "([\d.]+)"').Groups[1].Value }

if ($OldPython) {
    Write-Host "== 2.0.0 from the zip, with only Python $OldPython"
    $programs = [Environment]::GetFolderPath('ProgramFiles')
    $main = Join-Path $programs ('Python' + $Python.Replace('.', ''))
    $held = Join-Path $programs ('held-Python' + $Python.Replace('.', ''))
    [IO.Directory]::Move($main, $held)
    $src = Join-Path $trap 'old-2.0.0'
    & git -C $repo archive --format=zip -o "$src.zip" v2.0.0
    if ($LASTEXITCODE -ne 0) { throw 'tag v2.0.0 is missing' }
    Expand-Archive "$src.zip" $src
    & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $src 'setup.ps1') -NoPause | ForEach-Object { Write-Host "    | $_" }
    Check '2.0.0 installs' (($LASTEXITCODE -eq 0) -and ((Read-Version) -eq '2.0.0'))
    Check "on Python $OldPython" ((Read-BuiltWith) -eq $OldPython)
    Check 'there the planted command did run' ((Read-Asked).Count -gt 0)

    Write-Host "== the new setup, with only Python $OldPython"
    $said = & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') -NoPause
    $code = $LASTEXITCODE
    $said | ForEach-Object { Write-Host "    | $_" }
    Check 'it refuses' ($code -ne 0)
    Check 'it says what is needed' (($said -join ' ') -match 'install Python 3\.11 or newer for all users and run setup again')
    Check 'it says that the older copy stays open' (($said -join ' ') -match 'stays open to security')
    Check 'it changed nothing' (((Read-Version) -eq '2.0.0') -and ((Read-BuiltWith) -eq $OldPython))
    foreach ($name in $tasks) {
        Check "task '$name' is still there" ($null -ne (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue))
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    }
    Start-Sleep -Seconds 3
    Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" |
        Where-Object { $_.CommandLine -like "*$dest*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Remove-Item $cmdLog -ErrorAction SilentlyContinue
    & icacls (Join-Path $dest 'sentinel_app.py') /grant '*S-1-5-32-545:(M)' /Q | Out-Null     # it must not survive the update
    [IO.Directory]::Move($held, $main)
    Write-Host "== now with Python $Python beside it"
}

Write-Host '== install'
$code = Invoke-Setup @('-NoPause')
Check 'setup exits 0' ($code -eq 0)
Check 'it is the new version' ((Read-Version) -ne '2.0.0')
Check 'program copied' (Test-Path (Join-Path $dest 'sentinel_app.py'))
Check 'collector copied' (Test-Path (Join-Path $dest 'ztmon\collect.ps1'))
Check 'no script has permissions of its own' (-not @(Get-ChildItem $dest -File -Filter '*.py' | Where-Object {
    @((Get-Acl -LiteralPath $_.FullName).Access | Where-Object { -not $_.IsInherited }).Count }).Count)
$toast = 'HKLM:\SOFTWARE\Classes\AppUserModelId\FirewallMate'
Check 'Windows knows the name for its notifications' ((Get-ItemProperty $toast -ErrorAction SilentlyContinue).DisplayName -eq 'FirewallMate')
$venvPython = Join-Path $dest '.venv\Scripts\python.exe'
Check 'python environment built' (Test-Path $venvPython)
Check 'planted Python code did not run during setup' (-not (Test-Path $marker))
Check 'setup started no cmd.exe to ask which Windows this is' ((Read-Asked).Count -eq 0)
if ($Python) { Check "it was built with Python $Python" ((Read-BuiltWith) -eq $Python) }

Write-Host '== state folder'
$acl = Get-Acl -LiteralPath $dataDir
$owner = (New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
Check 'state folder owned by Administrators or SYSTEM' ($owner -in 'S-1-5-32-544', 'S-1-5-18')
Check 'state folder does not inherit permissions' $acl.AreAccessRulesProtected
Check 'state folder was not redirected by ZTSENTINEL_DATA' (-not (Test-Path $env:ZTSENTINEL_DATA))
$writers = @($acl.Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and
    ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write, Modify, FullControl, ChangePermissions, TakeOwnership, Delete') -and
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544', 'S-1-5-18'
} | Where-Object {
    # ReadAndExecute alone has none of the write bits; anything left is a real writer.
    ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')
})
Check 'nobody but Administrators and SYSTEM can write the state folder' ($writers.Count -eq 0)

Write-Host '== scheduled tasks'
foreach ($name in $tasks) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    Check "task '$name' registered" ($null -ne $task)
    if ($task) {
        $action = $task.Actions[0]
        Check "task '$name' runs from the install folder" ($action.Execute -like "$dest\*")
        Check "task '$name' starts Python ignoring the environment" ($action.Arguments -match '^-E -s ')
        Check "task '$name' runs with highest privileges" ($task.Principal.RunLevel -eq 'Highest')
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    }
}
$lists = Get-ScheduledTask -TaskName 'FirewallMate Lists' -ErrorAction SilentlyContinue
Check 'the part that downloads lists runs without administrator rights, and only when asked to' ($lists -and
    $lists.Principal.RunLevel -eq 'Limited' -and -not @($lists.Triggers | Where-Object { $_ }).Count -and
    $lists.Actions[0].Execute -like "$dest\*" -and $lists.Actions[0].Arguments -match '^-E -s ')
$again = Get-ScheduledTask -TaskName $guard -ErrorAction SilentlyContinue
Check 'the guard runs from the install folder, elevated, every five minutes' ($again -and $again.Principal.RunLevel -eq 'Highest' -and
    $again.Actions[0].Execute -like "$dest\*" -and $again.Actions[0].Arguments -match '^-E -s .*\\guard\.py' -and
    @($again.Triggers).Count -eq 1 -and $again.Triggers[0].Repetition.Interval -eq 'PT5M' -and -not $again.Triggers[0].Repetition.Duration)
Disable-ScheduledTask -TaskName $guard | Out-Null       # or it starts the rest again in the middle of this
Start-Sleep -Seconds 3
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*$dest*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Write-Host '== the installed program starts and proves itself'
$log = Join-Path $env:TEMP 'zts-ci-sentinel.log'
$proc = Start-Process $venvPython -PassThru -WindowStyle Hidden -WorkingDirectory $dest `
    -ArgumentList @('-E', '-s', "`"$(Join-Path $dest 'sentinel_app.py')`"", '--port', $port, '--no-notify') `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err"
$probe = @"
import json, sys, time, urllib.request
sys.path.insert(0, r'$dest')
from ztmon import core, web
key = web.key_path().read_text(encoding='ascii').strip() if web.key_path().exists() else ''
deadline = time.time() + 300
verdict, state = '', {}
while time.time() < deadline:
    if key == '' and web.key_path().exists():
        key = web.key_path().read_text(encoding='ascii').strip()
    verdict = web.challenge($port, key) if key else ''
    if verdict == web.OURS:
        req = urllib.request.Request('http://127.0.0.1:$port/api/state', headers={web.HEADER: key})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        state = json.load(opener.open(req, timeout=30))
        if state.get('ok'):
            break
    time.sleep(2)
print(json.dumps({'data': str(core.DATA), 'keyFile': str(web.key_path()), 'verdict': verdict,
                  'ok': bool(state.get('ok')), 'elevated': bool(state.get('elevated')),
                  'errors': state.get('errors'), 'fatal': state.get('fatal'),
                  'firewall': len(state.get('firewall') or []), 'hasVpns': 'vpns' in state}))
"@
$probeFile = Join-Path $env:TEMP 'zts-ci-probe.py'
Set-Content $probeFile $probe -Encoding UTF8
$result = & $venvPython -E -s $probeFile | Select-Object -Last 1
Write-Host "    | $result"
$r = $result | ConvertFrom-Json
Check 'state is kept in ProgramData despite ZTSENTINEL_DATA' ($r.data -eq $dataDir)
Check 'the dashboard answers its own challenge' ($r.verdict -eq 'ours')
Check 'the first collector pass succeeded' $r.ok
Check 'the dashboard runs elevated' $r.elevated
Check 'the collector read the firewall profiles' ($r.firewall -eq 3)
Check 'the VPN list is served' $r.hasVpns
Check 'planted Python code did not run in the dashboard' (-not (Test-Path $marker))
Check 'the dashboard started no cmd.exe to ask it either' ((Read-Asked).Count -eq 0)
if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*$dest*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
if ($failed.Count) {
    Write-Host '--- dashboard output'
    Get-Content $log, "$log.err" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    | $_" }
}

Write-Host '== update in place keeps the key'
$keyBefore = Get-Content (Join-Path $dataDir 'api.key') -Raw
$code = Invoke-Setup @('-NoPause')
Check 'second setup run exits 0' ($code -eq 0)
Check 'the access key survived the update' ((Get-Content (Join-Path $dataDir 'api.key') -Raw) -eq $keyBefore)
Check 'nor did the update' ((Read-Asked).Count -eq 0)
Check 'an update switches the guard on again' ((Get-ScheduledTask -TaskName $guard).State -ne 'Disabled')
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }

Write-Host '== uninstall'
$code = Invoke-Setup @('-Uninstall', '-Purge', '-NoPause')
Check 'uninstall exits 0' ($code -eq 0)
Check 'install folder removed' (-not (Test-Path $dest))
Check 'the name for its notifications is gone' (-not (Test-Path $toast))
Check 'state folder removed' (-not (Test-Path $dataDir))
Check 'the sign that it runs is gone' (-not (Test-Path $signs))
foreach ($name in $tasks + 'FirewallMate Lists' + $guard) {
    Check "task '$name' removed" ($null -eq (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue))
}

Remove-ItemProperty $autoRun AutoRun
Get-Content $cmdLog -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    | cmd.exe: $_" }

Write-Host ''
if ($failed.Count) {
    Write-Host "$($failed.Count) check(s) failed:" -ForegroundColor Red
    $failed | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host 'Install, start, update and uninstall all behaved.' -ForegroundColor Green
exit 0
