<#
.SYNOPSIS
  The one-file installer for real, on a throwaway machine: over ZeroTier
  Sentinel 1.5.0 and 1.6.0 and FirewallMate 2.0.0, 2.0.1, 2.1.0 and 2.1.1, an update in place, the way back,
  and uninstall.

.DESCRIPTION
  Run by the "installer" job in .github/workflows/tests.yml. It needs
  administrator rights and changes the machine, so it refuses to run anywhere
  else unless told to. The old versions are taken from their tags.
#>
param(
    [Parameter(Mandatory)][string]$Setup,
    [switch]$IKnowThisChangesTheMachine
)
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -and -not $IKnowThisChangesTheMachine) {
    throw 'This installs and uninstalls the program for real. It is meant for CI.'
}
$repo   = Split-Path -Parent $PSScriptRoot
$pf     = [Environment]::GetFolderPath('ProgramFiles')
$pd     = [Environment]::GetFolderPath('CommonApplicationData')
$new    = @{ Program = "$pf\FirewallMate";     State = "$pd\FirewallMate" }
$old    = @{ Program = "$pf\ZeroTierSentinel"; State = "$pd\ZeroTierSentinel" }
$tasks  = 'FirewallMate', 'FirewallMate Active Sessions'
$oldTasks = 'ZeroTier Sentinel', 'Active Sessions Monitor'
$psExe  = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$work   = Join-Path $env:TEMP 'fm-ci'
$port   = 5155
$failed = @()
New-Item -ItemType Directory -Force $work | Out-Null

function Check($what, [bool]$ok) {
    if ($ok) { Write-Host "  ok    $what" }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; $script:failed += $what }
}
function Test-Task($name) { return $null -ne (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) }
function Get-Ours {
    return @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" | Where-Object {
        $_.CommandLine -match 'Program Files\\(FirewallMate|ZeroTierSentinel)\\' })
}
function Stop-Ours {
    # And the PowerShell that reads the firewall: it outlives its dashboard and has files of the program open.
    for ($i = 0; $i -lt 40; $i++) {
        $left = @(Get-Ours) + @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object {
            $_.CommandLine -match 'Program Files\\(FirewallMate|ZeroTierSentinel)\\' })
        if (-not $left.Count) { return }
        $left | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 500
    }
}
function Remove-Soon($path) {
    # A scanner, or a program that is just ending, can have it open for a moment.
    for ($i = 0; $i -lt 40 -and (Test-Path $path); $i++) {
        try { Remove-Item -Recurse -Force $path -ErrorAction Stop } catch { Start-Sleep -Milliseconds 500 }
    }
    if (Test-Path $path) { throw "$path could not be deleted" }
}
function Get-Hashes($folder) {
    $all = @{}
    Get-ChildItem -LiteralPath $folder -File | ForEach-Object { $all[$_.Name] = (Get-FileHash -LiteralPath $_.FullName).Hash }
    return $all
}

# --------------------------------------------- what a hostile program could plant
# A library under every name a Windows program might look for beside itself. It
# writes down who loaded it.
$downloads = Join-Path $work 'Downloads'
New-Item -ItemType Directory -Force $downloads | Out-Null
$marker = Join-Path $work 'loaded.txt'
$escaped = $marker.Replace('\', '\\')
Set-Content -Encoding ascii (Join-Path $work 'canary.c') @"
#include <windows.h>
#include <string.h>
BOOL WINAPI DllMain(HINSTANCE self, DWORD why, LPVOID x) {
    if (why == DLL_PROCESS_ATTACH) {
        char me[600], who[600]; DWORD n;
        HANDLE f = CreateFileA("$escaped", FILE_APPEND_DATA, 3, 0, OPEN_ALWAYS, 0, 0);
        GetModuleFileNameA(self, me, 600); GetModuleFileNameA(0, who, 600);
        WriteFile(f, who, (DWORD)strlen(who), &n, 0); WriteFile(f, " loaded ", 8, &n, 0);
        WriteFile(f, me, (DWORD)strlen(me), &n, 0); WriteFile(f, "\r\n", 2, &n, 0); CloseHandle(f);
    }
    return TRUE;
}
"@
& gcc -shared -s -o (Join-Path $work 'canary.dll') (Join-Path $work 'canary.c')
if ($LASTEXITCODE -ne 0) { throw 'the canary library did not build' }
$names = 'version', 'uxtheme', 'cryptbase', 'dwmapi', 'profapi', 'propsys', 'winhttp', 'userenv', 'msimg32', 'textshaping',
    'wtsapi32', 'netapi32', 'netutils', 'srvcli', 'mpr', 'cryptsp', 'rstrtmgr', 'ncrypt', 'ntasn1', 'sfc', 'sfc_os', 'apphelp',
    'windowscodecs', 'dwrite', 'edputil', 'ntmarta', 'oleacc', 'secur32', 'sspicli', 'winmm', 'comctl32', 'iphlpapi', 'dbghelp',
    'bcrypt', 'cabinet', 'msi', 'linkinfo', 'ntshrui', 'cscapi', 'wintypes', 'coremessaging', 'coreuicomponents', 'iertutil',
    'urlmon', 'wininet', 'windows.storage', 'wldp', 'umpdc', 'powrprof', 'dnsapi', 'python314', 'python3', 'vcruntime140',
    'vcruntime140_1', 'libcrypto-3', 'libssl-3', 'gdiplus', 'msftedit', 'riched20', 'usp10', 'olepro32', 'winsta', 'shfolder'
foreach ($name in $names) { Copy-Item (Join-Path $work 'canary.dll') (Join-Path $downloads "$name.dll") }
# the canary does what it says, or none of this proves anything
Add-Type -Namespace Ci -Name Native -MemberDefinition '[DllImport("kernel32", CharSet=CharSet.Unicode)] public static extern IntPtr LoadLibrary(string p);'
[void][Ci.Native]::LoadLibrary((Join-Path $work 'canary.dll'))
Check 'the canary library reports being loaded' (Test-Path $marker)
Remove-Item $marker -ErrorAction SilentlyContinue
foreach ($name in 'powershell.exe', 'schtasks.exe', 'python.exe', 'netsh.exe', 'logman.exe') {
    Set-Content -Encoding ascii (Join-Path $downloads $name) 'not a program'
}
Set-Content (Join-Path $downloads 'sitecustomize.py') "open(r'$marker', 'a').write('python\n')"
Set-Content -Encoding ascii (Join-Path $downloads 'openssl.cnf') "openssl_conf = i`n[i]`nproviders = p`n[p]`nevil = e`n[e]`nmodule = $($marker.Replace('loaded.txt','canary.dll').Replace('\','/'))`nactivate = 1"
$env:PYTHONPATH = $downloads
$env:PYTHONHOME = $downloads
$env:OPENSSL_CONF = Join-Path $downloads 'openssl.cnf'
$env:ZTSENTINEL_DATA = Join-Path $work 'state'
$exe = Join-Path $downloads (Split-Path $Setup -Leaf)
Copy-Item $Setup $exe

# ------------------------------------------------------------------- helpers
function Invoke-Installer([string[]]$more) {
    # Runs it, and watches its temporary folder and what it starts.
    $log = Join-Path $work 'setup.log'
    Remove-Item $marker -ErrorAction SilentlyContinue      # what an old version loaded does not count
    Register-CimIndicationEvent -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier fm-start
    $folders = @{}
    try {
        $run = Start-Process $exe -PassThru -WorkingDirectory $downloads `
            -ArgumentList (@('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`"") + $more)
        $null = $run.Handle
        $deadline = (Get-Date).AddMinutes(5)
        while (-not $run.HasExited -and (Get-Date) -lt $deadline) {
            foreach ($d in @(Get-ChildItem $env:TEMP -Directory -Filter 'is-*.tmp' -ErrorAction SilentlyContinue)) {
                if (-not $folders.ContainsKey($d.FullName)) { try { $folders[$d.FullName] = Get-Acl -LiteralPath $d.FullName } catch { } }
            }
            Start-Sleep -Milliseconds 100
        }
        if (-not $run.HasExited) { throw 'the installer did not finish in five minutes' }
        Start-Sleep 1
        $started = @(Get-Event -SourceIdentifier fm-start -ErrorAction SilentlyContinue | ForEach-Object { $_.SourceEventArgs.NewEvent })
    } finally {
        Unregister-Event fm-start
        Get-Event -SourceIdentifier fm-start -ErrorAction SilentlyContinue | Remove-Event
    }
    $tree = @{ [uint32]$run.Id = $true }
    $children = foreach ($p in ($started | Sort-Object TIME_CREATED)) {
        if ($tree.ContainsKey([uint32]$p.ParentProcessID)) { $tree[[uint32]$p.ProcessID] = $true; $p.ProcessName }
    }
    Write-Host "    | started: $(($children | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ')"
    Get-Content $log | Select-String 'task |carried|removed|stopped|installed|NOT|for account' | ForEach-Object { Write-Host "    | $_" }
    Check 'what the installer started was seen' (@($children) -contains 'python.exe')
    Check 'the installer started no PowerShell or command prompt' (-not @($children | Where-Object { $_ -match '^(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe$' }).Count)
    Check 'its temporary folder was seen' ($folders.Count -gt 0)
    foreach ($path in $folders.Keys) {
        $writers = @($folders[$path].Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0046) -and
            $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544', 'S-1-5-18' })
        Check "only administrators can write $(Split-Path $path -Leaf)" ($writers.Count -eq 0)
    }
    if (Test-Path $marker) { Get-Content $marker | ForEach-Object { Write-Host "    ! $_" } }
    Check 'nothing planted was loaded' (-not (Test-Path $marker))
    return $run.ExitCode
}

function Test-Running($python, $program, $state) {
    # Starts the installed program and lets it prove itself.
    $out = Join-Path $work 'dash.log'
    $proc = Start-Process $python -PassThru -WindowStyle Hidden -WorkingDirectory $program `
        -ArgumentList @('-E', '-s', "`"$program\sentinel_app.py`"", '--port', $port, '--no-notify') `
        -RedirectStandardOutput $out -RedirectStandardError "$out.err"
    $probe = Join-Path $work 'probe.py'
    Set-Content -Encoding ascii $probe @"
import os
os.environ.pop('OPENSSL_CONF', None)        # this script is not on trial, and the next line would read it
import json, sys, time, urllib.request
sys.path.insert(0, r'$program')
from ztmon import core, web
key = web.key_path().read_text(encoding='ascii').strip()
end, verdict, state = time.time() + 240, '', {}
while time.time() < end:
    verdict = web.challenge($port, key)
    if verdict == web.OURS:
        req = urllib.request.Request('http://127.0.0.1:$port/api/state', headers={web.HEADER: key})
        state = json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=30))
        if state.get('ok'): break
    time.sleep(2)
print(json.dumps({'data': str(core.DATA), 'verdict': verdict, 'ok': bool(state.get('ok')),
                  'elevated': bool(state.get('elevated')), 'errors': state.get('errors')}))
"@
    $r = & $python -E -s $probe | Select-Object -Last 1
    Write-Host "    | $r"
    $r = $r | ConvertFrom-Json
    Check "it runs and proves it holds the key (state in $state)" ($r.verdict -eq 'ours' -and $r.ok -and $r.elevated -and $r.data -eq $state)
    if (-not $r.ok) { Get-Content $out, "$out.err" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    | $_" } }
    if (Test-Path "$program\fetch_lists.py") {
        # Nobody answered the question on the page, so it is told that nothing is wanted, and goes nowhere.
        $said = [string](& $python -E -s "$program\fetch_lists.py" --port $port)
        Check 'the part that downloads lists gets in with its own key and is told to do nothing' ($LASTEXITCODE -eq 0 -and $said -match 'Nothing is wanted')
        Check 'no list was downloaded' (-not (Test-Path (Join-Path $state 'lists.json')))
    }
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
    Stop-Ours
}

function Install-Old($version) {
    Write-Host "== ZeroTier Sentinel $version"
    $src = Join-Path $work "old-$version"
    if (-not (Test-Path $src)) {
        New-Item -ItemType Directory $src | Out-Null
        & git -C $repo archive --format=zip -o "$src.zip" "v$version"
        if ($LASTEXITCODE -ne 0) { throw "tag v$version is missing" }
        Expand-Archive "$src.zip" $src
    }
    # the old versions are not on trial here
    $keep = $env:OPENSSL_CONF, $env:PYTHONHOME
    $env:OPENSSL_CONF = $null; $env:PYTHONHOME = $null
    & $psExe -NoProfile -ExecutionPolicy Bypass -File "$src\setup.ps1" -NoPause | ForEach-Object { Write-Host "    | $_" }
    $code = $LASTEXITCODE
    $env:OPENSSL_CONF, $env:PYTHONHOME = $keep
    Check "the old setup $version exits 0" ($code -eq 0)
    foreach ($link in 'ZeroTier Sentinel.lnk', 'Active Sessions.lnk') {
        Check "$version put '$link' on the desktop" (Test-Path (Join-Path ([Environment]::GetFolderPath('Desktop')) $link))
    }
    foreach ($name in $oldTasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
    Start-Sleep 2; Stop-Ours
}

function Test-Replaced($before) {
    Check 'the old program folder is gone' (-not (Test-Path $old.Program))
    foreach ($name in $oldTasks) { Check "the old task '$name' is gone" (-not (Test-Task $name)) }
    foreach ($name in $tasks) {
        $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Check "task '$name' runs the installed Python, elevated" ($task -and $task.Actions[0].Execute -like "$($new.Program)\*" -and
            $task.Actions[0].Arguments -match '^-E -s ' -and $task.Principal.RunLevel -eq 'Highest')
    }
    $lists = Get-ScheduledTask -TaskName 'FirewallMate Lists' -ErrorAction SilentlyContinue
    Check 'the part that downloads lists runs without administrator rights, and only when asked to' ($lists -and
        $lists.Principal.RunLevel -eq 'Limited' -and -not @($lists.Triggers | Where-Object { $_ }).Count -and
        $lists.Actions[0].Execute -like "$($new.Program)\*" -and $lists.Actions[0].Arguments -match '^-E -s ')
    Check 'no old copy is running' (@(Get-Ours | Where-Object { $_.CommandLine -match 'ZeroTierSentinel' }).Count -eq 0)
    # With administrator rights nothing is touched there: ztmon.open tidies it up without them.
    Check "the account's own desktop was left alone" (Test-Path (Join-Path ([Environment]::GetFolderPath('Desktop')) 'ZeroTier Sentinel.lnk'))
    foreach ($name in 'api.key', 'allowlist.json', 'firewall-off.json', 'harden-log.json', 'respond.json') {
        $now = Join-Path $new.State $name
        Check "$name was carried over unchanged" ((Test-Path $now) -and (Get-FileHash $now).Hash -eq $before[$name])
    }
    Check 'the alert history was carried over' ((Get-Content (Join-Path $new.State 'alerts.jsonl') -Raw) -match 'ci-old-alert')
    $acl = Get-Acl -LiteralPath $new.State
    $writers = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0046) -and
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544', 'S-1-5-18' })
    Check 'only administrators can write the state folder' ($acl.AreAccessRulesProtected -and $writers.Count -eq 0)
    $keyAcl = Get-Acl -LiteralPath (Join-Path $new.State 'api.key')
    Check 'the key has the permissions of its folder' (-not $keyAcl.AreAccessRulesProtected -and -not @($keyAcl.Access | Where-Object { -not $_.IsInherited }).Count)
}

function Write-OldState {
    $values = @{
        'api.key' = ('ci-key-' + ('k' * 40)); 'allowlist.json' = '{"ips": ["203.0.113.77"], "users": []}'
        'alerts.jsonl' = '{"ts": "2026-01-01T00:00:00+00:00", "kind": "note", "severity": "warning", "title": "ci-old-alert"}'
        'firewall-off.json' = '{"off": []}'; 'harden-log.json' = '{"disabled": []}'; 'respond.json' = '{"mode": "ask"}'
    }
    foreach ($name in $values.Keys) { [IO.File]::WriteAllText((Join-Path $old.State $name), $values[$name] + "`n") }
    return (Get-Hashes $old.State)
}

# ---------------------------------------------------------------------- 1.5.0
Install-Old '1.5.0'
$before = Write-OldState
Write-Host '== the installer over 1.5.0, with the old program running'
$keep = $env:OPENSSL_CONF; $env:OPENSSL_CONF = $null      # 1.5.0 would read it: fixed in 1.6.0
$running = Start-Process "$($old.Program)\.venv\Scripts\pythonw.exe" -PassThru -WorkingDirectory $old.Program `
    -ArgumentList @('-E', '-s', "`"$($old.Program)\sentinel_app.py`"", '--port', '5055', '--no-notify')
$env:OPENSSL_CONF = $keep
Start-Sleep 5
Check 'the old program is running before the change' (@(Get-Ours).Count -gt 0)
$code = Invoke-Installer @()
Check 'the installer exits 0' ($code -eq 0)
Check 'the old program was stopped' $running.HasExited
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
Stop-Ours
Test-Replaced $before
Test-Running "$($new.Program)\python\python.exe" $new.Program $new.State
Check 'nothing planted was loaded by the dashboard' (-not (Test-Path $marker))
$entry = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' | Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'FirewallMate' }
Check 'it is in the list of installed apps' ($null -ne $entry)
$toast = 'HKLM:\SOFTWARE\Classes\AppUserModelId\FirewallMate'
Check 'Windows knows the name for its notifications' ((Get-ItemProperty $toast -ErrorAction SilentlyContinue).DisplayName -eq 'FirewallMate')
foreach ($folder in [Environment]::GetFolderPath('CommonDesktopDirectory'), (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'FirewallMate')) {
    Check "shortcuts are in $folder" ((Test-Path "$folder\FirewallMate.lnk") -and (Test-Path "$folder\Active Sessions.lnk"))
}
Check 'the licences are there' ((Test-Path "$($new.Program)\licenses\Python.txt") -and (Test-Path "$($new.Program)\licenses\Inno Setup.txt"))

Write-Host '== update in place'
Set-Content (Join-Path $new.Program 'ztmon\left_over.py') 'x = 1'
$keyBefore = (Get-FileHash (Join-Path $new.State 'api.key')).Hash
Register-ScheduledTask -TaskName $oldTasks[0] -Action (New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c rem sentinel_app.py') | Out-Null
$code = Invoke-Installer @('/TASKS=advisor')
Check 'the second run exits 0' ($code -eq 0)
Check 'the key survived' ((Get-FileHash (Join-Path $new.State 'api.key')).Hash -eq $keyBefore)
Check 'a task with the old name does not put the state aside' (-not @(Get-ChildItem $pd -Directory -Filter 'FirewallMate.set-aside-*').Count)
Check 'that task is gone' (-not (Test-Task $oldTasks[0]))
Check 'files of the earlier version are gone' (-not (Test-Path (Join-Path $new.Program 'ztmon\left_over.py')))
$advisor = Get-ScheduledTask -TaskName 'FirewallMate Advisor' -ErrorAction SilentlyContinue
Check 'the AI helper runs without administrator rights' ($advisor -and $advisor.Principal.RunLevel -eq 'Limited')

Write-Host '== an update that was cut off, and run again'
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
Stop-Ours
Remove-Soon (Join-Path $new.Program 'ztmon')
Remove-Soon (Join-Path $new.Program 'python\python314.zip')             # this Python cannot start any more
Remove-Soon (Join-Path $new.State 'api.key')
Set-Content (Join-Path $new.State 'api.key.copying') 'half'
$code = Invoke-Installer @()
Check 'the installer repairs it' ($code -eq 0)
Check 'the interrupted copy of the state was finished' ((Get-FileHash (Join-Path $new.State 'api.key')).Hash -eq $before['api.key'])
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
Stop-Ours
Test-Running "$($new.Program)\python\python.exe" $new.Program $new.State

Write-Host '== the zip refuses to install over it'
& $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') -NoPause | ForEach-Object { Write-Host "    | $_" }
Check 'setup.ps1 stops' ($LASTEXITCODE -ne 0)

function Uninstall-New([string[]]$more) {
    Remove-Item $marker -ErrorAction SilentlyContinue
    $run = Start-Process "$($new.Program)\unins000.exe" -Wait -PassThru -ArgumentList (@('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') + $more)
    Check 'the uninstaller exits 0' ($run.ExitCode -eq 0)
    Check 'nothing planted was loaded by the uninstaller' (-not (Test-Path $marker))
    for ($i = 0; $i -lt 60 -and (Test-Path $new.Program); $i++) { Start-Sleep -Milliseconds 500 }
    Check 'the program folder is gone' (-not (Test-Path $new.Program))
    Check 'the name for its notifications is gone' (-not (Test-Path $toast))
    foreach ($name in $tasks + 'FirewallMate Advisor' + 'FirewallMate Lists') { Check "task '$name' is gone" (-not (Test-Task $name)) }
    Check 'nothing of it is running' (@(Get-Ours).Count -eq 0)
    Check 'the shortcuts are gone' (-not (Test-Path (Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'FirewallMate.lnk')))
}

Write-Host '== the way back'
Uninstall-New @()
Check 'the state was kept' (Test-Path (Join-Path $new.State 'api.key'))
Install-Old '1.6.0'
$after = Get-Hashes $old.State
Check 'the old version finds its state as it was' (-not @('api.key', 'allowlist.json', 'respond.json' | Where-Object { $after[$_] -ne $before[$_] }).Count)
Test-Running "$($old.Program)\.venv\Scripts\python.exe" $old.Program $old.State

# ---------------------------------------------------------------------- 1.6.0
Write-Host '== the installer over 1.6.0, used again since'
$before = Write-OldState
[IO.File]::WriteAllText((Join-Path $old.State 'allowlist.json'), '{"ips": ["203.0.113.78"], "users": []}')
$before = Get-Hashes $old.State
foreach ($name in 'FirewallMate Block 203.0.113.50', 'ZTSentinel Block 203.0.113.51', 'fm-ci unrelated') {
    New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block -RemoteAddress 203.0.113.50 | Out-Null
}
Write-Host '-- first with a file held open, so that it has to fail'
$held = [IO.File]::Open((Join-Path $new.State 'api.key'), 'Open', 'Read', 'Read')
$code = Invoke-Installer @()
$held.Dispose()
Check 'a failed install does not exit 0' ($code -ne 0)
Check 'the old program was started again' ((Get-Content (Join-Path $work 'setup.log') -Raw) -match 'ZeroTier Sentinel was started again')
Check 'the old program is still there' ((Test-Path "$($old.Program)\sentinel_app.py") -and (Test-Task $oldTasks[0]))
foreach ($name in $tasks + 'FirewallMate Lists') { Check "no task '$name' was left" (-not (Test-Task $name)) }
$code = Invoke-Installer @()
Check 'the installer exits 0' ($code -eq 0)
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
Stop-Ours
Test-Replaced $before
Check 'the state of the first time was set aside, not lost' (@(Get-ChildItem $pd -Directory -Filter 'FirewallMate.set-aside-*').Count -eq 1)

Write-Host '== uninstall, and delete everything'
Uninstall-New @('/PURGE')
Check 'both state folders are gone' (-not (Test-Path $new.State) -and -not (Test-Path $old.State))
$left = @(Get-NetFirewallRule -DisplayName '*Block 203.0.113.5*', 'fm-ci unrelated' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName })
Check 'only our own block rules were removed' (($left -join '|') -eq 'fm-ci unrelated')
Remove-NetFirewallRule -DisplayName 'fm-ci unrelated' -ErrorAction SilentlyContinue

# ------------------------------------------------- the zip replaces 1.6.0 too
Install-Old '1.6.0'
$before = Write-OldState
Write-Host '== setup.ps1 from the zip over 1.6.0'
& $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') -NoPause | ForEach-Object { Write-Host "    | $_" }
Check 'setup.ps1 exits 0' ($LASTEXITCODE -eq 0)
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
Stop-Ours
Test-Replaced $before
& $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') -Uninstall -Purge -NoPause | ForEach-Object { Write-Host "    | $_" }
Check 'everything is gone' (-not (Test-Path $new.Program) -and -not (Test-Path $new.State) -and -not (Test-Path $old.State))

# ------------------------------------- the published FirewallMate 2.0.0, updated
$versionFile = Join-Path $new.Program 'ztmon\__init__.py'
$mine = (Get-Content (Join-Path $repo 'ztmon\__init__.py') | Select-String '^__version__').Line
function Install-Published($version, $hash) {
    Write-Host "== FirewallMate $version as it was published"
    $published = Join-Path $work "FirewallMate-Setup-$version.exe"
    Invoke-WebRequest -UseBasicParsing -OutFile $published `
        -Uri "https://github.com/AkandaAshraf/FirewallMate/releases/download/v$version/FirewallMate-Setup-$version.exe"
    if ((Get-FileHash $published).Hash -ne $hash) { throw "the published $version is not the file it was" }
    # the old version is not on trial here
    $keep = $env:OPENSSL_CONF, $env:PYTHONHOME, $env:PYTHONPATH
    $env:OPENSSL_CONF = $null; $env:PYTHONHOME = $null; $env:PYTHONPATH = $null
    $run = Start-Process $published -Wait -PassThru -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'
    $env:OPENSSL_CONF, $env:PYTHONHOME, $env:PYTHONPATH = $keep
    Check "$version installs" ($run.ExitCode -eq 0)
    foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
    Start-Sleep 2; Stop-Ours
    Check "it is $version" ((Get-Content $versionFile -Raw) -match [regex]::Escape($version))
}
Install-Published '2.0.0' 'C8C50C796926604E3F43D57C3DE2329202FFED2812DB1074DC3D1C4F67D272BB'
$values = @{
    'api.key' = ('ci-key-' + ('m' * 40)); 'allowlist.json' = '{"ips": ["203.0.113.79"], "users": ["dana"]}'
    'alerts.jsonl' = '{"ts": "2026-01-02T00:00:00+00:00", "kind": "note", "severity": "warning", "title": "ci-200-alert"}'
    'firewall-off.json' = '{"off": []}'; 'respond.json' = '{"mode": "advise"}'; 'settings.json' = '{"notify": false, "hidden": {}}'
}
foreach ($name in $values.Keys) { [IO.File]::WriteAllText((Join-Path $new.State $name), $values[$name] + "`n") }
$before = Get-Hashes $new.State
Check '2.0.0 had no key for the AI helper' (-not (Test-Path (Join-Path $new.State 'helper.key')))
$code = Invoke-Installer @()
Check 'the update from 2.0.0 exits 0' ($code -eq 0)
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
Stop-Ours
foreach ($name in 'api.key', 'allowlist.json', 'firewall-off.json', 'respond.json', 'settings.json') {
    Check "$name is as it was in 2.0.0" ((Get-FileHash (Join-Path $new.State $name)).Hash -eq $before[$name])
}
Check 'the history of 2.0.0 is still there' ((Get-Content (Join-Path $new.State 'alerts.jsonl') -Raw) -match 'ci-200-alert')
Check 'the program is the new one' ((Get-Content $versionFile) -contains $mine)
Test-Running "$($new.Program)\python\python.exe" $new.Program $new.State
Check 'nothing planted was loaded by the updated dashboard' (-not (Test-Path $marker))
$helper = Join-Path $new.State 'helper.key'
Check 'the AI helper has a key of its own now' ((Test-Path $helper) -and (Get-FileHash $helper).Hash -ne $before['api.key'])
$acl = Get-Acl -LiteralPath $helper
$readers = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' } | ForEach-Object {
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Check 'only administrators and the owner can open it' (-not @($readers | Where-Object { $_ -notin 'S-1-5-32-544', 'S-1-5-18', $me }).Count)

Write-Host '== an update from the desktop of an account that it does not belong to'
$other = New-LocalUser -Name 'fm-ci-other' -NoPassword
& icacls $new.State /grant "*$($other.SID.Value):(OI)(CI)RX" /Q | Out-Null
& icacls $new.State /remove:g "*$me" /Q | Out-Null
$keyBefore = (Get-FileHash (Join-Path $new.State 'api.key')).Hash
$code = Invoke-Installer @()
Check 'that update exits 0' ($code -eq 0)
Check 'it says whose it stays' ((Get-Content (Join-Path $work 'setup.log') -Raw) -match 'FirewallMate stays with .*fm-ci-other')
foreach ($name in $tasks) {
    Check "task '$name' stays with that account" ((Export-ScheduledTask -TaskName $name) -match "<UserId>($($other.SID.Value)|.*fm-ci-other)</UserId>")
}
Check 'the key stays, because nobody else can read it now' ((Get-FileHash (Join-Path $new.State 'api.key')).Hash -eq $keyBefore)
$readers = @((Get-Acl -LiteralPath $new.State).Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value })
Check 'only that account and administrators can read the state' ($readers -contains $other.SID.Value -and $readers -notcontains $me)
$workplace = Join-Path $pd "FirewallMate-ai-$('0' * 16)"           # as the AI helper leaves one when it is ended
New-Item -ItemType Directory $workplace | Out-Null
Uninstall-New @('/PURGE')
Check 'the empty folder of the AI helper is gone' (-not (Test-Path $workplace))
Remove-LocalUser -Name 'fm-ci-other'

# --------------------------- the published FirewallMate 2.0.1, 2.1.0 and 2.1.1, updated
$later = [ordered]@{
    '2.0.1' = '6A2940DF4FBD4B2037E604405A46C032E6E528D785D24ED8D26EBE0634F8AB3C'
    '2.1.0' = '94B86BC27805EE7DD95981B65B138486B884401B67DB2181884706F687EF21BD'
    '2.1.1' = 'ADF1CA1F13188D8175B883681EF3466E8C4E50403F93B7AD106624247D73B011'
}
foreach ($version in $later.Keys) {
    Install-Published $version $later[$version]
    foreach ($name in $values.Keys) { [IO.File]::WriteAllText((Join-Path $new.State $name), $values[$name] + "`n") }
    $before = Get-Hashes $new.State
    $code = Invoke-Installer @()
    Check "the update from $version exits 0" ($code -eq 0)
    foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
    Stop-Ours
    foreach ($name in 'api.key', 'allowlist.json', 'firewall-off.json', 'respond.json', 'settings.json') {
        Check "$name is as it was in $version" ((Get-FileHash (Join-Path $new.State $name)).Hash -eq $before[$name])
    }
    Check "the history of $version is still there" ((Get-Content (Join-Path $new.State 'alerts.jsonl') -Raw) -match 'ci-200-alert')
    Check 'the program is the new one' ((Get-Content $versionFile) -contains $mine)
    Check 'the task for the threat lists is there' (Test-Task 'FirewallMate Lists')
    Test-Running "$($new.Program)\python\python.exe" $new.Program $new.State
    Check 'nothing planted was loaded by the updated dashboard' (-not (Test-Path $marker))
    Uninstall-New @('/PURGE')
}

Write-Host ''
if ($failed.Count) {
    Write-Host "$($failed.Count) check(s) failed:" -ForegroundColor Red
    $failed | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host 'Replace, update, go back and uninstall all behaved.' -ForegroundColor Green
exit 0
