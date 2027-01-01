<#
.SYNOPSIS
  The one-file installer for real, on a throwaway machine: over ZeroTier
  Sentinel 1.5.0 and 1.6.0 and FirewallMate 2.0.0, 2.0.1, 2.1.0, 2.1.1, 2.2.0 and 2.3.0, an update in place, one that is
  cut off, one that finds a file in use, the way back, and uninstall.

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
$atSignIn = $tasks + 'FirewallMate Advisor'      # Windows starts these again a minute after they were killed, but not if ended
$guard  = 'FirewallMate Guard'                   # starts it again every five minutes, if it does not run
$signs  = 'HKLM:\SOFTWARE\FirewallMate running'  # what that one goes by
$oldTasks = 'ZeroTier Sentinel', 'Active Sessions Monitor'
$psExe  = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$work   = Join-Path $env:TEMP 'fm-ci'
$port   = 5155
$versionFile = Join-Path $new.Program 'ztmon\__init__.py'
$mine   = (Get-Content (Join-Path $repo 'ztmon\__init__.py') | Select-String '^__version__').Line
$failed = @()
New-Item -ItemType Directory -Force $work | Out-Null

function Check($what, [bool]$ok) {
    if ($ok) { Write-Host "  ok    $what" }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; $script:failed += $what }
}
$listed = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B0B6E0B3-3C0F-4E0B-9C55-6F1C5B7E2D41}_is1'
function Get-Listed { return [string](Get-ItemProperty $listed -ErrorAction SilentlyContinue).DisplayVersion }
function Test-Task($name) { return $null -ne (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) }
function Get-Ours {
    return @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" | Where-Object {
        $_.CommandLine -match 'Program Files\\(FirewallMate|ZeroTierSentinel)\\' })
}
function Test-Started($what, $script, $since, $seconds = 20) {
    # By the program that runs, not by the time that the task tells: Windows Server 2022 puts the minute in the place
    # of its seconds, so two starts in one minute look the same there.
    for ($i = 0; $i -lt 2 * $seconds; $i++) {
        $runs = @(Get-Ours | Where-Object { $_.CommandLine -match "\\$([regex]::Escape($script))" -and $_.CreationDate -gt $since })
        if ($runs.Count) { break }
        Start-Sleep -Milliseconds 500
    }
    Write-Host "    | $script runs since: $(($runs | ForEach-Object { $_.CreationDate }) -join ', '); the installer began $since"
    Check $what ($runs.Count -gt 0)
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
function Stop-Watch {
    # The guard first, and switched off, or it would start the rest again in the middle of what follows.
    # Each run of the installer registers it anew, switched on.
    Disable-ScheduledTask -TaskName $guard -ErrorAction SilentlyContinue | Out-Null
    foreach ($name in @($guard) + $atSignIn) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }
    Stop-Ours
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
$shells = '^(powershell|pwsh|cmd|wscript|cscript|mshta)\.exe$'

function Get-InstallerStarts($started, $number, $name) {
    # The names of what the installer started, and what those started. It counts from the installer's own start on.
    $tree = @{}
    foreach ($p in ($started | Sort-Object TIME_CREATED)) {
        if ($tree.ContainsKey([uint32]$p.ParentProcessID)) {
            $tree[[uint32]$p.ProcessID] = $true
            Write-Host "    | $($p.ProcessName) $($p.ProcessID), started by $($p.ParentProcessID): $($p.Line)"
            $p.ProcessName
        } elseif (-not $tree.Count -and $p.ProcessID -eq $number -and $p.ProcessName -eq $name) {
            $tree[[uint32]$number] = $true
        } elseif ($tree.ContainsKey([uint32]$p.ProcessID)) {
            # Windows gives the number of a program that has ended to another one. That one is not the installer's.
            $tree.Remove([uint32]$p.ProcessID)
            Write-Host "    | number $($p.ProcessID) was the installer's and is now $($p.ProcessName), started by $($p.ParentProcessID)"
        }
    }
}

function Invoke-Installer([string[]]$more) {
    # Runs it, and watches its temporary folder and what it starts.
    $log = Join-Path $work 'setup.log'
    Remove-Item $marker -ErrorAction SilentlyContinue      # what an old version loaded does not count
    Register-CimIndicationEvent -Query 'SELECT * FROM Win32_ProcessStartTrace' -SourceIdentifier fm-start
    $folders = @{}
    $lines = @{}        # the command line of a shell that was started, if it still ran when it was looked at
    try {
        $run = Start-Process $exe -PassThru -WorkingDirectory $downloads `
            -ArgumentList (@('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$log`"") + $more)
        $null = $run.Handle
        $deadline = (Get-Date).AddMinutes(5)
        while (-not $run.HasExited -and (Get-Date) -lt $deadline) {
            foreach ($d in @(Get-ChildItem $env:TEMP -Directory -Filter 'is-*.tmp' -ErrorAction SilentlyContinue)) {
                if (-not $folders.ContainsKey($d.FullName)) { try { $folders[$d.FullName] = Get-Acl -LiteralPath $d.FullName } catch { } }
            }
            foreach ($e in @(Get-Event -SourceIdentifier fm-start -ErrorAction SilentlyContinue)) {
                $number = $e.SourceEventArgs.NewEvent.ProcessID
                if ($lines.ContainsKey($e.EventIdentifier) -or $e.SourceEventArgs.NewEvent.ProcessName -notmatch $shells) { continue }
                $lines[$e.EventIdentifier] = "$((Get-CimInstance Win32_Process -Filter "ProcessId=$number" -ErrorAction SilentlyContinue).CommandLine)"
            }
            Start-Sleep -Milliseconds 100
        }
        if (-not $run.HasExited) { throw 'the installer did not finish in five minutes' }
        Start-Sleep 1
        $started = @(Get-Event -SourceIdentifier fm-start -ErrorAction SilentlyContinue | ForEach-Object {
            $_.SourceEventArgs.NewEvent | Add-Member -PassThru -Force NoteProperty Line $lines[$_.EventIdentifier] })
    } finally {
        Unregister-Event fm-start
        Get-Event -SourceIdentifier fm-start -ErrorAction SilentlyContinue | Remove-Event
    }
    $children = Get-InstallerStarts $started $run.Id (Split-Path $exe -Leaf)
    Write-Host "    | started: $(($children | Group-Object | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ')"
    Get-Content $log | Select-String 'task |carried|removed|stopped|installed|NOT|for account' | ForEach-Object { Write-Host "    | $_" }
    Check 'what the installer started was seen' (@($children) -contains 'python.exe')
    Check 'the installer started no PowerShell or command prompt' (-not @($children | Where-Object { $_ -match $shells }).Count)
    Check 'its temporary folder was seen' ($folders.Count -gt 0)
    foreach ($path in $folders.Keys) {
        $writers = @($folders[$path].Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and ([int]$_.FileSystemRights -band 0x500D0046) -and
            $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544', 'S-1-5-18' })
        Check "only administrators can write $(Split-Path $path -Leaf)" ($writers.Count -eq 0)
    }
    if (Test-Path $marker) { Get-Content $marker | ForEach-Object { Write-Host "    ! $_" } }
    Check 'nothing planted was loaded' (-not (Test-Path $marker))
    $left = @(if (Test-Path $new.Program) {
        Get-ChildItem -LiteralPath $new.Program -Force | Where-Object { $_.Name -match '^(new|old|is-\w+\.tmp)$' } | ForEach-Object { $_.Name } })
    $left | ForEach-Object { Write-Host "    | $_" }
    Check 'nothing of the copying is left' (-not $left.Count)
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
try:
    from ztmon import loopback
    other = loopback.other_at($port)        # None: the one that listens wrote itself down as administrator
except (ImportError, AttributeError):
    other = 'an old version'
print(json.dumps({'data': str(core.DATA), 'verdict': verdict, 'ok': bool(state.get('ok')), 'other': other,
                  'elevated': bool(state.get('elevated')), 'errors': state.get('errors')}))
"@
    $r = & $python -E -s $probe | Select-Object -Last 1
    Write-Host "    | $r"
    $r = $r | ConvertFrom-Json
    Check "it runs and proves it holds the key (state in $state)" ($r.verdict -eq 'ours' -and $r.ok -and $r.elevated -and $r.data -eq $state)
    if ($program -eq $new.Program) {
        $known = -not $r.other -or ($r.other -eq 'an old version' -and (Get-Content $versionFile) -notcontains $mine)
        Check 'the shortcut would know it from another program with the key' $known
    }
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
    $again = Get-ScheduledTask -TaskName $guard -ErrorAction SilentlyContinue
    Check 'the guard runs the installed Python, elevated, every five minutes' ($again -and $again.Principal.RunLevel -eq 'Highest' -and
        $again.Actions[0].Execute -like "$($new.Program)\*" -and $again.Actions[0].Arguments -match '^-E -s .*\\guard\.py' -and
        @($again.Triggers).Count -eq 1 -and $again.Triggers[0].Repetition.Interval -eq 'PT5M' -and -not $again.Triggers[0].Repetition.Duration)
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
Stop-Watch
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
Stop-Watch
Remove-Soon (Join-Path $new.Program 'ztmon')
Remove-Soon (Join-Path $new.Program 'python\python314.zip')             # this Python cannot start any more
Remove-Soon (Join-Path $new.State 'api.key')
Set-Content (Join-Path $new.State 'api.key.copying') 'half'
$code = Invoke-Installer @()
Check 'the installer repairs it' ($code -eq 0)
Check 'the interrupted copy of the state was finished' ((Get-FileHash (Join-Path $new.State 'api.key')).Hash -eq $before['api.key'])
Stop-Watch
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
    foreach ($name in $tasks + 'FirewallMate Advisor' + 'FirewallMate Lists' + $guard) { Check "task '$name' is gone" (-not (Test-Task $name)) }
    Check 'the sign that it runs is gone' (-not (Test-Path $signs))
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
# as the versions before made them, as this one does, and two that somebody else made
foreach ($name in 'FirewallMate Block 203.0.113.50', 'ZTSentinel Block 203.0.113.51', 'FirewallMate Block 2001:db8::50') {
    New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block -RemoteAddress ($name -split ' ')[-1] | Out-Null
}
New-NetFirewallRule -Name 'FirewallMate-Block-ci' -DisplayName 'FirewallMate Block 203.0.113.52' -Direction Inbound -Action Block -RemoteAddress 203.0.113.52 | Out-Null
New-NetFirewallRule -Name 'fm-ci-theirs' -DisplayName 'FirewallMate Block 203.0.113.53' -Direction Inbound -Action Block -RemoteAddress 203.0.113.53 | Out-Null
New-NetFirewallRule -DisplayName 'fm-ci unrelated' -Direction Inbound -Action Block -RemoteAddress 203.0.113.50 | Out-Null
Write-Host '-- first with a file held open, so that it has to fail'
$held = [IO.File]::Open((Join-Path $new.State 'api.key'), 'Open', 'Read', 'Read')
$code = Invoke-Installer @()
$held.Dispose()
Check 'a failed install does not exit 0' ($code -ne 0)
Check 'the old program was started again' ((Get-Content (Join-Path $work 'setup.log') -Raw) -match 'ZeroTier Sentinel was started again')
Check 'the old program is still there' ((Test-Path "$($old.Program)\sentinel_app.py") -and (Test-Task $oldTasks[0]))
foreach ($name in $tasks + 'FirewallMate Lists' + $guard) { Check "no task '$name' was left" (-not (Test-Task $name)) }
$code = Invoke-Installer @()
Check 'the installer exits 0' ($code -eq 0)
Stop-Watch
Test-Replaced $before
Check 'the state of the first time was set aside, not lost' (@(Get-ChildItem $pd -Directory -Filter 'FirewallMate.set-aside-*').Count -eq 1)

Write-Host '== uninstall, and delete everything'
Uninstall-New @('/PURGE')
Check 'both state folders are gone' (-not (Test-Path $new.State) -and -not (Test-Path $old.State))
$left = @(Get-NetFirewallRule -DisplayName '*Block 203.0.113.5*', '*Block 2001:db8::50', 'fm-ci unrelated' -ErrorAction SilentlyContinue |
    ForEach-Object { $_.DisplayName } | Sort-Object)
Check "only our own block rules were removed: $($left -join ', ') stay" (($left -join '|') -eq 'FirewallMate Block 203.0.113.53|fm-ci unrelated')
Remove-NetFirewallRule -DisplayName 'fm-ci unrelated', 'FirewallMate Block 203.0.113.53' -ErrorAction SilentlyContinue

# ------------------------------------------------- the zip replaces 1.6.0 too
Install-Old '1.6.0'
$before = Write-OldState
Write-Host '== setup.ps1 from the zip over 1.6.0'
& $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') -NoPause | ForEach-Object { Write-Host "    | $_" }
Check 'setup.ps1 exits 0' ($LASTEXITCODE -eq 0)
Stop-Watch
Test-Replaced $before
& $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') -Uninstall -Purge -NoPause | ForEach-Object { Write-Host "    | $_" }
Check 'everything is gone' (-not (Test-Path $new.Program) -and -not (Test-Path $new.State) -and -not (Test-Path $old.State))

# ------------------------------------- the published FirewallMate 2.0.0, updated
function Install-Published($version, $hash, [string[]]$more = @()) {
    Write-Host "== FirewallMate $version as it was published"
    $published = Join-Path $work "FirewallMate-Setup-$version.exe"
    Invoke-WebRequest -UseBasicParsing -OutFile $published `
        -Uri "https://github.com/AkandaAshraf/FirewallMate/releases/download/v$version/FirewallMate-Setup-$version.exe"
    if ((Get-FileHash $published).Hash -ne $hash) { throw "the published $version is not the file it was" }
    # the old version is not on trial here
    $keep = $env:OPENSSL_CONF, $env:PYTHONHOME, $env:PYTHONPATH
    $env:OPENSSL_CONF = $null; $env:PYTHONHOME = $null; $env:PYTHONPATH = $null
    $run = Start-Process $published -Wait -PassThru -ArgumentList (@('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') + @($more | Where-Object { $_ }))
    $env:OPENSSL_CONF, $env:PYTHONHOME, $env:PYTHONPATH = $keep
    Check "$version installs" ($run.ExitCode -eq 0)
    # A task runs only where its account has a desktop. Where it has none, what a task starts cannot be seen.
    for ($i = 0; $i -lt 40 -and -not @(Get-Ours).Count; $i++) { Start-Sleep -Milliseconds 500 }
    $script:tasksRun = [bool]@(Get-Ours).Count
    if (-not $script:tasksRun) { Write-Host '  NOT TRIED: this machine runs no task of ours, so no start by one is looked for' -ForegroundColor Yellow }
    Start-Sleep 2; Stop-Watch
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
Stop-Watch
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

# --------------------------- the published FirewallMate 2.0.1, 2.1.0, 2.1.1, 2.2.0 and 2.3.0, updated
$later = [ordered]@{
    '2.0.1' = '6A2940DF4FBD4B2037E604405A46C032E6E528D785D24ED8D26EBE0634F8AB3C'
    '2.1.0' = '94B86BC27805EE7DD95981B65B138486B884401B67DB2181884706F687EF21BD'
    '2.1.1' = 'ADF1CA1F13188D8175B883681EF3466E8C4E50403F93B7AD106624247D73B011'
    '2.2.0' = '695921B6BF740254E416265D8DEAFC3F068A836C584820D60318E2DC435E2DA7'
    '2.3.0' = 'A86132C352801095DE22116A2E2D385AD0CCBC3AFB7DFCE675CF58C0E5D9FB77'
}
$whole = '2.2.0', '2.3.0'      # these with the AI helper, with blocks, and with updates that break: 2.3.0 gave its blocks a mark
function Get-Program {
    # every file of the program, but not what the running program writes beside itself
    return (Get-ChildItem -LiteralPath $new.Program -Recurse -File | Where-Object {
        $_.FullName -notlike "$($new.Program)\new\*" -and $_.FullName -notmatch '\\__pycache__\\|\\unins\d+\.' } | Sort-Object FullName |
        ForEach-Object { "$($_.FullName) $((Get-FileHash -LiteralPath $_.FullName).Hash)" })
}
function Test-Whole($what, $was, $beside = '^$') {
    # Says which files are not as they were. $beside: the names that may lie there now and did not before.
    $differ = @(Compare-Object $was @(Get-Program) -CaseSensitive)
    $differ | Select-Object -First 20 | ForEach-Object { Write-Host "    | $($_.SideIndicator) $($_.InputObject)" }
    $other = @($differ | Where-Object {
        $_.SideIndicator -ne '=>' -or (Split-Path ($_.InputObject -replace ' [0-9A-F]{64}$') -Leaf) -notmatch $beside })
    Check $what ($was.Count -gt 100 -and -not $other.Count)
}
function Test-BrokenUpdates($version) {
    # A power cut or a full disk in the middle of an update left tasks that start a program that is gone.
    $was = @(Get-Program)
    Check "Windows lists $version" ((Get-Listed) -eq $version)
    Write-Host '== an update that is cut off while it copies'
    $run = Start-Process $exe -PassThru -WorkingDirectory $downloads -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'
    $deadline = (Get-Date).AddMinutes(2)
    while (-not (Test-Path "$($new.Program)\new\*") -and -not $run.HasExited -and (Get-Date) -lt $deadline) { }
    # it runs as two programs: the one that was started, and the one that this unpacked
    Get-Process | Where-Object { $_.Name -like 'FirewallMate-Setup*' } | Stop-Process -Force
    Start-Sleep 2
    Check 'it was cut off half-way' ((Test-Path "$($new.Program)\new\*") -and -not (Test-Path "$($new.Program)\old"))
    # the uninstaller of the new one lies beside it, as Inno Setup keeps it until all the rest is done
    Test-Whole 'the version before is whole' $was '^is-\w+\.tmp$'
    Set-Content -Encoding ascii "$($new.Program)\is-0CI0CI0CI0.tmp" 'one is there in any case'
    Test-Running "$($new.Program)\python\python.exe" $new.Program $new.State

    Write-Host '== an update that finds a file of the version before in use'
    $began = Get-Date
    $held = [IO.File]::Open("$($new.Program)\static\sentinel.ico", 'Open', 'Read', 'None')
    try { $code = Invoke-Installer @() } finally { $held.Close() }
    Check 'it does not say that it worked' ($code -eq 1)
    Test-Whole 'the version before is whole again' $was
    Check "Windows still lists the version that is there, $(Get-Listed)" ((Get-Listed) -eq $version)
    if ($script:tasksRun) {
        Test-Started 'the version before was started again' 'sentinel_app.py' $began
        Test-Started 'and its AI helper too' 'advisor.py' $began
    }
    Stop-Watch
}
function Invoke-Blocks($code) {
    # The installed program's own functions for its block rules, on the rules of this Windows.
    $file = Join-Path $work 'blocks.py'
    Set-Content -Encoding ascii $file (@('import os', "os.environ.pop('OPENSSL_CONF', None)", 'import json',
        'from ztmon import block') + $code)
    $said = & "$($new.Program)\python\python.exe" -E -s $file | Select-Object -Last 1
    Write-Host "    | $said"
    return ($said | ConvertFrom-Json)
}
function Add-OldBlocks($version) {
    Write-Host "== block rules as $version makes them, and two that are not its own"
    $said = Invoke-Blocks "print(json.dumps([block.block(ip, 'ci')['ip'] for ip in ('203.0.113.61', '2001:db8::61')]))"
    Check "$version made two" (@($said).Count -eq 2)
    New-NetFirewallRule -Name 'fm-ci-theirs-62' -DisplayName 'FirewallMate Block 203.0.113.62' -Direction Inbound -Action Block -RemoteAddress 203.0.113.62 | Out-Null
    New-NetFirewallRule -DisplayName 'FirewallMate Block 203.0.113.63' -Direction Inbound -Action Allow -RemoteAddress 203.0.113.63 | Out-Null
}
function Test-OldBlocks($version) {
    Write-Host '== what the new version makes of them'
    $said = Invoke-Blocks @'
def on(): return sorted(row['ip'] for row in block.list_blocks() if row['enabled'])
def lift(ip):
    try: return bool(block.unblock(ip))
    except block.BlockError as exc: return str(exc)
before = on()
gone = [lift(ip) for ip in ('203.0.113.61', '2001:db8::61', '203.0.113.62', '203.0.113.63')]
after = on()
block.block('203.0.113.64', 'ci'); block.block('203.0.113.64', 'ci')
print(json.dumps({'before': before, 'gone': gone, 'after': after, 'new': on(), 'lifted': lift('203.0.113.64')}))
'@
    Check 'it lists those that block, and not the one that lets in' ((@($said.before) -join ' ') -eq '2001:db8::61 203.0.113.61 203.0.113.62')
    Check "it lifts both of $version" ($said.gone[0] -eq $true -and $said.gone[1] -eq $true)
    Check 'it says that the other two stay' ($said.gone[2] -match 'stays, because' -and $said.gone[3] -match 'stays, because')
    Check 'only the one that somebody else made still blocks' ((@($said.after) -join ' ') -eq '203.0.113.62')
    Check 'it makes one of its own, once, and lifts it' ((@($said.new) -join ' ') -eq '203.0.113.62 203.0.113.64' -and $said.lifted -eq $true)
    $left = @(Get-NetFirewallRule -DisplayName 'FirewallMate Block *' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName } | Sort-Object)
    Check "Windows has the same: $($left -join ', ')" (($left -join '|') -eq 'FirewallMate Block 203.0.113.62|FirewallMate Block 203.0.113.63')
    Remove-NetFirewallRule -DisplayName 'FirewallMate Block 203.0.113.62', 'FirewallMate Block 203.0.113.63' -ErrorAction SilentlyContinue
}
function Test-LooseFile {
    Write-Host '== an update of a program that somebody let others change'
    $all = $tasks + 'FirewallMate Lists' + 'FirewallMate Advisor' + $guard
    $extra = Join-Path $new.Program 'added.py'
    Set-Content -Encoding ascii $extra 'x = 1'
    & icacls $extra /grant '*S-1-5-32-545:(M)' /Q | Out-Null
    $code = Invoke-Installer @()
    Check 'it is refused' ($code -eq 1)
    $said = Get-Content (Join-Path $work 'setup.log') -Raw
    Check 'it says which file, and that nothing watches now' ($said -match 'added\.py' -and $said -match 'does not watch this PC until')
    foreach ($name in $all) { Check "task '$name' is switched off" ((Get-ScheduledTask -TaskName $name).State -eq 'Disabled') }
    Check 'nothing of it is running' (@(Get-Ours).Count -eq 0)
    Remove-Item $extra
    $code = Invoke-Installer @()
    Check 'without that file it installs' ($code -eq 0)
    foreach ($name in $all) { Check "task '$name' is switched on again" ((Get-ScheduledTask -TaskName $name).State -ne 'Disabled') }
    Stop-Watch
}
function Read-Gaps { return @(Get-Content (Join-Path $new.State 'alerts.jsonl') | Where-Object { $_ -match '"kind": ?"not-watched"' }) }
function Wait-Sign($not) {
    # The number of the FirewallMate that gives signs of life now, once it is another one.
    for ($i = 0; $i -lt 120; $i++) {
        $now = [string](Get-ItemProperty $signs -ErrorAction SilentlyContinue).pid
        if ($now -and $now -ne $not) { return $now }
        Start-Sleep -Milliseconds 500
    }
    return ''
}
function Test-Guard {
    Write-Host '== it is ended, and later it stands still'
    if (-not $script:tasksRun) { Write-Host '  NOT TRIED: this machine runs no task of ours' -ForegroundColor Yellow; return }
    Add-Type -Namespace Ci -Name Halt -MemberDefinition '[DllImport("ntdll")] public static extern int NtSuspendProcess(IntPtr h);'
    $first = Wait-Sign ''
    Check 'the installed one gives signs of life' ($first -and (Get-CimInstance Win32_Process -Filter "ProcessId=$first").CommandLine -match '\\sentinel_app\.py')
    $acl = Get-Acl $signs
    $others = @($acl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and ([int]$_.RegistryRights -band 0x500D0026) -and
        $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544', 'S-1-5-18' })
    Check 'only administrators can write them' ($acl.AreAccessRulesProtected -and -not $others.Count)
    Check 'nothing is said about an update' (-not (Read-Gaps).Count)
    Start-ScheduledTask -TaskName $guard
    Start-Sleep 10
    Check 'the guard leaves one that runs alone' ([string](Get-ItemProperty $signs).pid -eq $first -and (Get-Process -Id $first -ErrorAction SilentlyContinue))

    $began = Get-Date
    Stop-ScheduledTask -TaskName 'FirewallMate'
    Stop-Ours
    Start-ScheduledTask -TaskName $guard
    Test-Started 'the guard starts one that was ended again' 'sentinel_app.py' $began 60
    $second = Wait-Sign $first
    $given = Get-Date
    Start-Sleep 5
    # what is not told yet stands in the signs, and the next start would tell both times as one
    for ($i = 0; $i -lt 110 -and (Get-ItemProperty $signs).PSObject.Properties.Name -contains 'untold'; $i++) { Start-Sleep -Milliseconds 500 }
    Write-Host "    | told after $([int]((Get-Date) - $given).TotalSeconds) s at the latest"
    $said = @(Read-Gaps)
    $said | ForEach-Object { Write-Host "    | $_" }
    Check 'and it says from when to when nobody watched' ($said.Count -eq 1 -and $said[0] -match 'did not watch from \d\d:\d\d to \d\d:\d\d' -and $said[0] -match '"stood": ?false')

    $still = Get-Process -Id $second
    [void][Ci.Halt]::NtSuspendProcess($still.Handle)
    Set-ItemProperty $signs seen ([string]([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 900))      # as if for a quarter of an hour
    $began = Get-Date
    Start-ScheduledTask -TaskName $guard
    Test-Started 'one that stands still is replaced' 'sentinel_app.py' $began 200
    Check 'after a second look' (((Get-Date) - $began).TotalSeconds -gt 90)
    Check 'and was ended first' $still.HasExited
    $third = Wait-Sign $second
    Start-Sleep 5
    for ($i = 0; $i -lt 110 -and (Get-ItemProperty $signs).PSObject.Properties.Name -contains 'untold'; $i++) { Start-Sleep -Milliseconds 500 }
    $said = @(Read-Gaps)
    Check 'it says so' ($third -and $said.Count -eq 2 -and $said[1] -match 'stood still' -and $said[1] -match '"stood": ?true')
    # as long as the note of this try is there, the next look at one that does not run is the second
    for ($i = 0; $i -lt 90 -and (Get-ItemProperty $signs).PSObject.Properties.Name -contains 'tried'; $i++) { Start-Sleep -Milliseconds 500 }
    Check 'and takes the note of the try away' ((Get-ItemProperty $signs).PSObject.Properties.Name -notcontains 'tried')

    # its own five minutes must not come between these two looks
    foreach ($name in $guard, 'FirewallMate') {
        [void](Disable-ScheduledTask -TaskName $name)
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    }
    Stop-Ours
    foreach ($code in 0, 1) {
        $look = Start-Process "$($new.Program)\python\python.exe" '-E', '-s', "`"$($new.Program)\guard.py`"" -Wait -PassThru -WindowStyle Hidden
        Check "look $(1 + $code) at one that cannot be started ends with $code, $($look.ExitCode)" ($look.ExitCode -eq $code)
    }
    $words = Get-ItemProperty $signs
    Check 'it wrote down that it tried' ($words.PSObject.Properties.Name -contains 'tried')
    # it notes that only if Windows took the notification. Whether anybody saw one, no machine can say
    Write-Host "    | Windows took the guard's notification: $($words.PSObject.Properties.Name -contains 'told')"
    'FirewallMate', $guard | ForEach-Object { [void](Enable-ScheduledTask -TaskName $_) }
    $began = Get-Date
    Start-ScheduledTask -TaskName $guard
    Test-Started 'and it starts one as soon as that is possible' 'sentinel_app.py' $began 60
    [void](Wait-Sign $third)
    Start-Sleep 30                              # its second sign of life takes the note away
    Check 'then nothing of that is left' (-not ((Get-ItemProperty $signs).PSObject.Properties.Name -match '^(tried|told)$'))
}
function Test-Question {
    Write-Host '== it asks in a window of its own before it watches less'
    if (-not $script:tasksRun) { Write-Host '  NOT TRIED: this machine runs no task of ours' -ForegroundColor Yellow; return }
    $said = & "$($new.Program)\python\python.exe" -E -s (Join-Path $PSScriptRoot 'ci_question.py') | Select-Object -Last 1
    Write-Host "    | $said"
    $said = $said | ConvertFrom-Json
    if (-not $said.apart) { Write-Host '  NOT TRIED: this Windows keeps no rights apart, so nothing is below' -ForegroundColor Yellow }
    elseif ($said.below[1] -eq 'exit code 3221225794' -and $said.told[1][0] -eq $said.below[1]) {
        Write-Host '  NOT TRIED: this machine starts no program with fewer rights, so nobody below pressed OK' -ForegroundColor Yellow
    } else {
        Check 'a program with fewer rights cannot press OK' ($said.below[1] -eq 'refused')
        Check 'nor in one that only tells something' ($said.told[1][0] -eq 'refused')
    }
    Check 'OK there counts as read' ($said.told[0] -eq $true -and $said.told[1][1] -eq 'sent')
    Check 'and nobody there does not' ($said.'told nobody'[0] -eq $false)
    Write-Host "    | closed with its X it counts as read: $($said.'told and closed'[0]). This machine shows notifications: $($said.'shows notifications')"
    $temporary = Join-Path $new.State 'temp'
    Check 'PowerShell writes for a moment only below the state folder' ((Test-Path -LiteralPath $temporary -PathType Container) -and
        -not @((Get-Acl -LiteralPath $temporary).Access | Where-Object { -not $_.IsInherited }).Count)
    Check 'no answer is a no' ($said.below[0] -eq 409 -and $said.'still on')
    Check 'OK in the window does it' ($said.yes[0] -eq 200 -and $said.yes[1] -eq 'sent' -and $said.off)
    Check 'switching on again needs no question' ($said.'on again' -eq 200)
    Write-Host "    | the window took the keyboard by itself: $($said.'in front'[1][0])"
    if ($said.keys[1] -eq 'typed' -and $said.'in front'[1][1] -eq 'typed') {
        Check 'typing that was meant for another program is no yes' ($said.'in front'[0] -eq 409 -and $said.'on after typing')
        Check 'an arrow and Enter are one' ($said.keys[0] -eq 200 -and $said.'off by keys')
    } else { Write-Host '  NOT TRIED: this machine gave the window no keyboard' -ForegroundColor Yellow }
    # not a promise, only so that SECURITY.md says what is so
    Write-Host "    | an ordinary program ended the watch: $($said.'ended from below' | ConvertTo-Json -Compress)"
    Check 'the history has the question and what was done' (($said.history -contains 'Asked, not confirmed: Switch the notifications off?') -and
        ($said.history -contains 'Notifications switched off'))
}
function Test-Kept($version, $before, $names) {
    foreach ($name in $names) {
        Check "$name is as it was in $version" ((Get-FileHash (Join-Path $new.State $name)).Hash -eq $before[$name])
    }
}
foreach ($version in $later.Keys) {
    $all = $version -in $whole
    $kept = 'api.key', 'allowlist.json', 'firewall-off.json', 'respond.json', 'settings.json'
    Install-Published $version $later[$version] $(if ($all) { '/TASKS=advisor' })
    foreach ($name in $values.Keys) { [IO.File]::WriteAllText((Join-Path $new.State $name), $values[$name] + "`n") }
    $before = Get-Hashes $new.State
    if ($all) { Add-OldBlocks $version; Test-BrokenUpdates $version }
    # a permission that somebody once gave one file must not survive
    & icacls (Join-Path $new.Program 'sentinel_app.py') /grant '*S-1-5-32-545:(M)' /Q | Out-Null
    $code = Invoke-Installer @()
    Check "the update from $version exits 0" ($code -eq 0)
    if ($version -eq $whole[-1]) {
        Test-Guard
        Test-Kept $version $before $kept
        $kept = $kept | Where-Object { $_ -ne 'settings.json' }     # what is switched next is written there
        Test-Question
    }
    Stop-Watch
    # not while it runs: Python then writes files beside the program, under names that are gone a moment later
    Check 'no file of the program has permissions of its own' (-not @(Get-ChildItem $new.Program -Recurse -File | Where-Object {
        @((Get-Acl -LiteralPath $_.FullName).Access | Where-Object { -not $_.IsInherited }).Count }).Count)
    Test-Kept $version $before $kept
    Check "the history of $version is still there" ((Get-Content (Join-Path $new.State 'alerts.jsonl') -Raw) -match 'ci-200-alert')
    Check 'the program is the new one' ((Get-Content $versionFile) -contains $mine)
    Check 'the task for the threat lists is there' (Test-Task 'FirewallMate Lists')
    Check 'who had the AI helper has it, and nobody else' ((Test-Task 'FirewallMate Advisor') -eq $all)
    Check "Windows lists the new version, $(Get-Listed)" ($mine -eq "__version__ = `"$(Get-Listed)`"")
    Test-Running "$($new.Program)\python\python.exe" $new.Program $new.State
    Check 'nothing planted was loaded by the updated dashboard' (-not (Test-Path $marker))
    if ($all) { Test-OldBlocks $version }
    if ($version -eq $whole[-1]) { Test-LooseFile }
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
