<#
  Runs harden.ps1's own switching and undo functions against made-up rules.
  The firewall commands below stand in for Windows' own: a function of the
  same name goes first. No firewall rule is read or changed.
#>
param([Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Dir)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'harden.ps1') `
        -Names 'Test-OpenToPublic', 'Get-UndoRefusal', 'Read-UndoLog', 'Write-UndoLog', 'Close-Rules', 'Restore-Rules')

$log = Join-Path $Dir 'harden-log.json'
$rules = @{}
$script:stuck = @()        # rules Windows refuses to change
$script:atFirst = $null    # what the log held when the first rule was switched

function Get-NetFirewallRule($Name) {
    if (-not $rules.ContainsKey($Name)) { Write-Error "No rule $Name" -Category ObjectNotFound -ErrorAction Stop }
    [PSCustomObject]@{ Name = $Name; DisplayName = "Rule $Name"; Direction = 'Inbound'; Action = 'Allow'
                       Profile = 'Public'; Enabled = [string]$rules[$Name] }
}
function Disable-NetFirewallRule($Name) {
    if ($null -eq $script:atFirst) { $script:atFirst = Logged }
    if ($script:stuck -contains $Name) { throw 'the service is busy' }
    if ($Name -ne 'silent') { $rules[$Name] = $false }
}
function Enable-NetFirewallRule($Name) {
    if ($script:stuck -contains $Name) { throw 'the service is busy' }
    $rules[$Name] = $true
}
function Get-NetFirewallApplicationFilter { process { [PSCustomObject]@{ Program = 'Any' } } }
function Get-NetFirewallPortFilter { process { [PSCustomObject]@{ LocalPort = 'Any' } } }
function Logged {
    if (-not (Test-Path -LiteralPath $log)) { return '-' }
    @((Get-Content -LiteralPath $log -Raw | ConvertFrom-Json).disabled | ForEach-Object { $_.name }) -join ','
}
function Target($name) { [PSCustomObject]@{ name = $name; displayName = "Rule $name"; profile = 'Public' } }
function Start-Rules { $rules.Clear(); foreach ($n in $args) { $rules[$n] = $true }; $script:stuck = @(); $script:atFirst = $null }

$out = [ordered]@{}

Start-Rules 'a' 'b'
$out.closed = @(Close-Rules $log @((Target 'a'), (Target 'b'))).Count
$out.logBeforeTheFirst = $script:atFirst
Start-Rules 'c'
[void](Close-Rules $log @((Target 'c')))
$out.secondRunKeepsTheFirst = Logged

# one that fails, one that says it worked and did not, one with a pattern for a name
Remove-Item $log
Start-Rules 'a' 'b' 'silent' 'x*'
$script:stuck = @('b')
$out.closedOfFour = @(Close-Rules $log @((Target 'a'), (Target 'b'), (Target 'silent'), (Target 'x*'))).Count
$out.logAfterFailures = Logged
$out.patternLeftAlone = $rules['x*']

# a log that is damaged, then one that another program holds
foreach ($how in 'damaged', 'held') {
    Start-Rules 'a'
    $hold = $null
    if ($how -eq 'damaged') { [IO.File]::WriteAllText($log, '{"disabled": [{"na') }
    else {
        [IO.File]::WriteAllText($log, '{"disabled": []}')
        $hold = [IO.File]::Open($log, 'Open', 'Read', 'None')
    }
    try { [void](Close-Rules $log @((Target 'a'))); $said = 'went on' } catch { $said = $_.Exception.Message }
    if ($hold) { $hold.Close() }
    $out[$how] = [ordered]@{ said = $said; ruleStillOn = $rules['a']; log = [IO.File]::ReadAllText($log) }
}

# undo: one cannot be switched back on, one is gone
Remove-Item $log
Start-Rules 'a' 'b' 'c'
[void](Close-Rules $log @((Target 'a'), (Target 'b'), (Target 'c')))
$rules.Remove('c')
$script:stuck = @('b')
$out.restored = Restore-Rules $log
$out.logAfterUndo = Logged
$script:stuck = @()
$out.restoredLater = Restore-Rules $log
$out.logAtTheEnd = Logged
$out.leftBehind = @(Get-ChildItem -LiteralPath $Dir).Count

$out | ConvertTo-Json -Compress -Depth 4
