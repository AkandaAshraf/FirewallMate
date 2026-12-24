<#
  How collect.ps1 takes "nothing found" on a Windows in another language. A
  stand-in for Get-WinEvent answers; no log is read.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
$MaxEvents = 5
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'ztmon\collect.ps1') `
        -Names 'Test-NoEvents', 'Read-SecurityEvents')
function Get-WinEvent {
    param($LogName, $FilterXPath, $MaxEvents, $ErrorAction)
    $id, $words = $FilterXPath -split '\|'
    throw (New-Object System.Management.Automation.ErrorRecord((New-Object Exception $words), $id, 'ObjectNotFound', $null))
}
$none = @(Read-SecurityEvents 'NoMatchingEventsFound|Es wurden keine Ereignisse gefunden, die den Kriterien entsprechen.').Count
$refused = try { $null = Read-SecurityEvents 'Unauthorized|No events were found'; 'hidden' } catch { 'said' }
# and what this Windows itself says, for a log everybody may read
Remove-Item function:Get-WinEvent
$real = try { $null = Get-WinEvent -LogName Application -FilterXPath '*[System[(EventID=64999)]]' -MaxEvents 1 -EA Stop; 'found' } catch { [bool](Test-NoEvents $_) }
ConvertTo-Json -Compress ([ordered]@{ none = $none; refused = $refused; real = $real })
