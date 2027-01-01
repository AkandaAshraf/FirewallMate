<#
  The collector asks the Security log for sign-ins with five XPath queries. A
  query the event log service rejects returns nothing, and Get-WinEvent
  reports that exactly like "no events" - the collector would look healthy
  and see no sign-ins at all. This hands the real queries to the service,
  against the Application log (readable without administrator rights; the
  query language is the same for every log), and says whether each was
  accepted. A deliberately broken query is sent too, to prove the check can
  tell the difference. Prints JSON.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'ztmon\collect.ps1') `
    -Names 'Get-FailedLogonXPath', 'Get-LogonXPath', 'Get-DesktopLogonXPath', 'Get-NetworkLogonXPath', `
        'Get-NamelessLogonXPath', 'Get-KeyLogonXPath', 'LeafName')

function Test-Query([string]$xpath) {
    try {
        $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Application', 'LogName', $xpath)
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
        $null = $reader.ReadEvent()
        $reader.Dispose()
        return $true
    } catch {
        return $false
    }
}

$failed = Get-FailedLogonXPath 3600000
$desktop = Get-DesktopLogonXPath 3600000
$network = Get-NetworkLogonXPath 3600000
$nameless = Get-NamelessLogonXPath 3600000
$keyed = Get-KeyLogonXPath 3600000 'C:\Windows\System32\svchost.exe'
[ordered]@{
    failed = [ordered]@{ xpath = $failed; accepted = (Test-Query $failed) }
    desktop = [ordered]@{ xpath = $desktop; accepted = (Test-Query $desktop) }
    network = [ordered]@{ xpath = $network; accepted = (Test-Query $network) }
    nameless = [ordered]@{ xpath = $nameless; accepted = (Test-Query $nameless) }
    keyed = [ordered]@{ xpath = $keyed; accepted = (Test-Query $keyed) }
    plain = (Test-Query '*[System[(EventID=1)]]')
    broken = (Test-Query ($network + ' and ((('))
    unknownFunction = (Test-Query "*[System[nosuchfunction(EventID)='1']]")
    leaf = @((LeafName 'C:\Windows\System32\svchost.exe'), (LeafName '-'), (LeafName ''), (LeafName 'sshd.exe'))
} | ConvertTo-Json -Compress -Depth 4
