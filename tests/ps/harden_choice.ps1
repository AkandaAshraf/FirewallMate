<#
  Runs harden.ps1's own choice of rules on made-up ones. Nothing is read or
  changed.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'harden.ps1') `
        -Names 'Test-OpenToPublic', 'Select-Targets')
$rules = @(); $apps = @{}; $ports = @{}; $from = @{}
function Add-Rule($name, $owner, $package, $protocol, $program, $noFilter) {
    $script:rules += [PSCustomObject]@{ InstanceID = $name; Name = $name; DisplayName = $name; Profile = 'Any'; Owner = $owner }
    if ($noFilter -ne 'app') { $apps[$name] = [PSCustomObject]@{ Program = $program; Package = $package } }
    if ($noFilter -ne 'port') { $ports[$name] = [PSCustomObject]@{ LocalPort = 'Any'; Protocol = $protocol } }
    if ($noFilter -ne 'from') { $from[$name] = [PSCustomObject]@{ RemoteAddress = @('192.0.2.1', '192.0.2.2') } }
}
Add-Rule 'open' $null $null 'Any' 'Any' ''
Add-Rule 'openFromUnknown' $null $null 'Any' 'Any' 'from'
Add-Rule 'oneUser' 'S-1-5-21-1' $null 'Any' 'Any' ''
Add-Rule 'oneApp' $null 'S-1-15-2-1' 'Any' 'Any' ''
Add-Rule 'ping' $null $null 'ICMPv4' 'Any' ''
Add-Rule 'program' $null $null 'Any' 'C:\x.exe' ''
Add-Rule 'noProgramRead' $null $null 'Any' 'Any' 'app'
Add-Rule 'noPortRead' $null $null 'Any' 'Any' 'port'
$one = Select-Targets $rules $apps $ports $from $false
$two = Select-Targets $rules $apps $ports $from $true
ConvertTo-Json -Compress ([ordered]@{
    targets = @($one.targets | ForEach-Object { $_.name }) -join ','
    from = @($one.targets | ForEach-Object { $_.from }) -join ';'
    confined = $one.confined; unread = @($one.unread) -join ','
    withPing = @($two.targets | ForEach-Object { $_.name }) -join ',' })
