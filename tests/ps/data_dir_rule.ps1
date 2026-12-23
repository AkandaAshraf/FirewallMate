<#
  The launcher and the restart script each decide where state lives. They must
  agree with ztmon/core.py, or the shortcut reads a different access key from
  the one the dashboard is using. Prints each script's answer as JSON.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{}
foreach ($name in 'launch.ps1', 'restart.ps1') {
    . (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo $name) -Names 'Get-DataDir')
    $answers = [ordered]@{}

    $env:ZTSENTINEL_DATA = $null
    $root = Join-Path $env:ProgramFiles 'FirewallMate'
    $answers.installed = Get-DataDir
    $root = (Join-Path $env:ProgramFiles 'zerotiersentinel').ToUpper()      # case must not matter
    $answers.installedOtherCase = Get-DataDir
    $root = 'C:\Somewhere\Else\FirewallMate'
    $answers.checkout = Get-DataDir
    $root = (Join-Path $env:ProgramFiles 'FirewallMate') + '\'        # a trailing slash must not matter
    $answers.installedTrailingSlash = Get-DataDir
    $root = $env:ProgramFiles + 'Other\FirewallMate'                  # a folder that only starts the same
    $answers.lookalike = Get-DataDir
    # The variable moves a checkout's state. An installed copy ignores it.
    $env:ZTSENTINEL_DATA = 'C:\Custom\State'
    $root = 'C:\Somewhere\Else\FirewallMate'
    $answers.override = Get-DataDir
    $root = Join-Path $env:ProgramFiles 'FirewallMate'
    $answers.overrideInstalled = Get-DataDir
    $env:ZTSENTINEL_DATA = $null

    $result[$name] = $answers
    Remove-Item function:Get-DataDir
}
$result.programData = Join-Path $env:ProgramData 'FirewallMate'
$result | ConvertTo-Json -Compress -Depth 4
