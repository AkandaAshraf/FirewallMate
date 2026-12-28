<#
  What collect.ps1 takes from what the ZeroTier service says of a network. The two
  answers are made up, in the form of service/OneService.cpp in ZeroTier's source:
  one of today, and one of a version that knew no DNS servers yet.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'ztmon\collect.ps1') `
        -Names 'Get-ZtNetworkRow', 'AsArray')
$full = @'
{"id":"1234567890abcdef","nwid":"1234567890abcdef","mac":"02:11:22:33:44:55","name":"home","status":"OK","type":"PRIVATE",
 "mtu":2800,"dhcp":false,"bridge":false,"broadcastEnabled":true,"portError":0,"netconfRevision":7,
 "allowManaged":true,"allowGlobal":false,"allowDefault":false,"allowDNS":true,"assignedAddresses":["10.10.10.201/24"],
 "routes":[{"target":"10.10.10.0/24","via":null,"flags":0,"metric":0},{"target":"0.0.0.0/0","via":"10.10.10.9","flags":0,"metric":0}],
 "dns":{"domain":"example.test","servers":["10.10.10.9"]}}
'@ | ConvertFrom-Json
$old = @'
{"id":"1234567890abcdef","nwid":"1234567890abcdef","name":"","status":"OK","type":"PRIVATE","bridge":false,
 "allowGlobal":false,"allowDefault":false,"assignedAddresses":[],"routes":[]}
'@ | ConvertFrom-Json
ConvertTo-Json -Compress -Depth 6 ([ordered]@{ full = (Get-ZtNetworkRow $full); old = (Get-ZtNetworkRow $old) })
