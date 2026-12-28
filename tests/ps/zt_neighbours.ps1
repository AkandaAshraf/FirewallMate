<#
  What collect.ps1 takes from Windows' neighbour table for the ZeroTier networks.
  The rows are made up; adapter 7 is on a network, adapter 9 is not.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'ztmon\collect.ps1') `
        -Names 'Read-ZtNeighbours', 'NewList')
$script:table = NewList
function Row($ifIndex, $ip, $card, $state) {
    $script:table.Add([pscustomobject]@{ ifIndex = [uint32]$ifIndex; IPAddress = $ip; LinkLayerAddress = $card; State = $state })
}
Row 7 '10.10.10.55' '02-11-22-33-44-55' 'Stale'
Row 7 '10.10.10.56' '02-11-22-33-44-56' 'Reachable'
Row 7 '10.10.10.57' '00-00-00-00-00-00' 'Unreachable'
Row 7 '10.10.10.58' '' 'Incomplete'
Row 7 '10.10.10.59' '' 'Permanent'
Row 7 'fe80::55%7' '02-11-22-33-44-55' 'Stale'
Row 9 '192.168.50.7' '02-11-22-33-44-57' 'Reachable'
$near = NewList
$cards = NewList
Read-ZtNeighbours $script:table @{ 7 = '1234567890abcdef' } $near $cards
$script:table = NewList
foreach ($n in 1..5001) { Row 7 "10.11.$([math]::Floor($n / 256)).$($n % 256)" '02-11-22-33-44-55' 'Stale' }
$many = NewList
$said = try { Read-ZtNeighbours $script:table @{ 7 = '1234567890abcdef' } (NewList) $many; '' } catch { $_.Exception.Message }
ConvertTo-Json -Compress -Depth 4 ([ordered]@{ near = $near.ToArray(); cards = $cards.ToArray(); many = $many.Count; said = $said })
