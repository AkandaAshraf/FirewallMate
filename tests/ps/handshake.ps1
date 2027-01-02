<#
  The launcher and the restart script must find out what is listening on the
  dashboard's port before they send it anything. This runs each script's own
  Test-Dashboard against a port the test controls and prints the verdicts as
  JSON, with a ticket from the launcher's New-Ticket for the Python side to
  check. Nothing here starts a browser or a scheduled task.
#>
param(
    [Parameter(Mandatory)][string]$Repo,
    [Parameter(Mandatory)][int]$Port,
    [Parameter(Mandatory)][string]$Key,
    [int]$TimeoutMs = 0,      # else as long as the script itself waits
    [int]$NoPort = 0          # so many times Windows has no port when a script knocks
)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{}
if ($NoPort) {
    function New-Object {
        param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
        if ($TypeName -eq 'Net.Sockets.TcpClient' -and $script:refusals -gt 0) {
            $script:refusals--
            # as it comes out of Connect()
            throw (New-Object -TypeName Management.Automation.MethodInvocationException -ArgumentList 'no port',
                   ([Net.Sockets.SocketException]10048))
        }
        Microsoft.PowerShell.Utility\New-Object @PSBoundParameters
    }
}
foreach ($name in 'launch.ps1', 'restart.ps1') {
    $names = @('New-Nonce', 'Get-HmacHex', 'Test-NoPort', 'Test-Dashboard', 'Read-Dashboard')
    if ($name -eq 'launch.ps1') { $names += 'New-Ticket' }
    . (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo $name) -Names $names)
    $answers = [ordered]@{}
    $script:refusals = $NoPort

    $limit = @{}
    if ($TimeoutMs) { $limit.TimeoutMs = $TimeoutMs }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $answers.state = Test-Dashboard -Port $Port -Key $Key @limit
    $answers.tookMs = $clock.ElapsedMilliseconds
    $answers.withoutKey = Test-Dashboard -Port $Port -Key '' @limit
    $answers.nonces = @((New-Nonce), (New-Nonce))
    # a published test vector for HMAC-SHA256
    $answers.hmac = Get-HmacHex -Key 'key' -Message 'The quick brown fox jumps over the lazy dog'
    if ($name -eq 'launch.ps1') {
        $answers.ticket = New-Ticket -Port $Port -Key $Key
        $answers.madeAtMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    }

    $result[$name] = $answers
    foreach ($function in $names) { Remove-Item "function:$function" }
}
$result | ConvertTo-Json -Compress -Depth 4
