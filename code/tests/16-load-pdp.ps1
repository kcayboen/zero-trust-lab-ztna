#Requires -Version 5.1
<#
.SYNOPSIS
    16 - Concurrent policy decision load test on DC01 (panel revision, 2026-12-04).
.DESCRIPTION
    Runs -Clients concurrent PDP clients. Each runspace loads the functions of 06-policy-decision.ps1
    (the script text up to its "# Main" block, so the decision code and its timer are the same as in
    S2), declares one warm-up decision, waits for the common start time, then makes -Iterations
    decisions from the fixed S2 case file (100 cases, 50 allow / 50 deny), starting at a different
    offset per client. Each client writes its decision log to its own folder (no file contention);
    the Application event log is written as in S2.
    Output: <ResultRoot>\load-pdp-<Label>.csv (one row per decision).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][int]$Clients,
    [int]$Iterations = 20,
    [Parameter(Mandatory = $true)][string]$Label,
    [string]$Pdp = 'C:\ZTNA\config\06-policy-decision.ps1',
    [string]$CaseFile = 'C:\ZTNA\cases\S2-rbac-cases.csv',
    [string]$ResultRoot = 'C:\ZTNA\results\load'
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $ResultRoot | Out-Null
$lines = Get-Content -LiteralPath $Pdp
$cut = ($lines | Select-String -Pattern '^# Main\s*$' | Select-Object -First 1).LineNumber
if (-not $cut) { throw 'no "# Main" marker in the PDP script' }
$lib = ($lines[0..($cut - 3)] -join "`n")   # stop before the dashed line above "# Main"

$loop = @'

Initialize-ZtnaEventSource
$w = $LoadCases[0]
$null = Invoke-ZtnaPolicyDecision -User $w.User -Device $w.Device -DeviceMac '' -Resource $w.Resource -Port ([int]$w.Port) -Scenario 'LOAD-warmup' -CaseId 'WARMUP' -Trial ''
while ([DateTime]::UtcNow -lt $LoadStart) { Start-Sleep -Milliseconds 5 }
for ($i = 0; $i -lt $LoadIter; $i++) {
    $c = $LoadCases[($LoadId * 7 + $i) % $LoadCases.Count]
    $t0 = [DateTime]::UtcNow
    $d = Invoke-ZtnaPolicyDecision -User $c.User -Device $c.Device -DeviceMac '' -Resource $c.Resource -Port ([int]$c.Port) -Scenario $LoadLabel -CaseId $c.CaseId -Trial '' -Expected $c.Expected
    [pscustomobject]@{ Client = $LoadId; Iter = $i; CaseId = $c.CaseId; StartUtc = $t0.ToString('o'); LatencyMs = $d.LatencyMs
        Decision = $d.Decision; Expected = $c.Expected; Match = ($d.Decision -eq $c.Expected) }
}
'@
$start = [DateTime]::UtcNow.AddSeconds(8 + $Clients * 0.4)   # time for every runspace to load and warm up
$pool = [RunspaceFactory]::CreateRunspacePool(1, $Clients); $pool.Open()
$jobs = foreach ($id in 0..($Clients - 1)) {
    $ps = [PowerShell]::Create(); $ps.RunspacePool = $pool
    $head = "`$LoadId=$id; `$LoadIter=$Iterations; `$LoadLabel='$Label'; " +
            "`$LoadStart=[DateTime]::Parse('$($start.ToString('o'))').ToUniversalTime(); " +
            "`$LoadCases=@(Import-Csv -LiteralPath '$CaseFile')`n"
    # The PDP library keeps its own param() block at the top: insert the client settings after it.
    $p = $lib.IndexOf('$ErrorActionPreference')
    [void]$ps.AddScript($lib.Substring(0, $p) + $head + $lib.Substring($p) + $loop)
    [void]$ps.AddParameter('LogRoot', (Join-Path $ResultRoot ("pdplog-{0}-c{1}" -f $Label, $id)))
    [pscustomobject]@{ PS = $ps; H = $ps.BeginInvoke() }
}
$all = New-Object System.Collections.Generic.List[object]
foreach ($j in $jobs) {
    foreach ($r in $j.PS.EndInvoke($j.H)) { $all.Add($r) }
    if ($j.PS.Streams.Error.Count) { "client error: " + $j.PS.Streams.Error[0] }
    $j.PS.Dispose()
}
$pool.Close()
$out = Join-Path $ResultRoot ("load-pdp-{0}.csv" -f $Label)
$all | Select-Object @{n = 'Label'; e = { $Label } }, @{n = 'Clients'; e = { $Clients } }, Client, Iter, CaseId, StartUtc, LatencyMs, Decision, Expected, Match |
    Export-Csv -NoTypeInformation -LiteralPath $out
$lat = @($all | ForEach-Object { [double]$_.LatencyMs } | Sort-Object)
"{0}: clients={1} decisions={2} match={3} mean={4:N2} p95={5:N2} max={6:N2} ms" -f $Label, $Clients, $all.Count,
    @($all | Where-Object { $_.Match }).Count, ($lat | Measure-Object -Average).Average, $lat[[math]::Max(0, [math]::Ceiling($lat.Count * 0.95) - 1)], $lat[-1]
