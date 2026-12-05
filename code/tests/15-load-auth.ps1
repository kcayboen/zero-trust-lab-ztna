#Requires -Version 5.1
<#
.SYNOPSIS
    15 - Concurrent authentication load test (panel revision, 2026-12-04).
.DESCRIPTION
    Projects authentication latency from the 3 test-bed workstations to the 40 workstations of D202.
    Runs -Threads concurrent clients on this workstation. Each client waits for the common start time
    -StartUtc (all three workstations start together), then performs -Iterations interactive LogonUser
    calls back to back (closed loop, no think time) with accounts that hold the logon right here.
    Same call and timer as 11-auth-trial.ps1 (LogonUser type 2, Stopwatch around the call only).
    Output: <ResultRoot>\load-auth-<Label>-<HOST>.csv (one row per logon).
.PARAMETER Threads      concurrent clients on this workstation
.PARAMETER Iterations   logons per client
.PARAMETER StartUtc     ISO-8601 UTC start time shared by all workstations
.PARAMETER Label        level label, e.g. C40-R1
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][int]$Threads,
    [int]$Iterations = 10,
    [Parameter(Mandatory = $true)][string]$StartUtc,
    [Parameter(Mandatory = $true)][string]$Label,
    [string]$Password = $env:ZTNA_LAB_PW,
    [string]$Domain = 'INTERNAL',
    [string]$ResultRoot = 'C:\ZTNA\results\load'
)
$ErrorActionPreference = 'Stop'
if (-not $Password) { throw 'No lab password: set ZTNA_LAB_PW.' }
New-Item -ItemType Directory -Force $ResultRoot | Out-Null
$hostName = $env:COMPUTERNAME.ToUpper()
$accounts = switch -Wildcard ($hostName) {
    'STUDENT*'    { 1..10 | ForEach-Object { 'student{0:D2}' -f $_ } }
    'INSTRUCTOR*' { 'instructor01', 'instructor02', 'instructor03', 'admin-ztna01' }
    default       { throw "unexpected host $hostName" }
}
$start = [DateTimeOffset]::Parse($StartUtc).UtcDateTime

$worker = {
    param($Id, $Users, $Iter, $Pw, $Dom, $StartAt)
    if (-not ('Ztna15.NativeLogon' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace Ztna15 {
    public static class NativeLogon {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool LogonUser(string u, string d, string p, int t, int prov, out IntPtr h);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr h);
    }
}
'@
    }
    while ([DateTime]::UtcNow -lt $StartAt) { Start-Sleep -Milliseconds 5 }
    $rows = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $Iter; $i++) {
        $u = $Users[($Id + $i) % $Users.Count]
        $h = [IntPtr]::Zero
        $t0 = [DateTime]::UtcNow
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $ok = [Ztna15.NativeLogon]::LogonUser($u, $Dom, $Pw, 2, 0, [ref]$h)
        $err = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        $sw.Stop()
        if ($ok) { [void][Ztna15.NativeLogon]::CloseHandle($h) }
        $rows.Add([pscustomobject]@{ Client = $Id; Iter = $i; User = $u; StartUtc = $t0.ToString('o')
                LatencyMs = [math]::Round($sw.Elapsed.TotalMilliseconds, 3); Ok = $ok; Error = $(if ($ok) { 0 } else { $err }) })
    }
    $rows
}

$pool = [RunspaceFactory]::CreateRunspacePool(1, $Threads); $pool.Open()
$jobs = foreach ($c in 0..($Threads - 1)) {
    $ps = [PowerShell]::Create(); $ps.RunspacePool = $pool
    [void]$ps.AddScript($worker).AddArgument($c).AddArgument($accounts).AddArgument($Iterations).AddArgument($Password).AddArgument($Domain).AddArgument($start)
    [pscustomobject]@{ PS = $ps; H = $ps.BeginInvoke() }
}
$all = foreach ($j in $jobs) { $j.PS.EndInvoke($j.H); $j.PS.Dispose() }
$pool.Close()
$out = Join-Path $ResultRoot ("load-auth-{0}-{1}.csv" -f $Label, $hostName)
$all | Select-Object @{n = 'Label'; e = { $Label } }, @{n = 'Host'; e = { $hostName } }, @{n = 'Threads'; e = { $Threads } }, Client, Iter, User, StartUtc, LatencyMs, Ok, Error |
    Export-Csv -NoTypeInformation -LiteralPath $out
$lat = @($all | ForEach-Object { [double]$_.LatencyMs } | Sort-Object)
"{0} {1}: threads={2} logons={3} ok={4} mean={5:N1} p95={6:N1} max={7:N1} ms" -f $Label, $hostName, $Threads, $all.Count,
    @($all | Where-Object { $_.Ok }).Count, ($lat | Measure-Object -Average).Average, $lat[[math]::Max(0, [math]::Ceiling($lat.Count * 0.95) - 1)], $lat[-1]
