#Requires -Version 5.1
<#
.SYNOPSIS
    14 - PDP -> PEP dynamic enforcement ("PDP-triggered quarantine").

.DESCRIPTION
    Panel revision (final defense, 2026-12): with static firewall rules alone
    the PEP (OPNsense) never hears from the PDP, so access cannot be revoked
    when risk appears during a session. This script closes that loop.

    The PDP (AD DS + this script on DC01) watches for risk signals and tells
    the PEP to isolate the affected workstation, then to restore it when the
    risk is gone:

      Risk signal (DC01)                         PEP action (OPNsense)
      ----------------------------------------   ---------------------------------
      4740 account locked out (brute force)      quarantine the caller workstation
      4725 account disabled by an administrator  quarantine where the user signed in
      lab workstation disabled / removed from    quarantine that workstation
        GG-LabWorkstations (device trust lost)
      4767 unlocked / 4722 enabled / lockout     release, after re-evaluating the
        expired / device trust restored            user and device (never blindly)

    "Quarantine" = add the workstation IP to the OPNsense alias PDP_QUARANTINE
    (API firewall/alias_util/add) and kill its open firewall states (API
    diagnostics/firewall/kill_states), so existing sessions are cut as well as
    new ones. Rules seq 40 (STUDENTS) and 340 (INSTRUCTOR) block and log any
    traffic from PDP_QUARANTINE; they sit above every pass rule. The rule set
    itself never changes - only the table contents, so no filter reload.

    Continuous re-evaluation: a 1-minute Sync re-checks every quarantined entry
    and every lab account/device against AD, catches events that were missed,
    and reconciles the OPNsense table with the PDP's state (the PDP owns the
    alias: entries it did not create are removed).

    Where did the user sign in? DC01 is the Kerberos KDC, so event 4768 (TGT
    request) gives the client IP of every domain sign-in. The workstation is
    quarantined only if the risky user is the MOST RECENT account to obtain a
    TGT from that IP (so the next student at that PC is not punished).
    A 4740 lockout names its caller computer directly.

    Safety: only lab workstations from the device map (StudentWS / InstructorWS
    zones) can ever be quarantined; DC01 and the management hosts cannot.

    Least privilege: the API key belongs to the OPNsense user "pdp-enforcer"
    with only "Diagnostics: PF Table IP addresses" and "Diagnostics: Show
    States". It cannot read or change firewall rules (HTTP 403). The key file
    is readable only by SYSTEM and Administrators. The firewall's TLS
    certificate is pinned by SHA-1 thumbprint.

    Every action is written to the Application log (source ZTNA-PDP):
      4110 quarantine (Warning)  4111 release (Information)  4112 failure (Error)
    and to C:\ZTNA\logs\pep-enforcement.jsonl with detection-to-enforcement
    latency (trigger event time -> PEP confirmed).

.PARAMETER Action
    Quarantine | Release | Sync | Status | Install | Uninstall | Disable | Enable

.EXAMPLE
    PS> .\14-pdp-enforcer.ps1 -Action Install -ApiKey <key> -ApiSecret <secret>
.EXAMPLE
    PS> .\14-pdp-enforcer.ps1 -Action Status
.NOTES
    Disable the event tasks (-Action Disable) before re-running the Table 2
    S3 trials: those trials lock accounts on purpose.
#>
[CmdletBinding()]
param(
    [ValidateSet('Quarantine', 'Release', 'Sync', 'Status', 'Install', 'Uninstall', 'Disable', 'Enable')]
    [string]$Action = 'Status',
    [string]$User,
    [string]$Device,
    [string]$Reason,
    [long]$EventRecordId = 0,

    [string]$ApiKey,
    [string]$ApiSecret,
    [string]$ApiUrl = 'https://10.20.30.1',
    [string]$PinnedThumbprint = '<SHA-1 thumbprint of the firewall web certificate>',

    [string]$Alias = 'PDP_QUARANTINE',
    [string]$ConfigPath = 'C:\ZTNA\config\pep-api.json',
    [string]$StatePath = 'C:\ZTNA\state\quarantine.json',
    [string]$LogRoot = 'C:\ZTNA\logs',
    [string]$MacMapPath = 'C:\ZTNA\config\device-macs.csv',
    [string]$ScriptPath = 'C:\ZTNA\scripts\14-pdp-enforcer.ps1',
    [int]$SessionWindowHours = 10
)

$ErrorActionPreference = 'Stop'
$script:EventSource = 'ZTNA-PDP'
$script:JsonLog = Join-Path $LogRoot 'pep-enforcement.jsonl'
$script:TaskNames = @('ZTNA-PEP-Lockout', 'ZTNA-PEP-Disabled', 'ZTNA-PEP-Restore', 'ZTNA-PEP-Sync')
$script:LabZones = @('StudentWS', 'InstructorWS')

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    Write-Host ('{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $Level, $Message)
}

# Names arrive from Task Scheduler event substitution; never pass them on unchecked.
function Test-SafeName([string]$s) { return ($s -match '^[A-Za-z0-9._$-]{1,64}$') }

# ---------------------------------------------------------------------------
# Inventory (same device map as 06-policy-decision.ps1; IPs = DHCP reservations)
# ---------------------------------------------------------------------------
function Get-LabInventory {
    $rows = @()
    if (Test-Path -LiteralPath $MacMapPath) { $rows = @(Import-Csv -LiteralPath $MacMapPath) }
    if (-not $rows) {
        $rows = @(
            [pscustomobject]@{ Hostname = 'Student1';    IP = '10.20.11.21'; Zone = 'StudentWS' }
            [pscustomobject]@{ Hostname = 'Student2';    IP = '10.20.11.22'; Zone = 'StudentWS' }
            [pscustomobject]@{ Hostname = 'Instructor1'; IP = '10.20.20.21'; Zone = 'InstructorWS' }
        )
    }
    # Only workstations are eligible for quarantine.
    return @($rows | Where-Object { $script:LabZones -contains $_.Zone -and $_.IP })
}

function Resolve-LabDevice([string]$NameOrIp) {
    if (-not $NameOrIp) { return $null }
    $n = $NameOrIp.Trim().TrimEnd('$')
    if ($n -like '*\*') { $n = $n.Split('\')[-1] }
    $n = $n.Split('.')[0]
    foreach ($d in $script:Inventory) {
        if ($d.Hostname -ieq $n -or $d.IP -eq $NameOrIp) { return $d }
    }
    return $null
}

# ---------------------------------------------------------------------------
# AD evaluation (same attributes and rules as the PDP, 06 Get-ZtnaUserState)
# ---------------------------------------------------------------------------
function Search-Ad([string]$Filter, [string[]]$Props, [switch]$All) {
    $base = ([ADSI]'LDAP://RootDSE').defaultNamingContext.Value
    $s = New-Object System.DirectoryServices.DirectorySearcher([ADSI]"LDAP://$base", $Filter)
    $s.PageSize = 200
    foreach ($p in $Props) { [void]$s.PropertiesToLoad.Add($p) }
    if ($All) { return @($s.FindAll()) } else { return $s.FindOne() }
}
function Get-First($r, [string]$n) { $v = $r.Properties[$n]; if ($v -and $v.Count -gt 0) { return $v[0] }; return $null }

function Get-UserRisk([string]$Sam) {
    # Returns '' when the account is fine, otherwise the PDP reason code.
    $r = Search-Ad "(&(objectCategory=person)(objectClass=user)(sAMAccountName=$Sam))" @('useraccountcontrol', 'msds-user-account-control-computed')
    if (-not $r) { return 'DENY_USER_UNKNOWN' }
    if (([int](Get-First $r 'useraccountcontrol') -band 2) -ne 0) { return 'DENY_USER_DISABLED' }
    if (([int](Get-First $r 'msds-user-account-control-computed') -band 0x10) -ne 0) { return 'DENY_USER_LOCKED' }
    return ''
}

function Get-DeviceRisk([string]$Hostname) {
    $r = Search-Ad "(&(objectCategory=computer)(sAMAccountName=$Hostname`$))" @('useraccountcontrol', 'memberof')
    if (-not $r) { return 'DENY_DEVICE_NOT_DOMAIN_JOINED' }
    if (([int](Get-First $r 'useraccountcontrol') -band 2) -ne 0) { return 'DENY_DEVICE_DISABLED' }
    if (-not (@($r.Properties['memberof']) -match 'CN=GG-LabWorkstations,')) { return 'DENY_DEVICE_NOT_IN_LAB_GROUP' }
    return ''
}

# Lab user accounts that are currently disabled or locked (role-group members only).
function Get-RiskyLabUsers {
    $out = @()
    # memberOf does not accept wildcards: resolve the group DNs first.
    $groups = @('GG-Students', 'GG-Instructors', 'GG-ZTNA-Admins') | ForEach-Object {
        $g = Search-Ad "(&(objectCategory=group)(cn=$_))" @('distinguishedname'); if ($g) { Get-First $g 'distinguishedname' } }
    if (-not $groups) { return $out }
    $f = '(&(objectCategory=person)(objectClass=user)(|' + (($groups | ForEach-Object { "(memberOf=$_)" }) -join '') + '))'
    foreach ($r in (Search-Ad $f @('samaccountname') -All)) {
        $sam = [string](Get-First $r 'samaccountname')
        $risk = Get-UserRisk $sam
        if ($risk) { $out += [pscustomobject]@{ User = $sam; Reason = $risk } }
    }
    return $out
}

# Most recent Kerberos TGT (4768) source IP per user, and per IP the last user.
function Get-KerberosSources {
    $since = (Get-Date).AddHours(-$SessionWindowHours)
    $byIp = @{}
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4768; StartTime = $since } -ErrorAction SilentlyContinue)
    foreach ($e in $events) {   # newest first
        $x = [xml]$e.ToXml(); $h = @{}
        foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = [string]$d.'#text' }
        $ip = ($h['IpAddress'] -replace '^::ffff:', '')
        if (-not $ip -or $byIp.ContainsKey($ip)) { continue }
        if ($h['Status'] -ne '0x0') { continue }      # successful TGTs only
        # Computer accounts (NAME$) renew their own TGTs all the time; they are not users
        # (fixed 2026-12-04: they hid the signed-in user of every workstation).
        if ($h['TargetUserName'] -like '*$') { continue }
        $byIp[$ip] = [pscustomobject]@{ User = $h['TargetUserName']; Time = $e.TimeCreated }
    }
    return $byIp
}

function Find-UserWorkstations([string]$Sam, $Sources) {
    $hits = @()
    foreach ($d in $script:Inventory) {
        $s = $Sources[$d.IP]
        if ($s -and $s.User -ieq $Sam) { $hits += $d }
    }
    return $hits
}

# ---------------------------------------------------------------------------
# PEP API (OPNsense), TLS pinned to the firewall certificate
# ---------------------------------------------------------------------------
function Initialize-Pep {
    if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "PEP API config missing: $ConfigPath (run -Action Install)" }
    $script:Cfg = Get-Content -LiteralPath $ConfigPath -Raw | ConvertFrom-Json
    if (-not ('ZtnaPin' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class ZtnaPin {
    public static string Thumb = "";
    public static bool Check(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) {
        return c != null && string.Equals(new X509Certificate2(c).Thumbprint, Thumb, System.StringComparison.OrdinalIgnoreCase);
    }
    public static RemoteCertificateValidationCallback Callback = new RemoteCertificateValidationCallback(Check);
}
'@
    }
    [ZtnaPin]::Thumb = $script:Cfg.thumbprint
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    [Net.ServicePointManager]::ServerCertificateValidationCallback = [ZtnaPin]::Callback
    $pair = '{0}:{1}' -f $script:Cfg.key, $script:Cfg.secret
    $script:AuthHeader = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair)) }
}

function Invoke-Pep([string]$Path, $Body) {
    $uri = '{0}/api/{1}' -f $script:Cfg.url.TrimEnd('/'), $Path
    if ($null -eq $Body) {
        return Invoke-RestMethod -Uri $uri -Headers $script:AuthHeader -Method Get -TimeoutSec 15 -UseBasicParsing
    }
    return Invoke-RestMethod -Uri $uri -Headers $script:AuthHeader -Method Post -TimeoutSec 15 -UseBasicParsing `
        -ContentType 'application/json' -Body ($Body | ConvertTo-Json -Compress)
}

function Get-PepTable {
    $r = Invoke-Pep "firewall/alias_util/list/$Alias" $null
    # rows look like {"ip": "10.20.11.21"}; fall back to the first field if the format changes.
    return @($r.rows | ForEach-Object { if ($_.ip) { [string]$_.ip } else { [string]@($_.PSObject.Properties)[0].Value } })
}
function Add-PepEntry([string]$Ip) {
    $r = Invoke-Pep "firewall/alias_util/add/$Alias" @{ address = $Ip }
    if ($r.status -ne 'done') { throw "alias add $Ip failed: $($r | ConvertTo-Json -Compress)" }
    # Cut sessions that are already open; the block rule only stops new ones.
    $k = Invoke-Pep 'diagnostics/firewall/kill_states' @{ filter = $Ip }
    return [int]$k.dropped_states
}
function Remove-PepEntry([string]$Ip) {
    $r = Invoke-Pep "firewall/alias_util/delete/$Alias" @{ address = $Ip }
    if ($r.status -ne 'done') { throw "alias delete $Ip failed: $($r | ConvertTo-Json -Compress)" }
}

# ---------------------------------------------------------------------------
# State (the PDP's record of what it quarantined, and why)
# ---------------------------------------------------------------------------
function Get-State {
    if (Test-Path -LiteralPath $StatePath) {
        $raw = Get-Content -LiteralPath $StatePath -Raw
        # PS 5.1 ConvertFrom-Json emits a JSON array as ONE object; pipe it through
        # ForEach-Object so the elements (or nothing, for []) come out.
        if ($raw.Trim()) { return @($raw | ConvertFrom-Json | ForEach-Object { $_ }) }
    }
    return @()
}
function Save-State($Entries) {
    $dir = Split-Path -Parent $StatePath
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    ConvertTo-Json -InputObject @($Entries) -Depth 4 | Set-Content -LiteralPath $StatePath -Encoding UTF8
}

function Write-Enforcement {
    param([int]$EventId, [string]$Act, $Entry, [string]$Detail, [double]$LatencyMs = -1, $TriggerTime = $null, [int]$States = 0)
    $rec = [ordered]@{
        TimestampUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        Action = $Act; Ip = $Entry.Ip; Device = $Entry.Device; User = $Entry.User; Reason = $Entry.Reason
        Trigger = $Entry.Trigger
        TriggerTimeUtc = if ($TriggerTime) { $TriggerTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') } else { '' }
        LatencyMs = $LatencyMs; StatesKilled = $States; Detail = $Detail
    }
    $dir = Split-Path -Parent $script:JsonLog
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [IO.File]::AppendAllText($script:JsonLog, ((New-Object psobject -Property $rec) | ConvertTo-Json -Compress) + [Environment]::NewLine)
    $type = switch ($EventId) { 4110 { 'Warning' } 4111 { 'Information' } default { 'Error' } }
    $msg = 'ZTNA PEP {0} ip={1} device={2} user={3} reason={4} trigger={5} latency={6}ms states_killed={7} {8}' -f `
        $Act, $Entry.Ip, $Entry.Device, $Entry.User, $Entry.Reason, $Entry.Trigger, $LatencyMs, $States, $Detail
    try { Write-EventLog -LogName Application -Source $script:EventSource -EventId $EventId -EntryType $type -Message $msg } catch { }
    Write-Log $msg
}

function Get-TriggerTime {
    if ($EventRecordId -le 0) { return $null }
    $e = Get-WinEvent -LogName Security -FilterXPath "*[System[EventRecordID=$EventRecordId]]" -MaxEvents 1 -ErrorAction SilentlyContinue
    if ($e) { return $e.TimeCreated }
    return $null
}

# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------
function Invoke-Quarantine {
    param([pscustomobject[]]$Targets, [string]$U, [string]$Why, [string]$Trigger, $TriggerTime)
    $state = @(Get-State)
    $changed = $false
    foreach ($d in $Targets) {
        if ($state | Where-Object { $_.Ip -eq $d.IP }) { Write-Log "$($d.Hostname) ($($d.IP)) already quarantined"; continue }
        $entry = [pscustomobject]@{ Ip = $d.IP; Device = $d.Hostname; User = $U; Reason = $Why; Trigger = $Trigger
            SinceUtc = (Get-Date).ToUniversalTime().ToString('s') }
        try {
            $killed = Add-PepEntry $d.IP
            $lat = if ($TriggerTime) { [math]::Round(((Get-Date) - $TriggerTime).TotalMilliseconds, 0) } else { -1 }
            $state += $entry; $changed = $true
            Write-Enforcement 4110 'QUARANTINE' $entry 'PEP confirmed' $lat $TriggerTime $killed
        } catch {
            Write-Enforcement 4112 'QUARANTINE-FAILED' $entry $_.Exception.Message
        }
    }
    if ($changed) { Save-State $state }
}

function Invoke-Release {
    param($Entries, [string]$Why, $TriggerTime = $null)
    $state = @(Get-State)
    foreach ($entry in $Entries) {
        try {
            Remove-PepEntry $entry.Ip
            $state = @($state | Where-Object { $_.Ip -ne $entry.Ip })
            Save-State $state
            $entry | Add-Member -NotePropertyName Trigger -NotePropertyValue $Why -Force
            $lat = if ($TriggerTime) { [math]::Round(((Get-Date) - $TriggerTime).TotalMilliseconds, 0) } else { -1 }
            Write-Enforcement 4111 'RELEASE' $entry 'risk cleared after re-evaluation' $lat $TriggerTime
        } catch {
            Write-Enforcement 4112 'RELEASE-FAILED' $entry $_.Exception.Message
        }
    }
}

# Is the reason for this quarantine still true?
function Test-StillRisky($entry) {
    if ($entry.User) { if (Get-UserRisk $entry.User) { return $true } }
    if (Get-DeviceRisk $entry.Device) { return $true }
    return $false
}

function Invoke-Sync {
    $state = @(Get-State)
    # 1. re-evaluate existing quarantines (lockout may have expired after 15 min)
    $clear = @($state | Where-Object { -not (Test-StillRisky $_) })
    if ($clear) { Invoke-Release $clear 'Sync:re-evaluated' }

    # 2. find risks that no event reported (missed events, firewall reboot, ...)
    $sources = Get-KerberosSources
    foreach ($u in (Get-RiskyLabUsers)) {
        $ws = @(Find-UserWorkstations $u.User $sources)
        if ($ws) { Invoke-Quarantine $ws $u.User $u.Reason 'Sync:user-state' $null }
    }
    foreach ($d in $script:Inventory) {
        $risk = Get-DeviceRisk $d.Hostname
        if ($risk) { Invoke-Quarantine @($d) '' $risk 'Sync:device-state' $null }
    }

    # 3. reconcile the PEP with the PDP's record (the PDP owns this alias)
    $state = @(Get-State)
    $table = @(Get-PepTable)
    foreach ($e in $state) {
        if ($table -notcontains $e.Ip) {
            $killed = Add-PepEntry $e.Ip
            Write-Enforcement 4110 'REAPPLY' $e 'entry was missing on the PEP (firewall reboot?)' -1 $null $killed
        }
    }
    foreach ($ip in $table) {
        if (-not ($state | Where-Object { $_.Ip -eq $ip })) {
            Remove-PepEntry $ip
            Write-Enforcement 4111 'REMOVE-UNKNOWN' ([pscustomobject]@{ Ip = $ip; Device = ''; User = ''; Reason = ''; Trigger = 'Sync:reconcile' }) 'not created by the PDP'
        }
    }
}

# ---------------------------------------------------------------------------
# Install: config file (locked down), event source, scheduled tasks
# ---------------------------------------------------------------------------
function New-EventTaskXml([string]$Description, [string]$Query, [hashtable]$Values, [string]$Arguments) {
    $vq = ($Values.GetEnumerator() | ForEach-Object { "<Value name=`"$($_.Key)`">$($_.Value)</Value>" }) -join ''
    $q = [Security.SecurityElement]::Escape($Query)
    $a = [Security.SecurityElement]::Escape($Arguments)
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>$Description</Description></RegistrationInfo>
  <Triggers><EventTrigger><Enabled>true</Enabled><Subscription>$q</Subscription>
    <ValueQueries>$vq</ValueQueries></EventTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>Queue</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT5M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>$a</Arguments></Exec></Actions>
</Task>
"@
}

function Invoke-Install {
    if (-not $ApiKey -or -not $ApiSecret) { throw 'Install needs -ApiKey and -ApiSecret (OPNsense user pdp-enforcer).' }
    foreach ($d in @((Split-Path -Parent $ConfigPath), (Split-Path -Parent $StatePath), $LogRoot, (Split-Path -Parent $ScriptPath))) {
        if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }
    [pscustomobject]@{ url = $ApiUrl; key = $ApiKey; secret = $ApiSecret; thumbprint = $PinnedThumbprint; alias = $Alias } |
        ConvertTo-Json | Set-Content -LiteralPath $ConfigPath -Encoding ASCII
    # Key file: SYSTEM + Administrators only, no inheritance.
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'Allow')))
    }
    Set-Acl -LiteralPath $ConfigPath -AclObject $acl
    if (-not (Test-Path $StatePath)) { Save-State @() }
    if (-not [Diagnostics.EventLog]::SourceExists($script:EventSource)) { New-EventLog -LogName Application -Source $script:EventSource }

    $ps = "-NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`""
    $sec = '<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[(EventID={0})]]</Select></Query></QueryList>'
    $rid = @{ RecordId = 'Event/System/EventRecordID'; TargetUser = "Event/EventData/Data[@Name='TargetUserName']" }
    $tasks = @{
        'ZTNA-PEP-Lockout'  = New-EventTaskXml 'ZTNA: 4740 lockout -> PDP quarantines the caller workstation on the PEP' ($sec -f '4740') `
            ($rid + @{ Caller = "Event/EventData/Data[@Name='TargetDomainName']" }) `
            "$ps -Action Quarantine -Reason DENY_USER_LOCKED -User `$(TargetUser) -Device `$(Caller) -EventRecordId `$(RecordId)"
        'ZTNA-PEP-Disabled' = New-EventTaskXml 'ZTNA: 4725 account disabled -> PDP quarantines where the user signed in' ($sec -f '4725') $rid `
            "$ps -Action Quarantine -Reason DENY_USER_DISABLED -User `$(TargetUser) -EventRecordId `$(RecordId)"
        'ZTNA-PEP-Restore'  = New-EventTaskXml 'ZTNA: 4767 unlock / 4722 enable -> PDP re-evaluates and releases' ($sec -f '4767 or EventID=4722') $rid `
            "$ps -Action Release -User `$(TargetUser) -EventRecordId `$(RecordId)"
    }
    foreach ($n in $tasks.Keys) { Register-ScheduledTask -TaskName $n -TaskPath '\ZTNA\' -Xml $tasks[$n] -Force | Out-Null; Write-Log "task \ZTNA\$n registered" }

    # Continuous re-evaluation every minute.
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$ps -Action Sync"
    $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
    $set = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $pri = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName 'ZTNA-PEP-Sync' -TaskPath '\ZTNA\' -Action $act -Trigger $trg -Settings $set -Principal $pri `
        -Description 'ZTNA: continuous re-evaluation of quarantines and reconciliation with the PEP (1 min)' -Force | Out-Null
    Write-Log 'task \ZTNA\ZTNA-PEP-Sync registered (every 1 min)'
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$exitCode = 0
$mutex = $null
try {
    $script:Inventory = Get-LabInventory
    switch ($Action) {
        'Install'   { Invoke-Install; Initialize-Pep; Write-Log ("PEP reachable; {0} has {1} entries" -f $Alias, @(Get-PepTable).Count) }
        'Uninstall' { foreach ($t in $script:TaskNames) { Unregister-ScheduledTask -TaskName $t -TaskPath '\ZTNA\' -Confirm:$false -ErrorAction SilentlyContinue }; Write-Log 'tasks removed (alias entries left as-is; run Sync first to clear)' }
        'Disable'   { foreach ($t in $script:TaskNames) { Disable-ScheduledTask -TaskName $t -TaskPath '\ZTNA\' | Out-Null }; Write-Log 'dynamic enforcement DISABLED' }
        'Enable'    { foreach ($t in $script:TaskNames) { Enable-ScheduledTask -TaskName $t -TaskPath '\ZTNA\' | Out-Null }; Write-Log 'dynamic enforcement ENABLED' }
        'Status'    {
            Initialize-Pep
            Write-Output ([pscustomobject]@{ PdpState = @(Get-State); PepTable = @(Get-PepTable)
                Tasks = @(Get-ScheduledTask -TaskPath '\ZTNA\' -ErrorAction SilentlyContinue | Where-Object TaskName -like 'ZTNA-PEP-*' |
                    ForEach-Object { '{0}={1}' -f $_.TaskName, $_.State }) } | ConvertTo-Json -Depth 4)
        }
        default {
            # Quarantine / Release / Sync change shared state: one at a time.
            $mutex = New-Object System.Threading.Mutex($false, 'Global\ZTNA-PEP-Enforcer')
            if (-not $mutex.WaitOne(60000)) { throw 'enforcer busy (mutex timeout)' }
            Initialize-Pep
            $trigTime = Get-TriggerTime
            if ($Action -eq 'Sync') { Invoke-Sync }
            else {
                if ($User -and -not (Test-SafeName $User)) { throw "unsafe user name '$User'" }
                if ($Device -and -not (Test-SafeName $Device)) { throw "unsafe device name '$Device'" }
                if ($Action -eq 'Quarantine') {
                    # The PDP re-checks before acting: an event alone is not trusted.
                    $risk = if ($User) { Get-UserRisk $User } else { '' }
                    if ($User -and -not $risk) { Write-Log "user $User is not risky now (event outdated); no action"; }
                    else {
                        $why = if ($risk) { $risk } else { $Reason }
                        $targets = @()
                        $d = Resolve-LabDevice $Device
                        if ($d) { $targets += $d }
                        if ($User) {
                            foreach ($w in (Find-UserWorkstations $User (Get-KerberosSources))) {
                                if (-not ($targets | Where-Object { $_.IP -eq $w.IP })) { $targets += $w }
                            }
                        }
                        if (-not $targets) { Write-Log "no lab workstation found for user=$User device=$Device; nothing to isolate" }
                        else { Invoke-Quarantine $targets $User $why ("Event:" + $(if ($EventRecordId) { $EventRecordId } else { 'manual' })) $trigTime }
                    }
                } else {
                    $entries = @(Get-State | Where-Object { $_.User -ieq $User })
                    $ok = @($entries | Where-Object { -not (Test-StillRisky $_) })
                    if ($entries.Count -ne $ok.Count) { Write-Log "some entries for $User are still risky (device or account); kept" }
                    if ($ok) { Invoke-Release $ok ("Event:" + $EventRecordId) $trigTime } else { Write-Log "nothing to release for $User" }
                }
            }
        }
    }
} catch {
    Write-Log ("FAILED: {0}" -f $_.Exception.Message) ERROR
    try { Write-EventLog -LogName Application -Source $script:EventSource -EventId 4112 -EntryType Error -Message ("ZTNA PEP enforcer failed: action={0} user={1} device={2}: {3}" -f $Action, $User, $Device, $_.Exception.Message) } catch { }
    $exitCode = 1
} finally {
    if ($mutex) { try { $mutex.ReleaseMutex() } catch { }; $mutex.Dispose() }
}
exit $exitCode
