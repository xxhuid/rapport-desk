<#
.SYNOPSIS
    Signaling connectivity report from rapport-agent log files.

.DESCRIPTION
    Reads logs\agent-YYYY-MM-DD.log of a release agent (lines are UTC) and
    reports, for milestones 2.13 item 1 (can this PC reach the signaling
    server over TCP 443, and how steadily):
      - whether the agent is online at the end of the logs;
      - connection attempts, how many succeeded, success rate;
      - disconnects (after having been online);
      - each outage (agent running but offline) with start time in UTC and
        Beijing time, duration and reason;
      - outages starting in the Beijing evening peak (20:00-23:00).

    Lines used (crates/agent/src/signal/client.rs, crates/agent/src/main.rs):
      rapport-agent <version>[, data directory ...]    agent started
      shutting down[: <reason>]                        agent stopped
      signaling: online at <url> as <device id>        attempt succeeded
      signaling: <url>: <error>[ (N more since the last such line)]
                                                       attempt(s) failed
      signaling: disconnected from <url> after N s: <why>
      signaling: another connection logged in ...      disconnected
    If the agent stopped without a "shutting down" line (PC turned off,
    process killed), the period ends at its last line.

    Windows PowerShell 5.1 or later. Read-only: changes nothing.

.PARAMETER Path
    Log folder, or one or more log files. Default: .\logs

.PARAMETER Until
    End of the observation window. Default: the last log line. While the
    agent is still running on this PC, pass -Until (Get-Date) so that the
    time online since the last log line counts.

.PARAMETER Since
    Ignore lines before this time.

.PARAMETER PassThru
    Return the result as an object instead of printing the report.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\agent-log-stats.ps1 -Path "D:\Rapport\data\machine\logs" -Until (Get-Date)
#>
[CmdletBinding()]
param(
    [string[]] $Path = @('.\logs'),
    [Nullable[datetime]] $Until = $null,
    [Nullable[datetime]] $Since = $null,
    [switch] $PassThru
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Inv = [Globalization.CultureInfo]::InvariantCulture
$BeijingOffset = [TimeSpan]::FromHours(8)

function ConvertTo-Utc([datetime] $t) {
    if ($t.Kind -eq [DateTimeKind]::Utc) { return $t }
    if ($t.Kind -eq [DateTimeKind]::Unspecified) {
        return [datetime]::SpecifyKind($t, [DateTimeKind]::Local).ToUniversalTime()
    }
    return $t.ToUniversalTime()
}

function Get-LogFiles([string[]] $paths) {
    $files = @()
    foreach ($p in $paths) {
        if (Test-Path -LiteralPath $p -PathType Container) {
            $files += @(Get-ChildItem -LiteralPath $p -Filter 'agent-*.log' | Sort-Object Name)
        } elseif (Test-Path -LiteralPath $p -PathType Leaf) {
            $files += @(Get-Item -LiteralPath $p)
        } else {
            $found = @(Get-ChildItem -Path $p -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Sort-Object Name)
            if ($found.Count -eq 0) { throw "No log files at '$p'" }
            $files += $found
        }
    }
    return ,@($files | Sort-Object Name)
}

function Format-Duration([TimeSpan] $d) {
    $s = [int64][Math]::Round($d.TotalSeconds)
    if ($s -lt 60) { return ('{0} s' -f $s) }
    if ($s -lt 3600) { return ('{0} min {1:00} s' -f [Math]::Floor($s / 60), ($s % 60)) }
    return ('{0} h {1:00} min' -f [Math]::Floor($s / 3600), [Math]::Floor(($s % 3600) / 60))
}

function Test-BeijingPeak([datetime] $utc) {
    $h = ($utc + $BeijingOffset).Hour
    return ($h -ge 20 -and $h -lt 23)
}

# --- Parse ----------------------------------------------------------------

$lineRe     = '^(?<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)\s+(?<lvl>[A-Z]+)\s+(?<msg>.*)$'
# Since 0.2.0 the line goes on with ", data directory ...".
$startRe    = '^rapport-agent [^\s,]+(,.*)?$'
$stopRe     = '^shutting down'
$onlineRe   = '^signaling: online at (?<url>\S+) as (?<id>\S+)'
$discRe     = '^signaling: disconnected from (?<url>\S+) after (?<secs>\d+) s: (?<why>.*)$'
$replacedRe = '^signaling: another connection logged in'
$failRe     = '^signaling: (?<url>wss?://\S+?): (?<why>.*)$'
# How long each step of the attempt took: different every time, so not part
# of the reason.
$stagesRe   = '\s\((?:DNS|TCP|TLS|WebSocket) [^()]*\)$'
# The same failure is written once a minute while a session waits; this many
# more were left out.
$moreRe     = '\s\((?<n>\d+) more since the last such line\)$'
$refusedRe  = '^signaling: (?<url>wss?://\S+) (?<why>requires a newer version|refused the registration.*|does not know this device.*)$'

# A running agent keeps today's file open for writing, which ReadAllLines
# (FileShare.Read) refuses.
function Read-LogLines([string] $file) {
    $fs = New-Object IO.FileStream($file, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $reader = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
    try {
        while ($null -ne ($line = $reader.ReadLine())) { $line }
    } finally {
        $reader.Dispose()
    }
}

$files = Get-LogFiles $Path
$events = New-Object System.Collections.Generic.List[object]
foreach ($f in $files) {
    foreach ($line in (Read-LogLines $f.FullName)) {
        $m = [regex]::Match($line, $lineRe)
        if (-not $m.Success) { continue }
        $ts = [DateTimeOffset]::Parse($m.Groups['ts'].Value, $Inv,
            [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
        if ($null -ne $Since -and $ts -lt (ConvertTo-Utc $Since)) { continue }
        $msg = $m.Groups['msg'].Value
        $ev = $null
        if ($msg -match $startRe) {
            $ev = @{ Kind = 'start' }
        } elseif ($msg -match $stopRe) {
            $ev = @{ Kind = 'stop' }
        } elseif (($mm = [regex]::Match($msg, $onlineRe)).Success) {
            $ev = @{ Kind = 'online'; Url = $mm.Groups['url'].Value; Id = $mm.Groups['id'].Value }
        } elseif (($mm = [regex]::Match($msg, $discRe)).Success) {
            $ev = @{ Kind = 'disconnected'; Url = $mm.Groups['url'].Value; Why = $mm.Groups['why'].Value }
        } elseif ($msg -match $replacedRe) {
            $ev = @{ Kind = 'disconnected'; Url = ''; Why = 'another connection logged in with this device key' }
        } elseif (($mm = [regex]::Match($msg, $refusedRe)).Success) {
            $ev = @{ Kind = 'failed'; Url = $mm.Groups['url'].Value; Why = $mm.Groups['why'].Value; Count = 1 }
        } elseif (($mm = [regex]::Match($msg, $failRe)).Success) {
            $why = $mm.Groups['why'].Value
            $more = [regex]::Match($why, $moreRe)
            $count = 1
            if ($more.Success) {
                $count += [int]$more.Groups['n'].Value
                $why = $why.Substring(0, $more.Index)
            }
            $ev = @{ Kind = 'failed'; Url = $mm.Groups['url'].Value; Why = ($why -replace $stagesRe, ''); Count = $count }
        } else {
            $ev = @{ Kind = 'other' }
        }
        $ev.Time = $ts
        $events.Add([pscustomobject]$ev)
    }
}
# Files are per UTC day, read in name (= date) order, and lines are appended
# in time order, so the events are already in order. Not re-sorted:
# Sort-Object in Windows PowerShell 5.1 is not stable for equal times.

# --- Analyse --------------------------------------------------------------

$state = 'stopped'          # stopped | connecting | online
$onlineSince = $null
$runningSince = $null
$lastTime = $null
$current = $null            # the open outage
$outages = New-Object System.Collections.Generic.List[object]
$failReasons = @{}
$urls = @{}
$attempts = 0; $successes = 0; $disconnects = 0; $starts = 0
$onlineTotal = [TimeSpan]::Zero
$runningTotal = [TimeSpan]::Zero
$lastOnline = $null

function Close-Outage([datetime] $at, [string] $endedBy) {
    if ($null -eq $script:current) { return }
    $script:current.End = $at
    $script:current.Duration = $at - $script:current.Start
    $script:current.EndedBy = $endedBy
    $script:outages.Add([pscustomobject]$script:current)
    $script:current = $null
}

function Close-Running([datetime] $at, [string] $endedBy) {
    if ($script:state -eq 'online') {
        $script:onlineTotal += ($at - $script:onlineSince)
    }
    if ($script:state -ne 'stopped') {
        $script:runningTotal += ($at - $script:runningSince)
    }
    Close-Outage $at $endedBy
}

function Get-UrlStats([string] $url) {
    if (-not $script:urls.ContainsKey($url)) {
        $script:urls[$url] = [pscustomobject]@{ Url = $url; Online = 0; Failed = 0; Disconnects = 0 }
    }
    return $script:urls[$url]
}

foreach ($e in $events) {
    switch ($e.Kind) {
        'start' {
            if ($state -ne 'stopped') {
                # No "shutting down": the previous run ended at its last line.
                Close-Running $lastTime 'agent stopped (no shutdown line)'
            }
            $starts++
            $state = 'connecting'
            $runningSince = $e.Time
            $current = @{ Start = $e.Time; Kind = 'startup'; Why = 'agent started'; Url = '' }
        }
        'stop' {
            if ($state -ne 'stopped') { Close-Running $e.Time 'agent stopped' }
            $state = 'stopped'
        }
        'online' {
            if ($state -eq 'stopped') {
                # Logs begin mid-run (older files pruned or -Since).
                $state = 'connecting'; $runningSince = $e.Time
            }
            $attempts++; $successes++
            (Get-UrlStats $e.Url).Online++
            Close-Outage $e.Time 'online'
            if ($state -ne 'online') { $onlineSince = $e.Time }
            $state = 'online'
            $lastOnline = $e
        }
        'disconnected' {
            if ($state -eq 'stopped') { $state = 'connecting'; $runningSince = $e.Time }
            if ($state -eq 'online') { $onlineTotal += ($e.Time - $onlineSince) }
            $disconnects++
            if ($e.Url) { (Get-UrlStats $e.Url).Disconnects++ }
            Close-Outage $e.Time 'superseded'
            $current = @{ Start = $e.Time; Kind = 'disconnect'; Why = $e.Why; Url = $e.Url }
            $state = 'connecting'
        }
        'failed' {
            if ($state -eq 'stopped') {
                $state = 'connecting'; $runningSince = $e.Time
                $current = @{ Start = $e.Time; Kind = 'startup'; Why = 'logs begin offline'; Url = '' }
            }
            $attempts += $e.Count
            (Get-UrlStats $e.Url).Failed += $e.Count
            $why = $e.Why
            if ($failReasons.ContainsKey($why)) { $failReasons[$why] += $e.Count } else { $failReasons[$why] = $e.Count }
            if ($null -ne $current -and $current.Kind -eq 'startup' -and $current.Why -eq 'agent started') {
                $current.Why = "agent started; first error: $why"
            }
        }
    }
    $lastTime = $e.Time
}

$windowStart = if ($events.Count -gt 0) { $events[0].Time } else { $null }
$windowEnd = $lastTime
if ($null -ne $Until) {
    $u = ConvertTo-Utc $Until
    if ($null -eq $windowEnd -or $u -gt $windowEnd) { $windowEnd = $u }
}
$endState = $state
if ($null -ne $windowEnd -and $state -ne 'stopped') {
    Close-Running $windowEnd 'ongoing at end of logs'
}

$outageList = $outages.ToArray()
$disconnectOutages = @($outageList | Where-Object { $_.Kind -eq 'disconnect' })
$durations = @($outageList | ForEach-Object { $_.Duration.TotalSeconds } | Sort-Object)
$median = if ($durations.Count -gt 0) {
    $mid = [int][Math]::Floor($durations.Count / 2)
    if ($durations.Count % 2 -eq 1) { $durations[$mid] } else { ($durations[$mid - 1] + $durations[$mid]) / 2 }
} else { 0 }
$offlineTotal = [TimeSpan]::Zero
foreach ($o in $outageList) { $offlineTotal += $o.Duration }

$result = [pscustomobject]@{
    Files              = @($files | ForEach-Object { $_.FullName })
    WindowStartUtc     = $windowStart
    WindowEndUtc       = $windowEnd
    AgentStarts        = $starts
    EndState           = $endState
    LastOnlineUrl      = if ($lastOnline) { $lastOnline.Url } else { $null }
    DeviceId           = if ($lastOnline) { $lastOnline.Id } else { $null }
    Attempts           = $attempts
    Successes          = $successes
    Failures           = $attempts - $successes
    SuccessRate        = if ($attempts -gt 0) { $successes / $attempts } else { $null }
    Disconnects        = $disconnects
    PeakDisconnects    = @($disconnectOutages | Where-Object { Test-BeijingPeak $_.Start }).Count
    RunningTime        = $runningTotal
    OnlineTime         = $onlineTotal
    OnlineRatio        = if ($runningTotal.TotalSeconds -gt 0) { $onlineTotal.TotalSeconds / $runningTotal.TotalSeconds } else { $null }
    Outages            = $outageList
    OfflineTime        = $offlineTotal
    LongestOutage      = if ($durations.Count -gt 0) { [TimeSpan]::FromSeconds($durations[-1]) } else { [TimeSpan]::Zero }
    MedianOutage       = [TimeSpan]::FromSeconds($median)
    FailureReasons     = $failReasons
    ByUrl              = @($urls.Values | Sort-Object Url)
}

if ($PassThru) { return $result }

# --- Report ---------------------------------------------------------------

function Format-Utc($t) { if ($null -eq $t) { return '-' } return $t.ToString('yyyy-MM-dd HH:mm:ss', $Inv) }
function Format-Bj($t) { if ($null -eq $t) { return '-' } return ($t + $BeijingOffset).ToString('MM-dd HH:mm:ss', $Inv) }
function Format-Pct($x) { if ($null -eq $x) { return '-' } return ([double]$x * 100).ToString('0.0', $Inv) + '%' }

Write-Output 'Rapport agent: signaling connectivity'
Write-Output ('Log files:        {0}' -f $result.Files.Count)
foreach ($f in $result.Files) { Write-Output ('                  {0}' -f $f) }
if ($events.Count -eq 0) {
    Write-Output 'No log lines found.'
    return
}
$span = $windowEnd - $windowStart
Write-Output ('Window (UTC):     {0} .. {1}  ({2})' -f (Format-Utc $windowStart), (Format-Utc $windowEnd), (Format-Duration $span))
Write-Output ('Agent starts:     {0}' -f $starts)
$endText = switch ($endState) {
    'online'     { 'ONLINE at {0} as {1}' -f $result.LastOnlineUrl, $result.DeviceId }
    'connecting' { 'OFFLINE (agent running, not connected)' }
    default      { 'agent not running' }
}
Write-Output ('State at end:     {0}' -f $endText)
Write-Output ('Attempts:         {0}  succeeded {1}  failed {2}  success rate {3}' -f $attempts, $successes, $result.Failures, (Format-Pct $result.SuccessRate))
Write-Output ('Online:           {0} of {1} agent running ({2})' -f (Format-Duration $onlineTotal), (Format-Duration $runningTotal), (Format-Pct $result.OnlineRatio))
Write-Output ('Disconnects:      {0}  (starting in Beijing 20:00-23:00: {1})' -f $disconnects, $result.PeakDisconnects)
Write-Output ('Outages:          {0}  total {1}  longest {2}  median {3}' -f $outageList.Count, (Format-Duration $offlineTotal), (Format-Duration $result.LongestOutage), (Format-Duration $result.MedianOutage))

if ($result.ByUrl.Count -gt 0) {
    Write-Output ''
    Write-Output 'By address:'
    foreach ($u in $result.ByUrl) {
        Write-Output ('  {0}  online {1}  failed {2}  disconnects {3}' -f $u.Url, $u.Online, $u.Failed, $u.Disconnects)
    }
}
if ($failReasons.Count -gt 0) {
    Write-Output ''
    Write-Output 'Failed attempts by error:'
    foreach ($k in ($failReasons.Keys | Sort-Object { -$failReasons[$_] })) {
        Write-Output ('  {0,5}x  {1}' -f $failReasons[$k], $k)
    }
}
if ($outageList.Count -gt 0) {
    Write-Output ''
    Write-Output 'Outages (agent running but offline):'
    Write-Output '  Start (UTC)          Beijing         Peak  Duration      Kind        Reason'
    foreach ($o in $outageList) {
        $peak = if (Test-BeijingPeak $o.Start) { 'yes' } else { '' }
        $note = if ($o.EndedBy -eq 'online') { '' } else { ' [{0}]' -f $o.EndedBy }
        Write-Output ('  {0}  {1}  {2,-4}  {3,-12}  {4,-10}  {5}{6}' -f (Format-Utc $o.Start), (Format-Bj $o.Start), $peak, (Format-Duration $o.Duration), $o.Kind, $o.Why, $note)
    }
}
