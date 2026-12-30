<#
.SYNOPSIS
    Self-test for agent-log-stats.ps1 against sample logs (testdata\).
    Run: powershell -ExecutionPolicy Bypass -File .\Test-AgentLogStats.ps1
    Prints PASS/FAIL per check; exit code 1 if any check failed.
#>
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script = Join-Path $PSScriptRoot 'agent-log-stats.ps1'
$data = Join-Path $PSScriptRoot 'testdata'
$failed = 0

function Check([string] $name, $actual, $expected) {
    if ("$actual" -eq "$expected") {
        Write-Output "PASS  $name"
    } else {
        Write-Output "FAIL  $name : expected '$expected', got '$actual'"
        $script:failed++
    }
}

# --- Scenario 1: testdata\ (two days, normal stop, then still running) ----
$until = [datetime]::SpecifyKind([datetime]'2026-12-11T12:00:00', [DateTimeKind]::Utc)
$r = & $script -Path $data -Until $until -PassThru

Check 'files'            $r.Files.Count 2
Check 'agent starts'     $r.AgentStarts 2
Check 'end state'        $r.EndState 'online'
Check 'device id'        $r.DeviceId '123-456-789-01'
Check 'attempts'         $r.Attempts 8
Check 'successes'        $r.Successes 5
Check 'failures'         $r.Failures 3
Check 'success rate'     $r.SuccessRate 0.625
Check 'disconnects'      $r.Disconnects 3
Check 'peak disconnects' $r.PeakDisconnects 1
Check 'outages'          $r.Outages.Count 5
Check 'outage kinds'     (($r.Outages | ForEach-Object { $_.Kind }) -join ',') 'startup,disconnect,disconnect,startup,disconnect'
Check 'outage seconds'   (($r.Outages | ForEach-Object { [int][Math]::Round($_.Duration.TotalSeconds) }) -join ',') '13,130,30,1,5'
Check 'longest outage'   $r.LongestOutage.TotalSeconds 130
Check 'median outage'    ([Math]::Round($r.MedianOutage.TotalSeconds)) 13
Check 'running seconds'  ([int][Math]::Round($r.RunningTime.TotalSeconds)) 72000
Check 'online seconds'   ([int][Math]::Round($r.OnlineTime.TotalSeconds)) 71821
Check 'offline seconds'  ([int][Math]::Round($r.OfflineTime.TotalSeconds)) 179
Check 'first error'      $r.Outages[0].Why 'agent started; first error: connect timed out'
Check 'reason w/ colons' ($r.FailureReasons.ContainsKey('IO error: An existing connection was forcibly closed by the remote host. (os error 10054)')) 'True'
Check 'timeouts'         $r.FailureReasons['connect timed out'] 2
Check 'by url'           (($r.ByUrl | ForEach-Object { '{0}/{1}/{2}' -f $_.Online, $_.Failed, $_.Disconnects }) -join ',') '5/3/2'
Check 'peak flag'        $r.Outages[1].Start.ToString('HH:mm') '12:30'

# Without -Until the window ends at the last line.
$r2 = & $script -Path $data -PassThru
Check 'no -Until: online seconds' ([int][Math]::Round($r2.OnlineTime.TotalSeconds)) (71821 - 7195)

# -Since skips the first day.
$since = [datetime]::SpecifyKind([datetime]'2026-12-11T00:00:00', [DateTimeKind]::Utc)
$r3 = & $script -Path $data -Since $since -PassThru
Check '-Since: starts'   $r3.AgentStarts 1
Check '-Since: attempts' $r3.Attempts 2

# --- Scenario 2: killed agent, offline at the end, IPv6 URL, two URLs ------
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rapport-logstats-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $lines = @(
        '2026-12-12T00:00:00.000000Z  INFO rapport-agent 0.2.0'
        '2026-12-12T00:00:02.000000Z  INFO signaling: online at wss://[2001:db8::1]:443/v1/ws as 111-222-333-44'
        '2026-12-12T01:00:00.000000Z  INFO something unrelated'
        '2026-12-12T03:00:00.000000Z  INFO rapport-agent 0.2.0'
        '2026-12-12T03:00:10.000000Z  INFO signaling: wss://[2001:db8::1]:443/v1/ws: connect timed out'
        '2026-12-12T03:00:20.000000Z  INFO signaling: wss://entry.example.net/rapport/v1/ws: connect timed out'
        '2026-12-12T03:00:22.000000Z  WARN signaling: wss://entry.example.net/rapport/v1/ws refused the registration: an invite code is required (--invite, or invite_code in agent.toml)'
        '2026-12-12T03:01:00.000000Z  INFO signaling: wss://[2001:db8::1]:443/v1/ws: connect timed out'
    )
    [IO.File]::WriteAllLines((Join-Path $tmp 'agent-2026-12-12.log'), $lines)
    $k = & $script -Path $tmp -PassThru
    Check 'killed: starts'          $k.AgentStarts 2
    Check 'killed: end state'       $k.EndState 'connecting'
    Check 'killed: attempts'        $k.Attempts 5
    Check 'killed: success rate'    $k.SuccessRate 0.2
    Check 'killed: disconnects'     $k.Disconnects 0
    # First run ends at its last line (01:00:00); second run 03:00:00-03:01:00.
    Check 'killed: running seconds' ([int]$k.RunningTime.TotalSeconds) (3600 + 60)
    Check 'killed: online seconds'  ([int]$k.OnlineTime.TotalSeconds) (3600 - 2)
    Check 'killed: outages'         (($k.Outages | ForEach-Object { '{0}:{1}' -f $_.Kind, [int]$_.Duration.TotalSeconds }) -join ',') 'startup:2,startup:60'
    Check 'killed: last ended by'   $k.Outages[1].EndedBy 'ongoing at end of logs'
    Check 'killed: urls'            $k.ByUrl.Count 2
    Check 'killed: refusal reason'  $k.FailureReasons.ContainsKey('refused the registration: an invite code is required (--invite, or invite_code in agent.toml)') 'True'

    # Lines as written since 0.2.0, in a file the agent still has open.
    $open = Join-Path $tmp 'open'
    New-Item -ItemType Directory -Path $open | Out-Null
    $file = Join-Path $open 'agent-2026-12-13.log'
    $lines = @(
        '2026-12-13T00:00:00.000000Z  INFO rapport-agent 0.2.0, data directory D:\Rapport\data\machine (started at sign-in)'
        '2026-12-13T00:00:01.000000Z  INFO signaling: online at wss://sig.example.com/v1/ws as 111-222-333-44'
        '2026-12-13T01:00:00.000000Z  INFO shutting down: quit from the tray menu'
        '2026-12-13T05:00:00.000000Z  INFO rapport-agent 0.2.0, data directory D:\Rapport\data\machine'
        '2026-12-13T05:00:01.000000Z  INFO signaling: online at wss://sig.example.com/v1/ws as 111-222-333-44'
    )
    [IO.File]::WriteAllLines($file, $lines)
    $writer = New-Object IO.FileStream($file, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    try {
        $o = & $script -Path $open -PassThru
    } finally {
        $writer.Dispose()
    }
    Check 'open file: starts'          $o.AgentStarts 2
    Check 'open file: running seconds' ([int]$o.RunningTime.TotalSeconds) (3600 + 1)

    # Since the times of each step are logged, too (recovery design 13.6).
    $timed = Join-Path $tmp 'timed'
    New-Item -ItemType Directory -Path $timed | Out-Null
    $lines = @(
        '2026-12-14T00:00:00.000000Z  INFO rapport-agent 0.2.0, data directory D:\Rapport\data\machine'
        '2026-12-14T00:00:04.000000Z  INFO signaling: wss://sig.example.com/v1/ws: connect timed out (DNS 3 ms, TCP unfinished after 3997 ms)'
        '2026-12-14T00:00:05.000000Z  INFO signaling: wss://entry.example.net/v1/ws: connect timed out (DNS 2 ms, TCP 150 ms, TLS unfinished after 3848 ms)'
        '2026-12-14T00:00:06.000000Z  INFO signaling: wss://sig.example.com/v1/ws: name lookup: No such host is known. (os error 11001) (DNS unfinished after 12 ms)'
        '2026-12-14T00:00:07.000000Z  INFO signaling: connected to wss://entry.example.net/v1/ws (DNS 3 ms, TCP 151 ms, TLS 302 ms, WebSocket 150 ms)'
        '2026-12-14T00:00:07.000000Z  INFO signaling: wss://sig.example.com/v1/ws not needed any more (DNS 3 ms, TCP unfinished after 900 ms)'
        '2026-12-14T00:00:08.000000Z  INFO signaling: online at wss://entry.example.net/v1/ws as 111-222-333-44'
        '2026-12-14T00:00:10.000000Z  INFO signaling: disconnected from wss://entry.example.net/v1/ws after 2 s: replaced, probably by our own late login'
    )
    [IO.File]::WriteAllLines((Join-Path $timed 'agent-2026-12-14.log'), $lines)
    $t = & $script -Path $timed -PassThru
    Check 'timed: attempts'     $t.Attempts 4
    Check 'timed: successes'    $t.Successes 1
    Check 'timed: disconnects'  $t.Disconnects 1
    Check 'timed: one reason'   $t.FailureReasons['connect timed out'] 2
    Check 'timed: other reason' $t.FailureReasons['name lookup: No such host is known. (os error 11001)'] 1

    # Repeated failures while a session waits (congestion design, section 6).
    $repeated = Join-Path $tmp 'repeated'
    New-Item -ItemType Directory -Path $repeated | Out-Null
    $lines = @(
        '2026-12-15T00:00:00.000000Z  INFO rapport-agent 0.2.0, data directory D:\Rapport\data\machine'
        '2026-12-15T00:00:01.000000Z  INFO signaling: wss://sig.example.com/v1/ws: name lookup: No such host is known. (os error 11001) (DNS unfinished after 12 ms)'
        '2026-12-15T00:01:01.000000Z  INFO signaling: wss://sig.example.com/v1/ws: name lookup: No such host is known. (os error 11001) (DNS unfinished after 3 ms) (59 more since the last such line)'
        '2026-12-15T00:01:20.000000Z  INFO signaling: wss://sig.example.com/v1/ws: name lookup: No such host is known. (os error 11001) (18 more since the last such line)'
        '2026-12-15T00:01:21.000000Z  INFO signaling: online at wss://sig.example.com/v1/ws as 111-222-333-44'
    )
    [IO.File]::WriteAllLines((Join-Path $repeated 'agent-2026-12-15.log'), $lines)
    $p = & $script -Path $repeated -PassThru
    Check 'repeated: attempts' $p.Attempts 81
    Check 'repeated: failures' $p.ByUrl[0].Failed 80
    Check 'repeated: reason'   $p.FailureReasons['name lookup: No such host is known. (os error 11001)'] 80

    # The printed report runs without errors and names the state.
    $text = (& $script -Path $tmp | Out-String)
    Check 'report: state line' ($text -match 'State at end:\s+OFFLINE') 'True'
    $text = (& $script -Path $data -Until $until | Out-String)
    Check 'report: online line' ($text -match 'State at end:\s+ONLINE at wss://sig.example.com/v1/ws as 123-456-789-01') 'True'
    Check 'report: peak row'    ($text -match '12-10 20:30:00\s+yes') 'True'
} finally {
    Remove-Item -Recurse -Force -LiteralPath $tmp
}

# --- No files --------------------------------------------------------------
$threw = $false
try { & $script -Path (Join-Path $data 'nope-*.log') -PassThru | Out-Null } catch { $threw = $true }
Check 'missing files throw' $threw 'True'

if ($failed -gt 0) {
    Write-Output "$failed check(s) failed"
    exit 1
}
Write-Output 'All checks passed'
