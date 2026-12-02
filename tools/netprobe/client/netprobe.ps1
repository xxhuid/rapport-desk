<#
.SYNOPSIS
  灵犀 Rapport 线路摸底 · Windows 客户端

.DESCRIPTION
  每隔 intervalMinutes 分钟（按 UTC 整点对齐，两端自动同步）跑一轮：
    第 1 段（T+0）：本机 → 各服务器 回显测试（轻载 + 4 Mbps 负载）
    第 2 段（T+3 分钟）：两端配对测试
        A 端（欧洲，发起并记录）：直连打洞、经各服务器中继
        B 端（大陆，只负责反射）
    第 3 段（每 6 小时一次，T+8 分钟）：tracert 到各服务器
  结果写入 results\<label>-results.csv 和 results\<label>-tracert.txt。

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\netprobe.ps1 -Once
  先跑一轮立即检查（两端各自在 1 分钟内先后启动）。

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\netprobe.ps1
  正式测试，按 config.json 的 durationHours 持续运行。
#>
param(
    [string]$Config = (Join-Path $PSScriptRoot 'config.json'),
    [switch]$Once
)

$ErrorActionPreference = 'Stop'
Add-Type -Path (Join-Path $PSScriptRoot 'netprobe.cs')

$cfg = Get-Content -Raw -Encoding UTF8 $Config | ConvertFrom-Json
$label = [string]$cfg.label
$role = ([string]$cfg.role).ToUpperInvariant()
if ($role -notin @('A', 'B', 'NONE')) { throw "config.json 中 role 必须是 A、B 或 none" }
$roleChar = if ($role -eq 'NONE') { 'N' } else { $role }
$interval = if ($cfg.intervalMinutes) { [int]$cfg.intervalMinutes } else { 30 }
$hours = if ($cfg.durationHours) { [double]$cfg.durationHours } else { 48 }
$localBind = if ($cfg.localBind) { [string]$cfg.localBind } else { '0.0.0.0' }
if ($interval -lt 10) { throw "intervalMinutes 至少为 10（每轮约需 10 分钟）" }

$outDir = Join-Path $PSScriptRoot 'results'
New-Item -ItemType Directory -Force $outDir | Out-Null
$csvPath = Join-Path $outDir "$label-results.csv"
$tracePath = Join-Path $outDir "$label-tracert.txt"
$inv = [Globalization.CultureInfo]::InvariantCulture

# 测试参数：轻载 ≈ 键鼠/心跳级别；负载 ≈ 一路 4 Mbps 远控画面
$LIGHT = @{ Pps = 50; Size = 200; Seconds = 20 }
$LOAD = @{ Pps = 417; Size = 1200; Seconds = 10 }

function Format-Num([double]$x) {
    if ([double]::IsNaN($x)) { return '' }
    return [math]::Round($x, 1).ToString($inv)
}

function Write-Result($r, [string]$note = '') {
    $utc = [DateTime]::UtcNow
    [pscustomobject][ordered]@{
        utc_time     = $utc.ToString('yyyy-MM-dd HH:mm:ss', $inv)
        beijing_time = $utc.AddHours(8).ToString('yyyy-MM-dd HH:mm:ss', $inv)
        label        = $label
        test         = $r.Test
        sent         = $r.Sent
        received     = $r.Received
        loss_pct     = Format-Num $r.LossPct
        rtt_min      = Format-Num $r.RttMin
        rtt_p50      = Format-Num $r.RttP50
        rtt_p95      = Format-Num $r.RttP95
        rtt_max      = Format-Num $r.RttMax
        jitter       = Format-Num $r.Jitter
        note         = $note
    } | Export-Csv -Path $csvPath -Append -NoTypeInformation -Encoding UTF8
    $rtt = if ($r.Received -gt 0) { "RTT 中位 $(Format-Num $r.RttP50) ms / P95 $(Format-Num $r.RttP95) ms" } else { '无回包' }
    Write-Host ("  {0,-24} 丢包 {1,5}%  {2}  {3}" -f $r.Test, (Format-Num $r.LossPct), $rtt, $note)
}

function Invoke-Pair([string]$prefix, $prober, $dest, [char]$type, [string]$note) {
    Write-Result ($prober.Probe("$prefix-light", $dest, $type, $LIGHT.Pps, $LIGHT.Size, $LIGHT.Seconds)) $note
    Write-Result ($prober.Probe("$prefix-load", $dest, $type, $LOAD.Pps, $LOAD.Size, $LOAD.Seconds)) $note
}

function Wait-Until([DateTime]$utc) {
    while ($true) {
        $left = ($utc - [DateTime]::UtcNow).TotalMilliseconds
        if ($left -le 0) { return }
        Start-Sleep -Milliseconds ([math]::Min($left, 30000))
    }
}

function Get-Servers {
    foreach ($s in $cfg.servers) {
        [pscustomobject]@{ Name = [string]$s.name; EP = [Rapport.NetProbe.Prober]::Resolve([string]$s.host, [int]$s.port) }
    }
}

function New-Prober { New-Object Rapport.NetProbe.Prober($cfg.token, $cfg.session, [char]$roleChar, $localBind) }

function Invoke-EchoPhase($servers) {
    Write-Host '[1] 回显测试：本机 → 各服务器'
    $p = New-Prober
    try {
        foreach ($s in $servers) { Invoke-Pair "echo-$($s.Name)" $p $s.EP 'E' '' }
    } finally { $p.Dispose() }
}

function Invoke-PairPhaseA($servers) {
    Write-Host '[2] 配对测试（A 端）：等待 B 端…'
    $p = New-Prober
    try {
        $peer = $p.Rendezvous($servers[0].EP, 90)
        if (-not $peer) {
            Write-Result ([Rapport.NetProbe.ProbeResult]::Failed('pair')) '90 秒内没等到 B 端'
            return
        }
        $direct = $p.Punch($peer, 10)
        if ($direct) {
            Invoke-Pair 'direct' $p $direct 'D' "peer $direct"
        } else {
            Write-Result ([Rapport.NetProbe.ProbeResult]::Failed('direct-light')) "打洞失败 peer $peer"
        }
        foreach ($s in $servers) {
            if ($p.Rendezvous($s.EP, 30)) {
                Invoke-Pair "relay-$($s.Name)" $p $s.EP 'R' ''
            } else {
                Write-Result ([Rapport.NetProbe.ProbeResult]::Failed("relay-$($s.Name)-light")) 'B 端未在该服务器注册'
            }
        }
    } finally { $p.Dispose() }
}

function Invoke-PairPhaseB($servers) {
    Write-Host '[2] 配对测试（B 端）：等待 A 端…'
    $p = New-Prober
    try {
        $peer = $p.Rendezvous($servers[0].EP, 90)
        if (-not $peer) { Write-Host '  90 秒内没等到 A 端，本轮跳过'; return }
        $eps = [System.Net.IPEndPoint[]]@($servers | ForEach-Object { $_.EP })
        $n = $p.Reflect($peer, $eps, 240)
        Write-Host "  已反射 $n 个包（A 端 $peer）"
    } finally { $p.Dispose() }
}

function Invoke-Tracert($servers) {
    Write-Host '[3] tracert 到各服务器'
    foreach ($s in $servers) {
        $ip = $s.EP.Address.ToString()
        $header = "===== $([DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss', $inv)) UTC  ->  $($s.Name) $ip"
        $out = & tracert.exe -d -w 1000 -h 30 $ip 2>&1 | Out-String
        Add-Content -Path $tracePath -Value $header, $out -Encoding UTF8
    }
}

function Invoke-Round([int]$index, [DateTime]$startUtc, [bool]$immediate) {
    Write-Host ''
    Write-Host "===== 第 $($index + 1) 轮  UTC $($startUtc.ToString('MM-dd HH:mm', $inv))  北京 $($startUtc.AddHours(8).ToString('MM-dd HH:mm', $inv)) ====="
    $servers = @(Get-Servers)

    try { Invoke-EchoPhase $servers } catch { Write-Warning "回显测试出错：$_" }

    if ($role -ne 'NONE') {
        if (-not $immediate) { Wait-Until $startUtc.AddMinutes(3) }
        try {
            if ($role -eq 'A') { Invoke-PairPhaseA $servers } else { Invoke-PairPhaseB $servers }
        } catch { Write-Warning "配对测试出错：$_" }
    }

    $traceEvery = [math]::Max(1, [int](360 / $interval))
    if ($immediate -or ($index % $traceEvery -eq 0)) {
        if (-not $immediate) { Wait-Until $startUtc.AddMinutes(8) }
        try { Invoke-Tracert $servers } catch { Write-Warning "tracert 出错：$_" }
    }
}

Write-Host "灵犀 Rapport 线路摸底  label=$label  role=$role  结果目录：$outDir"
[Rapport.NetProbe.Power]::KeepAwake()
try {
    if ($Once) {
        Invoke-Round 0 ([DateTime]::UtcNow) $true
    } else {
        $end = [DateTime]::UtcNow.AddHours($hours)
        $step = $interval * 60
        $i = 0
        while ([DateTime]::UtcNow -lt $end) {
            $nowSec = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $next = [DateTimeOffset]::FromUnixTimeSeconds(([math]::Floor($nowSec / $step) + 1) * $step).UtcDateTime
            Write-Host "下一轮开始于 北京时间 $($next.AddHours(8).ToString('MM-dd HH:mm', $inv))（Ctrl+C 结束）"
            Wait-Until $next
            try { Invoke-Round $i $next $false } catch { Write-Warning "本轮出错（下一轮继续）：$_" }
            $i++
        }
    }
    Write-Host ''
    Write-Host "完成。请把 $outDir 整个文件夹发回。"
} finally {
    [Rapport.NetProbe.Power]::Release()
}
