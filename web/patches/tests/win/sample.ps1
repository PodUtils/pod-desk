# Server-side counters of the b1cv5 RDP session (from the 2026-12-10 prototype's measure-h264.ps1): waits for the
# session, lets it settle, samples RemoteFX counters for -Seconds and prints the averages of the session's instance.
param([int]$Seconds = 25, [int]$Settle = 10, [string]$Out)
$sid = $null
for ($k = 0; $k -lt 90 -and -not $sid; $k++) {
    $q = (quser b1cv5 2>$null) | Where-Object { $_ -match 'b1cv5\s+(rdp-tcp#\d+)\s+(\d+)\s+Active' }
    if ($q) { $sid = [int]$Matches[2] } else { Start-Sleep 1 }
}
if (-not $sid) { 'no b1cv5 session'; exit 1 }
Start-Sleep $Settle
$ts = (Get-CimInstance Win32_Service -Filter "Name='TermService'").ProcessId
$c0 = (Get-Process -Id $ts).TotalProcessorTime.TotalSeconds; $t0 = Get-Date
$ctr = '\RemoteFX Graphics(*)\Output Frames/Second', '\RemoteFX Graphics(*)\Input Frames/Second', '\RemoteFX Graphics(*)\Average Encoding Time',
    '\RemoteFX Graphics(*)\Frames Skipped/Second - Insufficient Client Resources', '\RemoteFX Graphics(*)\Frames Skipped/Second - Insufficient Network Resources',
    '\RemoteFX Graphics(*)\Frame Quality', '\RemoteFX Network(*)\TCP Sent Rate'
$s = Get-Counter -Counter $ctr -SampleInterval 1 -MaxSamples $Seconds -ErrorAction SilentlyContinue
$el = ((Get-Date) - $t0).TotalSeconds; $c1 = (Get-Process -Id $ts).TotalProcessorTime.TotalSeconds
"session $sid, $([math]::Round($el,1)) s, TermService CPU $([math]::Round(($c1 - $c0) / $el * 100,1)) % of one core"
$s.CounterSamples | Where-Object InstanceName -match "rdp-tcp" | Group-Object Path | ForEach-Object {
    $v = $_.Group | ForEach-Object CookedValue
    '{0,-100} avg {1,9:N1} max {2,9:N1}' -f ($_.Name -replace '^\\\\[^\\]+', ''), ($v | Measure-Object -Average).Average, ($v | Measure-Object -Maximum).Maximum
}
