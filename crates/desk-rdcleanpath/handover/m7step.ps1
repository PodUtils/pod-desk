# Runs one m7live step of the desk-front test binary as SYSTEM (the front's
# account) through a one-shot scheduled task, and prints its output. The steps
# print no password. Usage: m7step.ps1 -Exe C:\ra\b1w\desk_front-HASH.exe -Step NAME
param([Parameter(Mandatory)] [string] $Exe, [Parameter(Mandatory)] [string] $Step)
$ErrorActionPreference = 'Stop'
$d = Split-Path $Exe
$out = Join-Path $d "m7-$Step.txt"; $rcf = Join-Path $d "m7-$Step.rc"
Remove-Item $out, $rcf -ErrorAction SilentlyContinue
$t = Join-Path $d 'm7step-task.ps1'
[IO.File]::WriteAllText($t, "& '$Exe' --ignored --exact --nocapture --test-threads 1 m7live_windows::tests::m7live_step_$Step *> '$out'; [IO.File]::WriteAllText('$rcf', `"`$LASTEXITCODE`")")
$a = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$t`""
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName ra-b1w-m7step -Action $a -Principal $p -Force | Out-Null
Start-ScheduledTask -TaskName ra-b1w-m7step
for ($i = 0; $i -lt 300 -and -not (Test-Path $rcf); $i++) { Start-Sleep 1 }
Unregister-ScheduledTask -TaskName ra-b1w-m7step -Confirm:$false
Get-Content $out | Where-Object { $_ -match 'm7live |panicked|FAILED' } | ForEach-Object { $_ -replace '^test \S+ \.\.\. ', '' }
$rc = if (Test-Path $rcf) { [int](Get-Content $rcf) } else { 99 }
Remove-Item $out, $rcf, $t -ErrorAction SilentlyContinue
exit $rc
