# B1c harness setup on a Windows RDP target that runs Devolutions Gateway (the Windows test bed).
# Idempotent. Makes: -Root (harness + driver; default $env:PD_WIN_DIR), the local user b1cv5 (Remote Desktop Users) with a random
# password in <root>\b1cv5.pw (Administrators and SYSTEM only), the logon task b1c-motion, and the page at the Gateway's
# webapp\client\b1c\ (beside the kept h264\ client, which is not touched). Undo: win-setup.ps1 -Remove.
param([switch]$Remove, [string]$Root = $env:PD_WIN_DIR)
$ErrorActionPreference = 'Stop'
if (-not $Root) { throw 'set -Root or PD_WIN_DIR (the harness directory on the Windows bed)' }
$root = $Root
$web = 'C:\Program Files\Devolutions\Gateway\webapp\client\b1c'
$user = 'b1cv5'
if ($Remove) {
    quser 2>$null | Select-String $user | ForEach-Object { logoff (($_ -split '\s+')[2]) }
    Unregister-ScheduledTask b1c-motion -Confirm:$false -ErrorAction SilentlyContinue
    if (Get-LocalUser $user -ErrorAction SilentlyContinue) { Remove-LocalUser $user }
    Get-CimInstance Win32_UserProfile | Where-Object LocalPath -like "*\$user" | Remove-CimInstance
    Remove-Item -Recurse -Force $web, $root -ErrorAction SilentlyContinue
    'removed'; return
}
New-Item -ItemType Directory -Force $root, $web | Out-Null
$pw = Join-Path $root "$user.pw"
if (-not (Get-LocalUser $user -ErrorAction SilentlyContinue)) {
    $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $bytes = [byte[]]::new(24); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $plain = 'Q7-' + (-join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] }))
    [IO.File]::WriteAllText($pw, $plain)
    icacls $pw /inheritance:r /grant:r 'Administrators:F' 'SYSTEM:F' | Out-Null
    New-LocalUser $user -Password (ConvertTo-SecureString $plain -AsPlainText -Force) -PasswordNeverExpires -Description 'B1c IronRDP client tests' | Out-Null
    Add-LocalGroupMember 'Remote Desktop Users' $user
}
# the motion window in every b1cv5 logon (RDP), so the server has something to encode
foreach ($f in 'motion.ps1', 'workload.ps1', 'video.html') { Copy-Item (Join-Path $PSScriptRoot $f) (Join-Path $root $f) -Force }
# the test clip (sha256 2bac22ff...3b25, from the prototype) is copied to $root\video.mp4 by hand; workload.txt picks
if (-not (Test-Path "$root\workload.txt")) { Set-Content "$root\workload.txt" 'motion' }
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Minimized -File $root\workload.ps1"
$trg = New-ScheduledTaskTrigger -AtLogOn -User $user
$pri = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive
Register-ScheduledTask b1c-motion -Action $act -Trigger $trg -Principal $pri -Force | Out-Null
'ok'
