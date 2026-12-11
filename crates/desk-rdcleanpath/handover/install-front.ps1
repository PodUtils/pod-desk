<#
  install-front.ps1: the pod-desk front on a Windows machine (spec v1.0 §3.1, §3.3, §3.5).
  Text from B1w for B1f's deploy/windows/install-front.ps1; B5 calls it from host.ps1's `desk`
  unit and the image's `desk` unit. Idempotent: a re-run (an update) keeps agent's password.

  Run as an administrator (SYSTEM or Administrator), with the zip already checked by the caller
  against pod-desk.pin (and tables/own-artifacts.tsv once B6's table exists): -Sha256 is checked
  again here.

  What it does:
    0. C:\ProgramData\pod-desk: made with a protected ACL (SYSTEM + Administrators only, no
       inheritance, owner Administrators) in one step; an existing one is refused unless SYSTEM or
       Administrators own it and everything in it (a local user who made it first would keep
       WRITE_DAC as its owner); never a reparse point;
    1. pod-desk.exe and web\ into C:\Program Files\pod-desk (the zip's SHA-256 checked first), staged
       in a random directory inside the protected C:\ProgramData\pod-desk (not %TEMP%, which is
       C:\Windows\Temp for SYSTEM), and the installed pod-desk.exe checked against the staged one;
    2. the account agent: a local administrator, password never expires, the user may change it;
    3. local account policy: minimum password age 0, history 0 (machine-wide, decided, §15.1;
       host.ps1 drift-checks it, V17);
    4. agent's one-time password: `pod-desk front --init-agent-password` (the one administrator
       reset, only on a new install; the LSA secrets L$pod-desk-agent-current/-pending);
    5. no idle lock: machine InactivityTimeoutSecs 0; RDP session limits off (idle, disconnected);
       NLA on; no password prompt in the session (CredSSP's credentials are used). agent's own
       screen saver (off, not secure) is written by step 4 into agent's hive only (not the
       Default profile: accounts made later keep their lock);
    6. C:\ProgramData\pod-desk\front.toml (SYSTEM and Administrators only);
    7. the service pod-desk-front (LocalSystem, automatic, restart on failure);
    8. the relay lane's firewall rule: TCP LanePort from the tailnet ranges, on the Tailscale
       interface only;
    9. tailscale serve: once, through a one-shot task as the Tailscale profile owner (V20), never
       as SYSTEM and never from the page.
  -Check reports drift (exit 1) and changes nothing.
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
  # The release zip and its SHA-256 from pod-desk.pin (both required unless -Check).
  [string] $Zip,
  [string] $Sha256,
  # This node's tailnet name (front.toml `machine`); the origin is https://<Machine>.<TailnetDomain>.
  [Parameter(Mandatory)] [string] $Machine,
  # Empty: taken from `tailscale status --json` (MagicDNSSuffix) of this node.
  [string] $TailnetDomain = '',
  [string] $SessionUser = 'agent',
  [int] $ServeHttpsPort = 443,
  [int] $LanePort = 8460,
  # V1b(c) failed (tailscale 1.106.4: "unix socket serve target is not supported on Windows"): serve
  # proxies to 127.0.0.1:LoopbackPort, where the front accepts only tailscaled.exe as the peer process.
  [int] $LoopbackPort = 8461,
  # The Windows user whose Tailscale profile the node is (the join's user: Administrator on temp
  # machines). The serve task runs as this user.
  [string] $ProfileOwner = 'Administrator',
  # interactive: the task runs in the owner's logged-on session (an auto-logon host), no password
  # change. password: the join's way (a random password for the owner, used once, then replaced):
  # an administrator reset of the owner's password.
  [ValidateSet('interactive', 'password')] [string] $ServeVia = 'interactive',
  [switch] $Check
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Dir = 'C:\Program Files\pod-desk'
$Exe = Join-Path $Dir 'pod-desk.exe'
$Data = 'C:\ProgramData\pod-desk'
$Conf = Join-Path $Data 'front.toml'
$Svc = 'pod-desk-front'
$Rule = 'pod-desk relay lane (tailnet only)'
$Ts = 'C:\Program Files\Tailscale\tailscale.exe'
if (-not $TailnetDomain) {
  $TailnetDomain = ((& $Ts status --json 2>$null | Out-String | ConvertFrom-Json).MagicDNSSuffix)
  if (-not $TailnetDomain) { throw 'no -TailnetDomain and no MagicDNSSuffix from tailscale status --json' }
}
$Origin = "https://$Machine.$TailnetDomain"
$ServeTarget = "http://127.0.0.1:$LoopbackPort"
$SidSystem = New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
$SidAdmins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
$SidTrusted = New-Object Security.Principal.SecurityIdentifier 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'

# A DirectorySecurity: owner Administrators, SYSTEM + Administrators full control, no inheritance.
function New-ProtectedAcl {
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetOwner($SidAdmins)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in $SidSystem, $SidAdmins) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
  }
  $acl
}

function Test-TrustedOwner([string] $Path) {
  $o = (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier])
  $o -eq $SidSystem -or $o -eq $SidAdmins -or $o -eq $SidTrusted
}

# The data directory: made protected in one step, or an existing one that SYSTEM/Administrators own with
# everything in it (review 1 #5). Never a reparse point.
function Initialize-DataDir([string] $Path) {
  if (Test-Path -LiteralPath $Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$Path is not a plain directory: refused" }
    if (-not (Test-TrustedOwner $Path)) { throw "$Path is not owned by SYSTEM or Administrators: refused (an administrator removes it, then re-run)" }
    foreach ($c in Get-ChildItem -LiteralPath $Path -Recurse -Force) {
      if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$($c.FullName) is a reparse point: refused" }
      if (-not (Test-TrustedOwner $c.FullName)) { throw "$($c.FullName) is not owned by SYSTEM or Administrators: refused" }
    }
    if ($Check) {
      $acl = Get-Acl -LiteralPath $Path
      $other = $acl.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]) -notin @($SidSystem, $SidAdmins) }
      if (-not $acl.AreAccessRulesProtected -or $other) { $drift.Add("$Path ACL is not SYSTEM + Administrators only") }
    } else {
      Set-Acl -LiteralPath $Path -AclObject (New-ProtectedAcl)
      # The children: inherited ACEs only (from the protected parent).
      if (Get-ChildItem -LiteralPath $Path -Force) { & icacls.exe (Join-Path $Path '*') /reset /T /C /Q | Out-Null }
    }
  } elseif ($Check) {
    $drift.Add("$Path is missing")
  } else {
    $sec = New-ProtectedAcl
    if ($PSVersionTable.PSEdition -eq 'Core') {
      [IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo $Path), $sec)
    } else {
      [IO.Directory]::CreateDirectory($Path, $sec) | Out-Null
    }
    # Someone may have made it between the test and the create (CreateDirectory then succeeds on theirs).
    if (-not (Test-TrustedOwner $Path)) { throw "$Path was made by someone else meanwhile: refused" }
  }
}
$drift = New-Object System.Collections.Generic.List[string]

function Set-Reg([string] $Path, [string] $Name, [object] $Value, [string] $Type = 'DWord') {
  $have = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name
  if ($null -ne $have -and "$have" -eq "$Value") { return }
  if ($Check) { $drift.Add("$Path\$Name is '$have', want '$Value'"); return }
  if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
  New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

# 0. The data directory, before anything is written into it.
Initialize-DataDir $Data

# 1. The binary, staged inside the protected data directory under a random name.
if (-not $Check) {
  if (-not $Zip -or -not $Sha256) { throw '-Zip and -Sha256 are required' }
  $got = (Get-FileHash -Algorithm SHA256 -Path $Zip).Hash.ToLowerInvariant()
  if ($got -ne $Sha256.ToLowerInvariant()) { throw "pod-desk zip: SHA-256 $got, the pin says $Sha256" }
  $stage = Join-Path $Data ('stage-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $stage | Out-Null
  try {
    Expand-Archive -Path $Zip -DestinationPath $stage
    # The release zip holds one folder pod-desk-VER-windows-amd64\.
    $root = $stage
    if (-not (Test-Path -LiteralPath (Join-Path $stage 'pod-desk.exe'))) {
      $sub = @(Get-ChildItem -LiteralPath $stage -Directory)
      if ($sub.Count -eq 1) { $root = $sub[0].FullName }
    }
    $want = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root 'pod-desk.exe')).Hash
    if (Test-Path -LiteralPath $Dir) {
      $di = Get-Item -LiteralPath $Dir -Force
      if (($di.Attributes -band [IO.FileAttributes]::ReparsePoint) -or -not (Test-TrustedOwner $Dir)) { throw "$Dir is not a trusted plain directory: refused" }
    }
    if (Get-Service $Svc -ErrorAction SilentlyContinue) { Stop-Service $Svc -Force }
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    Copy-Item -Recurse -Force (Join-Path $root '*') $Dir
    $have = (Get-FileHash -Algorithm SHA256 -LiteralPath $Exe).Hash
    if ($have -ne $want) { throw "$Exe after the copy: SHA-256 $have, the zip's is $want" }
  } finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
  }
} elseif (-not (Test-Path $Exe)) { $drift.Add("$Exe is missing") }

# 2. agent.
$u = Get-LocalUser -Name $SessionUser -ErrorAction SilentlyContinue
if (-not $u) {
  if ($Check) { $drift.Add("no local user $SessionUser") }
  else {
    # Created with a random password nobody keeps; step 4 sets the front's.
    $b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    $u = New-LocalUser -Name $SessionUser -Password (ConvertTo-SecureString ("Aa1" + [Convert]::ToBase64String($b)) -AsPlainText -Force) -PasswordNeverExpires -AccountNeverExpires -Description 'pod-desk session user'
  }
}
if ($u) {
  if (-not $u.PasswordNeverExpires) { if ($Check) { $drift.Add("$SessionUser password expires") } else { Set-LocalUser -Name $SessionUser -PasswordNeverExpires $true } }
  if (-not $u.UserMayChangePassword) { if ($Check) { $drift.Add("$SessionUser may not change its password") } else { Set-LocalUser -Name $SessionUser -UserMayChangePassword $true } }
  if (-not $u.Enabled) { if ($Check) { $drift.Add("$SessionUser is disabled") } else { Enable-LocalUser -Name $SessionUser } }
  $admins = Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID -eq $u.SID }
  if (-not $admins) { if ($Check) { $drift.Add("$SessionUser is not an administrator") } else { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $SessionUser } }
}

# 3. Local account policy (machine-wide): rotations by user change need minimum age 0 and no history.
$na = (& net.exe accounts) -join "`n"
$minAge = if ($na -match 'Minimum password age \(days\):\s+(\d+)') { [int]$Matches[1] } else { -1 }
$hist = if ($na -match 'Length of password history maintained:\s+(\S+)') { $Matches[1] } else { '?' }
if ($minAge -ne 0 -or ($hist -ne 'None' -and $hist -ne '0')) {
  if ($Check) { $drift.Add("password policy: minimum age $minAge, history $hist") }
  else { & net.exe accounts /minpwage:0 /uniquepw:0 | Out-Null }
}

# 5. No idle lock, RDP session limits off, NLA on, no prompt in the session.
Set-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'InactivityTimeoutSecs' 0
$tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
Set-Reg $tsPol 'MaxIdleTime' 0
Set-Reg $tsPol 'MaxDisconnectionTime' 0
Set-Reg $tsPol 'fPromptForPassword' 0
Set-Reg $tsPol 'UserAuthentication' 1
# agent's own screen saver: step 4 (the front) writes it into agent's hive; -Check reads it when loaded.
if ($Check -and $u -and (Test-Path "Registry::HKEY_USERS\$($u.SID.Value)")) {
  $p = "Registry::HKEY_USERS\$($u.SID.Value)\Software\Policies\Microsoft\Windows\Control Panel\Desktop"
  Set-Reg $p 'ScreenSaveActive' '0' 'String'
  Set-Reg $p 'ScreenSaverIsSecure' '0' 'String'
}

# 6. front.toml (§3.4), readable by SYSTEM and Administrators only.
$toml = @"
machine      = "$Machine"
session_user = "$SessionUser"
cap_name     = "ajam.dev/cap/console"
origin       = "$Origin"
serve_https_port = $ServeHttpsPort
loopback     = "127.0.0.1:$LoopbackPort"
web_dir      = "C:\\Program Files\\pod-desk\\web"
state_dir    = "C:\\ProgramData\\pod-desk\\state"
relay_lane   = { listen_port = $LanePort, from = ["tag:controller"], ticket_keys = "C:\\ProgramData\\pod-desk\\ticket-keys.json" }
idle_close_min = 0
"@
if ($Check) {
  if (-not (Test-Path $Conf) -or ([IO.File]::ReadAllText($Conf) -ne $toml)) { $drift.Add("$Conf differs") }
} else {
  [IO.File]::WriteAllText($Conf, $toml)
}

# 4. agent's one-time password: the reset only on a new install (no secret that logs agent on).
if (-not $Check) {
  & $Exe front --init-agent-password --user $SessionUser
  if ($LASTEXITCODE -ne 0) { throw "pod-desk front --init-agent-password: exit $LASTEXITCODE" }
}

# 7. The service.
$s = Get-Service $Svc -ErrorAction SilentlyContinue
$bin = "`"$Exe`" front --service --config `"$Conf`""
if (-not $s) {
  if ($Check) { $drift.Add("no service $Svc") }
  else {
    New-Service -Name $Svc -BinaryPathName $bin -DisplayName 'pod-desk front' -StartupType Automatic -Description 'pod-desk: browser desktop and terminal behind tailscale serve' | Out-Null
  }
} else {
  if ($s.StartType -ne 'Automatic') {
    if ($Check) { $drift.Add("$Svc is $($s.StartType)") } else { Set-Service $Svc -StartupType Automatic }
  }
  $path = (Get-CimInstance Win32_Service -Filter "Name='$Svc'").PathName
  if ($path -ne $bin) {
    if ($Check) { $drift.Add("$Svc runs '$path'") } else { Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Svc" -Name ImagePath -Value $bin }
  }
}
if (-not $Check) {
  & sc.exe failure $Svc reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
  Start-Service $Svc
}

# 8. The relay lane: TCP $LanePort from the tailnet only (the bed's firewall is off by ruling; the rule stays).
$r = Get-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue
if (-not $r) {
  if ($Check) { $drift.Add("no firewall rule '$Rule'") }
  else {
    New-NetFirewallRule -DisplayName $Rule -Direction Inbound -Action Allow -Protocol TCP -LocalPort $LanePort -RemoteAddress '100.64.0.0/10', 'fd7a:115c:a1e0::/48' -InterfaceAlias 'Tailscale' -Program $Exe | Out-Null
  }
}

# 9. tailscale serve, once, as the profile owner (V20: SYSTEM and agent never write serve).
$serveCmd = "& `"$Ts`" serve --bg --https=$ServeHttpsPort --accept-app-caps ajam.dev/cap/console $ServeTarget"
$st = & $Ts serve status --json 2>$null | Out-String
if ($st -notmatch [regex]::Escape("127.0.0.1:$LoopbackPort")) {
  if ($Check) { $drift.Add('tailscale serve does not point at the front') }
  else {
    # Inside the protected data directory, under a random name.
    $d = Join-Path $Data ('serve-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $d | Out-Null
    [IO.File]::WriteAllText("$d\serve.ps1", "$serveCmd *> `"$d\out.txt`"; [IO.File]::WriteAllText(`"$d\rc.txt`", `"`$LASTEXITCODE`")")
    $a = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$d\serve.ps1`""
    if ($ServeVia -eq 'interactive') {
      $p = New-ScheduledTaskPrincipal -UserId $ProfileOwner -LogonType Interactive -RunLevel Highest
      Register-ScheduledTask -TaskName pod-desk-serve -Action $a -Principal $p -Force | Out-Null
    } else {
      $b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
      $pw = "Aa1!" + [Convert]::ToBase64String($b)
      Set-LocalUser -Name $ProfileOwner -Password (ConvertTo-SecureString $pw -AsPlainText -Force)
      Register-ScheduledTask -TaskName pod-desk-serve -Action $a -User $ProfileOwner -Password $pw -RunLevel Highest -Force | Out-Null
      $pw = ''
    }
    Start-ScheduledTask -TaskName pod-desk-serve
    for ($i = 0; $i -lt 60 -and -not (Test-Path "$d\rc.txt"); $i++) { Start-Sleep 1 }
    $rc = if (Test-Path "$d\rc.txt") { [int]([IO.File]::ReadAllText("$d\rc.txt").Trim()) } else { -1 }
    Get-Content "$d\out.txt" -ErrorAction SilentlyContinue | ForEach-Object { "tailscale serve: $_" }
    Unregister-ScheduledTask -TaskName pod-desk-serve -Confirm:$false -ErrorAction SilentlyContinue
    if ($ServeVia -eq 'password') {
      $b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
      Set-LocalUser -Name $ProfileOwner -Password (ConvertTo-SecureString ("Aa1!" + [Convert]::ToBase64String($b)) -AsPlainText -Force)
    }
    Remove-Item -Recurse -Force $d
    if ($rc -ne 0) { throw "tailscale serve as $ProfileOwner`: exit $rc (with -ServeVia interactive the owner must be logged on)" }
  }
}

if ($Check) {
  if ($drift.Count) { $drift | ForEach-Object { "drift: $_" }; exit 1 }
  'pod-desk front: no drift'
} else { 'pod-desk front: installed' }
