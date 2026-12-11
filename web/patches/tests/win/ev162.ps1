# Prints the RdpCoreTS event 162 (graphics version, AVC available, profile) logged since -Since (ISO time, UTC ok).
param([Parameter(Mandatory)][datetime]$Since)
Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational'; Id = 162; StartTime = $Since } -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated | ForEach-Object { '{0:o} {1}' -f $_.TimeCreated.ToUniversalTime(), ($_.Message -replace '\s+', ' ') }
