# sec fix 24 (audit L5) - every audit entry is also written to the Windows Event Log (Application, source SnapKit,
# event 1000; a failed action as a warning), readable in Event Viewer (message table of Windows' eventcreate.exe).
# Dot-sourced by run-tests.ps1 (TSEC list).
Log "---- sec fix 24: audit entries copied to the Windows Event Log"
$t24 = Get-Date
Run $sk @('schedule', 'remove', 'health') | Out-Null
$a24 = Run $sk @('audit', '3', '--tsv')
$last24 = @(($a24.out -split "`n") | Where-Object { $_ -match 'schedule remove health' }) | Select-Object -Last 1
$seq24 = if ($last24) { ($last24 -split "`t")[0] } else { '?' }
Start-Sleep 2
$ev24 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SnapKit'; Id = 1000; StartTime = $t24.AddMinutes(-1) } -ErrorAction SilentlyContinue)
$hit24 = @($ev24 | Where-Object { $_.Message -match "SnapKit audit #$seq24\: settings [^-]*- schedule remove health" })
Result 'sec24 A1: the audit entry is in the Windows Event Log with the same number, readable text (Application / SnapKit / 1000)' ($last24 -and $hit24.Count -ge 1 -and $hit24[0].Message -match 'hash [0-9a-f]{64}') ("seq $seq24; events: " + (($ev24 | Select-Object -First 2 | ForEach-Object { $_.Message }) -join ' | '))
$d24 = 'C:\sk24-open'; Remove-Item $d24 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d24 | Out-Null
icacls $d24 /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null; Copy-Item $sk "$d24\snapkit64.exe" -Force
$t24b = Get-Date; Run "$d24\snapkit64.exe" @('schedule', 'health', 'daily', '03:30') | Out-Null; Start-Sleep 2
$w24 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SnapKit'; Id = 1000; StartTime = $t24b.AddSeconds(-5) } -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'task fail\(9\)' })
Result 'sec24 A2: a failed action (task refused) is written as a warning' ($w24.Count -ge 1 -and $w24[0].LevelDisplayName -eq 'Warning') (($w24 | ForEach-Object { "$($_.LevelDisplayName): $($_.Message)" }) -join ' | ')
schtasks.exe /delete /f /tn 'SnapKit Health Check' 2>$null | Out-Null; Remove-Item $d24 -Recurse -Force -ErrorAction SilentlyContinue
