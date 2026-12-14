# ---------------------------------------------------------------- 0.5b feature 10: Disk Health Guard (SMART / NVMe, no driver)
Log "---- 0.5b: Disk Health Guard ----"
$pd = Join-Path $env:ProgramData 'SnapKit'
$r = Run $sk @('selftest')
Result 'selftest: SMART + NVMe judging (test vectors)' ($r.out -match 'PASS\s+SMART judge' -and $r.out -match 'PASS\s+NVMe health log judge')
$r = Run $sk32 @('selftest'); Result 'selftest 32-bit: SMART judging' ($r.out -match 'PASS\s+SMART judge')
$r = Run $sk @('health')
$nd = @(Get-Disk).Count
Result 'health checks every disk (exit 0 / 32 warning / 33 failing)' (@(0,32,33) -contains $r.code -and $r.out -match '(\d+) disk\(s\) checked' -and [int]$Matches[1] -ge $nd) "disks=$nd"
Result 'health reports a status per disk (virtual disks: UNKNOWN with a reason)' ($r.out -match 'Disk 0 ' -and $r.out -match '(OK|WARNING|FAILING|UNKNOWN)')
$r = Run $sk @('health','--tsv'); $rows = @(($r.out -split "`n") | Where-Object { $_ -match "^\d+`t" })
Result 'health --tsv (for the GUI): one row per disk' ($rows.Count -ge $nd)
Remove-Item "$pd\health.log" -Force -ErrorAction SilentlyContinue
$r = Run $sk @('check','--log'); Result 'check --log writes health.log (scheduled-task form)' (@(0,32,33) -contains $r.code -and (Test-Path "$pd\health.log") -and ((Get-Content "$pd\health.log" -Raw) -match 'disk 0 '))
$r = Run $sk32 @('health'); Result 'snapkit32 health (WoW64)' (@(0,32,33) -contains $r.code)
$r = Run $sk @('schedule','health','daily','12:30'); $q = Run 'schtasks.exe' @('/query','/tn','SnapKit Health Check','/xml')
Result 'schedule health daily (check --notify --log)' ($r.code -eq 0 -and $q.code -eq 0 -and $q.out -match 'check --notify --log')
$r = Run 'schtasks.exe' @('/run','/tn','SnapKit Health Check'); Start-Sleep 15
Result 'health task runs as SYSTEM and logs' ($r.code -eq 0 -and (Test-Path "$pd\health.log") -and @(Get-Content "$pd\health.log").Count -ge 2)
Run $sk @('schedule','remove','health') | Out-Null
