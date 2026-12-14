# ---------------------------------------------------------------- 0.5b feature 11b: setup + scripts (runs after the setup test, section 7)
Log "---- 0.5b: setup + scripts ----"
$ip = "$env:ProgramFiles\SnapKit"; $ie = "$ip\snapkit64.exe"
$reV = ReattachVhd "$vdir\data2.vhdx" 'V'     # second data disk for the cross-store step (detached after the 0.5b feature tests)
$arp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit' -ErrorAction SilentlyContinue
Result 'Apps list version 0.5b' ($arp -and $arp.DisplayVersion -eq '0.5b')
$r = Run $ie @('about'); Result 'installed engine is 0.5b with zstd' ($r.out -match '0\.5b' -and $r.out -match 'zstd')
$r = Run $ie @('list','--tsv'); $first = ($r.out -split "`n") | Where-Object { $_ -match 'First snapshot' } | Select-Object -First 1
Result 'first snapshot after install: full, zstd' ($first -and ($first -split "`t")[9] -eq 'full' -and ($first -split "`t")[11] -match '^zstd-')
$q1 = Run 'schtasks.exe' @('/query','/tn','SnapKit Weekly Verify','/xml'); $q2 = Run 'schtasks.exe' @('/query','/tn','SnapKit Health Check','/xml')
Result 'setup registered the weekly verify task' ($q1.code -eq 0 -and $q1.out -match 'verify-all --log' -and $q1.out -match '<Sunday')
Result 'setup registered the daily disk health task' ($q2.code -eq 0 -and $q2.out -match 'check --notify --log')
$r = Run 'cmd.exe' @('/c', "$ip\schedule-daily.cmd", '14:00'); $q = Run 'schtasks.exe' @('/query','/tn','SnapKit Daily Snapshot','/xml')
Result 'schedule-daily.cmd: low-priority daily snapshot of the setup drives' ($r.code -eq 0 -and $q.code -eq 0 -and $q.out -match 'create auto --background' -and $q.out -match '<DisallowStartIfOnBatteries>true')
$r = Run 'cmd.exe' @('/c', "$ip\schedule-daily.cmd", 'off'); $q = Run 'schtasks.exe' @('/query','/tn','SnapKit Daily Snapshot')
Result 'schedule-daily.cmd off removes it' ($q.code -ne 0)
$sn = Get-Content "$ip\snapshot-now.cmd" -Raw; Result 'snapshot-now.cmd uses the retention setting (no fixed --keep 5)' ($sn -notmatch '--keep 5')
# cross-store as install.cmd does it on a 2-disk PC: "store-plan <drives> --init --apply"
Remove-Item 'T:\snapkit','V:\snapkit' -Recurse -Force -ErrorAction SilentlyContinue
$r = Run $ie @('store-plan','T:,V:','--init','--apply')
Result 'install cross-store step: a store on each disk + each drive mapped to the OTHER disk' ($r.code -eq 0 -and (Test-Path 'T:\snapkit\snapkit.store') -and (Test-Path 'V:\snapkit\snapkit.store') -and ([regex]::Matches($r.out, '\(cross\)')).Count -eq 2)
$m = Run $ie @('store-map'); Result 'store map after the cross-store step' ($m.out -match 'T: ->' -and $m.out -match 'V: ->')
$ic = Get-Content "$root\scripts\install.cmd" -Raw
Result 'install.cmd: cross mode, weekly verify + health tasks, version 0.5b' ($ic -match 'store-plan %PROTECT% --init --apply' -and $ic -match 'schedule verify weekly' -and $ic -match 'schedule health daily' -and $ic -match '"0\.5b"')
Run $ie @('store-map','T:','auto') | Out-Null; Run $ie @('store-map','V:','auto') | Out-Null
Remove-Item 'T:\snapkit','V:\snapkit' -Recurse -Force -ErrorAction SilentlyContinue
DiskPart @("select vdisk file=`"$vdir\data2.vhdx`"", "detach vdisk") | Out-Null
