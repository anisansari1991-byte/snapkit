# feature timing (2026-12-17): every snapshot / restore prints "Time: took h:mm:ss, ..." and appends one line to timing.log
# (ProgramData\SnapKit + the store for restores); "snapkit timing-log" shows it; audit entry carries the numbers.
# The .ski format is unchanged (log only), so snapshots made before this change list + restore as before.
Log "---- feature timing"
$pat = 'Time: took \d+:\d\d:\d\d, read [\d.]+ GB, on disk [\d.]+ GB, [\d.]+ MB/s'
$r = Run $sk @('create','T:','--store','auto','--keep','5','--desc','timing test')
Result 'timing: create prints "Time: took h:mm:ss, read X GB, on disk Y GB, Z MB/s" + start / end' ($r.code -eq 0 -and $r.out -match $pat -and $r.out -match '\(start \d{4}-\d\d-\d\d \d\d:\d\d:\d\d, end ') (($r.out -split "`n") | Where-Object { $_ -match '^Time:' })
$l = Run $sk @('list','--store','auto')
Result 'timing: old + new snapshots still listed (test base + timing test)' ($l.code -eq 0 -and $l.out -match 'test base' -and $l.out -match 'timing test') ''
$r = Run $sk @('restore','1','--target','T:','--yes','--store','auto')
Result 'timing: restore of the older snapshot works and prints "Time: took ..., restored X GB, written Y GB, Z MB/s"' ($r.code -eq 0 -and $r.out -match 'Time: took \d+:\d\d:\d\d, restored [\d.]+ GB, written [\d.]+ GB, [\d.]+ MB/s') (($r.out -split "`n") | Where-Object { $_ -match '^Time:' })
$t = Run $sk @('timing-log','10','--store','auto')
Result 'timing: timing-log shows the snapshot line and the restore line' ($t.code -eq 0 -and $t.out -match '\| snapshot \| T: \| start ' -and $t.out -match '\| restore \(windows\) \| T: \|.*\| restored [\d.]+ GB \| written ') $t.out
$pd = Join-Path $env:ProgramData 'SnapKit\timing.log'
$sl = @(Get-ChildItem -Path 'S:\' -Recurse -Filter 'timing.log' -ErrorAction SilentlyContinue)
Result 'timing: plain log files exist (ProgramData\SnapKit\timing.log + timing.log in the store for restores)' ((Test-Path $pd) -and $sl.Count -ge 1) ("store logs: " + ($sl.FullName -join ', '))
$lr = Run $sk @('timing-log','last-restore','--store','auto')
Result 'timing: "Last restore: took ..." line (window app shows it in its log at start)' ($lr.code -eq 0 -and $lr.out -match '^Last restore: took \d+:\d\d:\d\d, [\d.]+ GB, [\d.]+ MB/s') $lr.out
$a = Run $sk @('audit','5')
Result 'timing: audit entries carry the numbers ([time: took ...])' ($a.out -match '\[time: took \d+:\d\d:\d\d') ''
$src = Get-Content (Join-Path $root 'src\gui.cpp') -Raw -Encoding UTF8
Result 'timing: GUI "Timing log" button text in English + Arabic' ($src -match '\{S_TIMING_LOG, L"Timing log", L"[^"]*\p{IsArabic}') ''
