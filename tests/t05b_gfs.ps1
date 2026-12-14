# ---------------------------------------------------------------- 0.5b feature 4: smart retention (GFS 7 daily / 4 weekly / 12 monthly) + prune
Log "---- 0.5b: GFS retention ----"
$gst = 'S:\gfstest'; New-Item -ItemType Directory -Force $gst | Out-Null
function GfsLabels() { $r = Run $sk @('list','--store',$gst,'--tsv'); @(($r.out -split "`n") | ForEach-Object { ($_ -split "`t") } | Where-Object { $_ -match '^gfs-\d' } | Sort-Object) }
$r = Run $sk @('selftest'); Result 'selftest: GFS selection unit test' ($r.out -match 'PASS\s+GFS retention selection')
$r = Run $sk @('retention'); Result 'retention default = gfs 7,4,12' ($r.code -eq 0 -and $r.out -match 'retention = gfs' -and $r.out -match '7,4,12')
$r = Run $sk @('retention','gfs','3','2','2'); Result 'retention gfs 3 2 2' ($r.code -eq 0)
$dates = '2026-09-01','2026-09-15','2026-10-01','2026-10-20','2026-11-02','2026-11-09','2026-11-16','2026-11-20','2026-11-21','2026-11-22'
$i = 0
foreach ($dd in $dates) {
    $env:SK_TEST_NOW = "$dd 12:00"
    "gfs $dd" | Set-Content 'T:\files\note.txt'
    $r = Run $sk @('create','T:','--store',$gst,'--desc',"gfs-$dd",'--scheduled')     # no --keep: the retention setting decides (daily = scheduled)
    if ($r.code -ne 0) { $i = -100 }
    if ($dd -eq '2026-09-01') { $rl = Run $sk @('list','--store',$gst); $n = SnapNum $rl.out 'gfs-2026-09-01'; Run $sk @('lock',"$n",'--store',$gst) | Out-Null }
    $i++
}
Remove-Item Env:SK_TEST_NOW
Result 'GFS: 10 dated snapshots created (SK_TEST_NOW)' ($i -eq 10)
$want = 'gfs-2026-09-01','gfs-2026-10-20','gfs-2026-11-09','gfs-2026-11-20','gfs-2026-11-21','gfs-2026-11-22'
$got = GfsLabels
Result 'GFS keeps 3 daily + 2 weekly + 2 monthly + the locked one' (($got -join ',') -eq ($want -join ',')) ($got -join ',')
$r = Run $sk @('list','--store',$gst,'--tsv'); $rows = @(($r.out -split "`n") | Where-Object { $_ -match "`tgfs-" })
$okAll = $true; foreach ($row in $rows) { $c = $row -split "`t"; if ((Run $sk @('verify',$c[0],'--store',$gst)).code -ne 0) { $okAll = $false } }
Result 'every snapshot left after GFS pruning verifies (merges kept chains whole)' ($okAll -and $rows.Count -eq 6)
# prune --dry-run with a tighter policy, then for real
Run $sk @('retention','gfs','1','1','1') | Out-Null
$before = (GfsLabels).Count
$r = Run $sk @('prune','--store',$gst,'--dry-run'); Result 'prune --dry-run lists, removes nothing' ($r.code -eq 0 -and $r.out -match 'would remove' -and (GfsLabels).Count -eq $before)
$r = Run $sk @('prune','--store',$gst); $got = GfsLabels
Result 'prune applies gfs 1,1,1 (newest + locked stay)' ($r.code -eq 0 -and ($got -join ',') -eq 'gfs-2026-09-01,gfs-2026-11-22') ($got -join ',')
# keep-N policy
Run $sk @('retention','keep','1') | Out-Null
$r = Run $sk @('retention'); Result 'retention keep 1' ($r.out -match 'retention = keep' -and $r.out -match 'keep = 1')
"keep1" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('create','T:','--store',$gst,'--desc','gfs-9-keep'); $got = GfsLabels
$r2 = Run $sk @('list','--store',$gst)
Result 'retention keep 1: older unlocked snapshot removed, locked kept' ($r.code -eq 0 -and $r2.out -match 'gfs-9-keep' -and $r2.out -notmatch 'gfs-2026-11-22' -and $r2.out -match 'gfs-2026-09-01')
$r = Run $sk @('retention','sometimes'); Result 'retention refuses a bad mode' ($r.code -ne 0)
Run $sk @('retention','gfs') | Out-Null
$r = Run $sk @('retention'); Result 'retention gfs (defaults back to 7,4,12)' ($r.out -match '7,4,12')
# cleanup
$r = Run $sk @('list','--store',$gst); $n = SnapNum $r.out 'gfs-2026-09-01'; if ($n) { Run $sk @('unlock',"$n",'--store',$gst) | Out-Null }
for ($k = 0; $k -lt 5; $k++) { $r = Run $sk @('list','--store',$gst); $n = SnapNum $r.out 'gfs-'; if ($n) { Run $sk @('delete',"$n",'--store',$gst) | Out-Null } }
Remove-Item $gst -Recurse -Force -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- 0.5b follow-up: manual / pre-install snapshots skip the one-per-day rule for 7 days
Log "---- 0.5b: GFS exemption for manual + pre-install snapshots ----"
$r = Run $sk @('selftest'); Result 'selftest: GFS exemption unit test' ($r.out -match 'PASS\s+GFS exemption')
$gx = 'S:\gfsexempt'; New-Item -ItemType Directory -Force $gx | Out-Null
function GxLabels() { $r = Run $sk @('list','--store',$gx,'--tsv'); @(($r.out -split "`n") | ForEach-Object { ($_ -split "`t")[4] } | Where-Object { $_ -match '^gx-' } | Sort-Object) }
$okc = $true
$steps = @(@('2026-11-10 09:00','gx-manual',@()), @('2026-11-10 10:00','gx-preinst',@('--tag','pre-install')), @('2026-11-10 20:00','gx-daily',@('--scheduled')))
foreach ($s in $steps) {
    $env:SK_TEST_NOW = $s[0]; "gx $($s[1])" | Set-Content 'T:\files\note.txt'
    $r = Run $sk (@('create','T:','--store',$gx,'--desc',$s[1]) + $s[2]); if ($r.code -ne 0) { $okc = $false }
}
$got = GxLabels
Result 'GFS exempt: manual + pre-install + later scheduled on the same day are all kept' ($okc -and ($got -join ',') -eq 'gx-daily,gx-manual,gx-preinst') ($got -join ',')
$r = Run $sk @('list','--store',$gx,'--tsv'); $rows = @(($r.out -split "`n") | Where-Object { $_ -match "`tgx-" })
$orig = @{}; foreach ($row in $rows) { $c = $row -split "`t"; $orig[$c[4]] = $c[13].Trim() }
Result 'list --tsv shows the origin (manual / pre-install / scheduled)' ($orig['gx-manual'] -eq 'manual' -and $orig['gx-preinst'] -eq 'pre-install' -and $orig['gx-daily'] -eq 'scheduled') (($orig.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' ')
$n = SnapNum (Run $sk @('list','--store',$gx)).out 'gx-preinst'; $r = Run $sk @('info',"$n",'--store',$gx)
Result 'info shows ORIGIN=pre-install' ($r.out -match 'ORIGIN=pre-install')
# 6 days later: still inside the 7-day window -> nothing removed
$env:SK_TEST_NOW = '2026-11-16 20:00'; "gx d6" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('create','T:','--store',$gx,'--desc','gx-d6','--scheduled'); $got = GxLabels
Result 'GFS exempt: 6 days later the manual + pre-install snapshots are still kept' ($r.code -eq 0 -and ($got -join ',') -eq 'gx-d6,gx-daily,gx-manual,gx-preinst') ($got -join ',')
# 8 days later: older than 7 days -> normal GFS (newest per day) removes them, the scheduled one of that day stays
$env:SK_TEST_NOW = '2026-11-18 20:00'; "gx d8" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('create','T:','--store',$gx,'--desc','gx-d8','--scheduled'); $got = GxLabels
Result 'GFS exempt: older than 7 days the manual + pre-install snapshots are pruned normally' ($r.code -eq 0 -and ($got -join ',') -eq 'gx-d6,gx-d8,gx-daily') ($got -join ',')
# a locked manual snapshot stays forever (as before)
$env:SK_TEST_NOW = '2026-11-19 08:00'; "gx lk" | Set-Content 'T:\files\note.txt'
Run $sk @('create','T:','--store',$gx,'--desc','gx-lockman') | Out-Null
$n = SnapNum (Run $sk @('list','--store',$gx)).out 'gx-lockman'; Run $sk @('lock',"$n",'--store',$gx) | Out-Null
$env:SK_TEST_NOW = '2026-12-05 20:00'; "gx d25" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('create','T:','--store',$gx,'--desc','gx-d25','--scheduled'); $got = GxLabels
Result 'GFS exempt: a locked manual snapshot is still kept after 16 days' ($r.code -eq 0 -and $got -contains 'gx-lockman') ($got -join ',')
$okv = $true; $r = Run $sk @('list','--store',$gx,'--tsv'); foreach ($row in @(($r.out -split "`n") | Where-Object { $_ -match "`tgx-" })) { $c = $row -split "`t"; if ((Run $sk @('verify',$c[0],'--store',$gx)).code -ne 0) { $okv = $false } }
Result 'GFS exempt: every snapshot left verifies' $okv
Remove-Item Env:SK_TEST_NOW
$n = SnapNum (Run $sk @('list','--store',$gx)).out 'gx-lockman'; if ($n) { Run $sk @('unlock',"$n",'--store',$gx) | Out-Null }
for ($k = 0; $k -lt 6; $k++) { $r = Run $sk @('list','--store',$gx); $n = SnapNum $r.out 'gx-'; if ($n) { Run $sk @('delete',"$n",'--store',$gx) | Out-Null } }
Remove-Item $gx -Recurse -Force -ErrorAction SilentlyContinue
