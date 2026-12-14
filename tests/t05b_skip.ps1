# ---------------------------------------------------------------- 0.5b follow-up 2: skip the scheduled daily snapshot when nothing changed
Log "---- 0.5b: skip unchanged daily snapshot ----"
$sks = 'S:\skiptest'; New-Item -ItemType Directory -Force $sks | Out-Null
$pd = Join-Path $env:ProgramData 'SnapKit'
function SkCount() { $r = Run $sk @('list','--store',$sks,'--tsv'); @(($r.out -split "`n") | Where-Object { $_ -match "`tsk-" }).Count }
$r = Run $sk @('config','skipunchanged'); Result 'config skipunchanged defaults to on' ($r.code -eq 0 -and $r.out.Trim() -eq 'on')
Remove-Item "$pd\snapshot.log" -Force -ErrorAction SilentlyContinue
Run $sk @('retention','keep','0') | Out-Null      # keep every snapshot in this test (GFS would thin same-day scheduled ones)
# baseline: the first scheduled snapshot is always taken (and turns the change journal on when the drive has none)
"skip base" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('create','T:','--store',$sks,'--scheduled','--skip-if-unchanged','--desc','sk-base')
Result 'skip: first scheduled snapshot is taken' ($r.code -eq 0 -and (SkCount) -eq 1) $r.out.Substring([Math]::Max(0, $r.out.Length - 300))
$j = Run 'fsutil.exe' @('usn','queryjournal','T:'); Result 'skip: T: has an NTFS change journal' ($j.code -eq 0)
# nothing changed -> no snapshot, exit 0, logged
$r = Run $sk @('create','T:','--store',$sks,'--scheduled','--skip-if-unchanged','--desc','sk-same')
Result 'skip: unchanged drive -> "no changes, skipped", exit 0, no new snapshot' ($r.code -eq 0 -and $r.out -match 'no changes, skipped' -and (SkCount) -eq 1) $r.out.Substring([Math]::Max(0, $r.out.Length - 400))
Result 'skip: snapshot.log records "no changes, skipped"' ((Test-Path "$pd\snapshot.log") -and ((Get-Content "$pd\snapshot.log" -Raw) -match 'T:\s+no changes, skipped'))
# a change only inside an excluded folder does not count
Run $sk @('exclude','add','T:\files\skcache') | Out-Null
New-Item -ItemType Directory -Force 'T:\files\skcache' | Out-Null; 'junk' * 1000 | Set-Content 'T:\files\skcache\x.tmp'
$r = Run $sk @('create','T:','--store',$sks,'--scheduled','--skip-if-unchanged','--desc','sk-excl')
Result 'skip: a change only in an excluded folder is ignored (skipped)' ($r.code -eq 0 -and $r.out -match 'no changes, skipped' -and (SkCount) -eq 1) $r.out.Substring([Math]::Max(0, $r.out.Length - 400))
# manual and pre-install snapshots are never skipped
$r = Run $sk @('create','T:','--store',$sks,'--skip-if-unchanged','--desc','sk-manual')
Result 'skip: a manual snapshot is never skipped' ($r.code -eq 0 -and $r.out -notmatch 'no changes, skipped' -and (SkCount) -eq 2)
$r = Run $sk @('create','T:','--store',$sks,'--tag','pre-install','--skip-if-unchanged','--desc','sk-preinst')
Result 'skip: a pre-install snapshot is never skipped' ($r.code -eq 0 -and $r.out -notmatch 'no changes, skipped' -and (SkCount) -eq 3)
# setting off -> the scheduled snapshot is taken even with the flag
Run $sk @('config','skipunchanged','off') | Out-Null
$r = Run $sk @('create','T:','--store',$sks,'--scheduled','--skip-if-unchanged','--desc','sk-off')
Result 'skip: config skipunchanged off -> scheduled snapshot taken' ($r.code -eq 0 -and $r.out -notmatch 'no changes, skipped' -and (SkCount) -eq 4)
Run $sk @('config','skipunchanged','on') | Out-Null
$r = Run $sk @('create','T:','--store',$sks,'--scheduled','--skip-if-unchanged','--desc','sk-same2')
Result 'skip: back on -> unchanged again, skipped' ($r.code -eq 0 -and $r.out -match 'no changes, skipped' -and (SkCount) -eq 4) $r.out.Substring([Math]::Max(0, $r.out.Length - 400))
# a real change -> snapshot taken, the changed file is named
"skip changed $(Get-Random)" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('create','T:','--store',$sks,'--scheduled','--skip-if-unchanged','--desc','sk-changed')
Result 'skip: a changed file -> scheduled snapshot taken (change named)' ($r.code -eq 0 -and $r.out -match 'changed: .*note\.txt' -and (SkCount) -eq 5) $r.out.Substring([Math]::Max(0, $r.out.Length - 400))
# without a change journal (SK_NO_USN test hook) the check cannot prove "unchanged": the snapshot is taken, never wrongly skipped
# (a chunk-fingerprint compare still drops it when every chunk is identical; NTFS itself rewrites a few log chunks, so this is rare)
$env:SK_NO_USN = '1'; $c0 = SkCount
$r = Run $sk @('create','T:','--store',$sks,'--scheduled','--skip-if-unchanged','--desc','sk-nojournal')
Remove-Item Env:SK_NO_USN
Result 'skip: without a journal proof the scheduled snapshot is taken (never wrongly skipped)' ($r.code -eq 0 -and $r.out -match 'no change journal' -and ((SkCount) -eq $c0 + 1 -or $r.out -match 'no changes, skipped \(all'))
# the daily task uses the flag
$r = Run $sk @('schedule','snapshot','daily','20:00'); $q = Run 'schtasks.exe' @('/query','/tn','SnapKit Daily Snapshot','/xml')
Result 'daily task runs create auto --scheduled --skip-if-unchanged' ($r.code -eq 0 -and $q.out -match 'create auto' -and $q.out -match '--skip-if-unchanged' -and $q.out -match '--scheduled')
Run $sk @('schedule','remove','snapshot') | Out-Null
# every snapshot left verifies
$okv = $true; $r = Run $sk @('list','--store',$sks,'--tsv'); foreach ($row in @(($r.out -split "`n") | Where-Object { $_ -match "`tsk-" })) { $c = $row -split "`t"; if ((Run $sk @('verify',$c[0],'--store',$sks)).code -ne 0) { $okv = $false } }
Result 'skip: every snapshot kept verifies' $okv
# cleanup
Run $sk @('retention','gfs') | Out-Null
Run $sk @('exclude','remove','T:\files\skcache') | Out-Null
Remove-Item 'T:\files\skcache' -Recurse -Force -ErrorAction SilentlyContinue
for ($k = 0; $k -lt 8; $k++) { $r = Run $sk @('list','--store',$sks); $n = SnapNum $r.out 'sk-'; if ($n) { Run $sk @('delete',"$n",'--store',$sks) | Out-Null } }
Remove-Item $sks -Recurse -Force -ErrorAction SilentlyContinue
