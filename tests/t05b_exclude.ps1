# ---------------------------------------------------------------- 0.5b feature 2: exclude list (Skip + Keep)
Log "---- 0.5b: exclude list ----"
$r = Run $sk @('exclude','list')
Result 'exclude: default list (pagefile, hiberfil, Temp, browser cache)' ($r.code -eq 0 -and $r.out -match 'pagefile\.sys' -and $r.out -match 'hiberfil\.sys' -and $r.out -match 'SoftwareDistribution' -and $r.out -match 'Chrome' -and $r.out -match 'default list')
$r = Run $sk @('selftest'); Result 'selftest: exclude glob + rule parser' ($r.out -match 'PASS\s+exclude glob' -and $r.out -match 'PASS\s+exclude rule parse')
# Skip: a folder of random data is not saved
New-Item -ItemType Directory -Force 'T:\skipme','T:\keepme' | Out-Null
$rngX = [System.Random]::new(7)
for ($i=0; $i -lt 6; $i++) { $b = New-Object byte[] 8MB; $rngX.NextBytes($b); [IO.File]::WriteAllBytes("T:\skipme\big$i.bin", $b) }
"keep v1" | Set-Content 'T:\keepme\doc.txt'
$r = Run $sk @('exclude','add','T:\skipme'); Result 'exclude add T:\skipme (skip)' ($r.code -eq 0)
$r = Run $sk @('exclude','list'); Result 'exclude list shows the new rule' ($r.out -match 'skip\s+T:\\skipme')
Result 'exclude.txt copied into the store (WinPE)' (Test-Path 'S:\snapkit\exclude.txt')
$hX = HashTree 'T:\'
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','excl-on')
Result 'create with the exclude list (skipped data reported)' ($r.code -eq 0 -and $r.out -match 'Exclude list: \d+ file\(s\)')
$on = TsvRow 'excl-on'
$r = Run $sk @('create','T:','--store','S:','--keep','0','--no-exclude','--desc','excl-off')
$off = TsvRow 'excl-off'
Result 'skipped folder makes the snapshot smaller (--no-exclude for comparison)' ($on -and $off -and ([int64]$off[3] - [int64]$on[3]) -gt 30MB) ("on={0:N1} MB off={1:N1} MB" -f ([int64]$on[3]/1MB), ([int64]$off[3]/1MB))
if ($on) { $r = Run $sk @('verify',$on[0]); Result 'verify snapshot with skipped chunks' ($r.code -eq 0) }
# Keep: change the kept file after the snapshot, then restore
"keep v2 (newer than the snapshot)" | Set-Content 'T:\keepme\doc.txt'
"brand new" | Set-Content 'T:\keepme\new.txt'
"rolled back?" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('exclude','add','T:\keepme','--keep'); Result 'exclude add T:\keepme --keep' ($r.code -eq 0 -and $r.out -match 'keep ')
$r = Run $sk @('restore',$on[0],'--target','T:','--yes'); Start-Sleep 3
Result 'restore with a Keep rule' ($r.code -eq 0 -and $r.out -match 'Keep list: \d+ file\(s\)')
Result 'Keep: kept file is the NEWER version' ((Get-Content 'T:\keepme\doc.txt' -Raw) -match 'keep v2')
Result 'Keep: file created after the snapshot is still there' (Test-Path 'T:\keepme\new.txt')
$notKeep = { param($l) $l -notmatch '^(skipme|keepme)\\' }
$a = $hX | Where-Object { & $notKeep $_ }; $b = HashTree 'T:\' | Where-Object { & $notKeep $_ }
$d = Compare-Object $a $b
Result 'everything else rolled back exactly' ($d.Count -eq 0) "diff=$($d.Count)"
$sk0 = (Get-FileHash 'T:\skipme\big0.bin' -Algorithm SHA1 -ErrorAction SilentlyContinue).Hash
$skO = ($hX | Where-Object { $_ -match '^skipme\\big0\.bin\|' }) -replace '^.*\|',''
Result 'Skip: skipped file exists but its data was not saved' ((Test-Path 'T:\skipme\big0.bin') -and $sk0 -ne $skO)
Result 'chkdsk T: clean after a Keep restore' ((Run 'chkdsk.exe' @('T:')).code -eq 0)
# --no-keep rolls the kept folder back too
"keep v3" | Set-Content 'T:\keepme\doc.txt'
$r = Run $sk @('restore',$off[0],'--target','T:','--yes','--no-keep'); Start-Sleep 3
Result 'restore --no-keep: kept folder rolled back as well' ($r.code -eq 0 -and (Get-Content 'T:\keepme\doc.txt' -Raw) -match 'keep v1' -and -not (Test-Path 'T:\keepme\new.txt'))
Result 'restore of the --no-exclude snapshot: skipped data back' ((Get-FileHash 'T:\skipme\big0.bin' -Algorithm SHA1).Hash -eq $skO)
# remove / clear / defaults
$r = Run $sk @('exclude','remove','T:\keepme'); Result 'exclude remove' ($r.code -eq 0)
$r = Run $sk @('exclude','remove','T:\nothere'); Result 'exclude remove of an unknown rule refused' ($r.code -ne 0)
$r = Run $sk @('exclude','clear'); $r2 = Run $sk @('exclude','list'); Result 'exclude clear' ($r.code -eq 0 -and $r2.out -notmatch 'pagefile')
$r = Run $sk @('exclude','defaults'); $r2 = Run $sk @('exclude','list'); Result 'exclude defaults restores the default list' ($r.code -eq 0 -and $r2.out -match 'pagefile\.sys' -and $r2.out -notmatch 'skipme')
foreach ($lbl in 'excl-on','excl-off') { $r = Run $sk @('list'); $n = SnapNum $r.out $lbl; if ($n) { Run $sk @('delete',"$n") | Out-Null } }
Remove-Item 'T:\skipme','T:\keepme' -Recurse -Force -ErrorAction SilentlyContinue
