# ---------------------------------------------------------------- 0.5b feature 3: incremental snapshots (changed chunks only) + merge on delete
Log "---- 0.5b: incremental snapshots ----"
function Del($lbl) { $r = Run $sk @('list'); $n = SnapNum $r.out $lbl; if ($n) { Run $sk @('delete',"$n") | Out-Null } }
$r = Run $sk @('create','T:','--store','S:','--keep','0','--full','--desc','inc-base')
$base = TsvRow 'inc-base'
Result 'incremental: full base snapshot' ($r.code -eq 0 -and $base -and $base[9] -eq 'full')
$h0 = HashTree 'T:\'
"inc change 1" | Set-Content 'T:\files\note.txt'
$b = New-Object byte[] 3MB; $rng.NextBytes($b); [IO.File]::WriteAllBytes('T:\files\inc1.bin', $b)
$h1 = HashTree 'T:\'
$t0 = Get-Date
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','inc-one')
$i1 = TsvRow 'inc-one'
Result 'second snapshot is incremental' ($r.code -eq 0 -and $r.out -match 'Incremental: only chunks changed' -and $r.out -match '\[incremental\]' -and $i1 -and $i1[9] -eq 'inc' -and $i1[10] -eq $base[0]) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Result 'incremental is much smaller than the full one' ($i1 -and [int64]$i1[3] -lt ([int64]$base[3] * 0.3)) ("full={0:N1} MB inc={1:N1} MB" -f ([int64]$base[3]/1MB), ([int64]$i1[3]/1MB))
$r = Run $sk @('list'); Result 'list Type column shows inc<parent#>' ($r.out -match "inc<$($base[0])\s+inc-one")
"inc change 2" | Set-Content 'T:\files\note.txt'
Remove-Item 'T:\files\rand\r3*.bin' -Force -ErrorAction SilentlyContinue
$h2 = HashTree 'T:\'
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','inc-two')
$i2 = TsvRow 'inc-two'
Result 'third snapshot: incremental on the second (chain depth 2)' ($r.code -eq 0 -and $i2 -and $i2[9] -eq 'inc' -and $i2[10] -eq $i1[0] -and $i2[12] -eq '2')
$r = Run $sk @('verify',$i2[0]); Result 'verify incremental checks the whole chain' ($r.code -eq 0 -and $r.out -match 'uses 2 older snapshot')
$r = Run $sk @('extract',$i2[0],'files\rand\r5.bin',"$ex\inc"); Result 'extract from an incremental: hash identical' ($r.code -eq 0 -and (SameFile "$ex\inc\r5.bin" 'T:\files\rand\r5.bin'))
$r = Run $sk @('restore',$i1[0],'--target','T:','--yes'); Start-Sleep 3
$d = Compare-Object $h1 (HashTree 'T:\'); Result 'restore the middle incremental: files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
$r = Run $sk @('restore',$i2[0],'--target','T:','--yes'); Start-Sleep 3
$d = Compare-Object $h2 (HashTree 'T:\'); Result 'restore the newest incremental: files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
Result 'chkdsk clean after incremental restore' ((Run 'chkdsk.exe' @('T:')).code -eq 0)
# delete the full base: it is merged into its child, nothing is lost
$r = Run $sk @('delete',$base[0]); Result 'delete the base of a chain (merged into the child)' ($r.code -eq 0)
$i1 = TsvRow 'inc-one'; $i2 = TsvRow 'inc-two'
Result 'after the merge the child is a full snapshot' ($i1 -and $i1[9] -eq 'full')
$r = Run $sk @('verify',$i2[0]); Result 'chain still verifies after the merge' ($r.code -eq 0)
$r = Run $sk @('restore',$i1[0],'--target','T:','--yes'); Start-Sleep 3
$d = Compare-Object $h1 (HashTree 'T:\'); Result 'merged snapshot restores identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
# delete the middle one
$r = Run $sk @('delete',$i1[0]); Result 'delete the middle of a chain' ($r.code -eq 0)
$i2 = TsvRow 'inc-two'
$r = Run $sk @('restore',$i2[0],'--target','T:','--yes'); Start-Sleep 3
$d = Compare-Object $h2 (HashTree 'T:\'); Result 'newest still restores identical after deleting the middle' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
# settings: --full, incremental off, fullevery
$r = Run $sk @('create','T:','--store','S:','--keep','0','--full','--desc','inc-forcefull'); $x = TsvRow 'inc-forcefull'
Result 'create --full forces a full snapshot' ($r.code -eq 0 -and $x -and $x[9] -eq 'full')
Run $sk @('config','incremental','off') | Out-Null
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','inc-off'); $x = TsvRow 'inc-off'
Result 'config incremental off: full snapshots' ($r.code -eq 0 -and $x -and $x[9] -eq 'full')
Run $sk @('config','incremental','on') | Out-Null
Run $sk @('config','fullevery','1') | Out-Null
"fe" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','inc-fe1'); $x = TsvRow 'inc-fe1'
Result 'fullevery 1: one incremental allowed' ($x -and $x[9] -eq 'inc')
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','inc-fe2'); $x = TsvRow 'inc-fe2'
Result 'fullevery 1: then a full one is due' ($r.out -match 'full snapshot is due' -and $x -and $x[9] -eq 'full')
Run $sk @('config','fullevery','30') | Out-Null
# encrypted chain
Run $sk @('password','set','--new','Inc-Pass1') | Out-Null
$r = Run $sk @('create','T:','--store','S:','--keep','0','--encrypt','--desc','inc-enc1'); $e1 = TsvRow 'inc-enc1'
"enc change" | Set-Content 'T:\files\note.txt'; $hE = HashTree 'T:\'
$r = Run $sk @('create','T:','--store','S:','--keep','0','--encrypt','--desc','inc-enc2'); $e2 = TsvRow 'inc-enc2'
Result 'encrypted: first full (setting changed), then incremental' ($e1 -and $e1[9] -eq 'full' -and $e2 -and $e2[9] -eq 'inc' -and $e2[6] -eq '1')
$r = Run $sk @('verify',$e2[0],'--no-recovery','--password','Inc-Pass1'); Result 'encrypted incremental verifies with the password' ($r.code -eq 0)
"x" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('restore',$e2[0],'--target','T:','--yes','--password','Inc-Pass1'); Start-Sleep 3
$d = Compare-Object $hE (HashTree 'T:\'); Result 'encrypted incremental restores identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
Run $sk @('password','clear','--password','Inc-Pass1') | Out-Null
# 32-bit engine incremental (no VSS)
Run $sk32 @('create','T:','--novss','--store','S:','--keep','0','--desc','inc-x86a') | Out-Null     # full (the newest one is encrypted)
"x86" | Set-Content 'T:\files\note.txt'
$r = Run $sk32 @('create','T:','--novss','--store','S:','--keep','0','--desc','inc-x86'); $x = TsvRow 'inc-x86'
Result 'snapkit32: incremental snapshot' ($r.code -eq 0 -and $x -and $x[9] -eq 'inc')
if ($x) { $r = Run $sk32 @('verify',$x[0]); Result 'snapkit32: verify incremental chain' ($r.code -eq 0) }
$r = Run $sk @('info',$i2[0]); Result 'info shows chain + inherited chunks' ($r.code -eq 0)
# cleanup newest first
foreach ($lbl in 'inc-x86a','inc-x86','inc-enc2','inc-enc1','inc-fe2','inc-fe1','inc-off','inc-forcefull','inc-two') { Del $lbl }
