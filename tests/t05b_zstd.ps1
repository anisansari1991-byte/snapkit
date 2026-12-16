# ---------------------------------------------------------------- 0.5b feature 1: zstd compression (dot-sourced by run-tests.ps1)
Log "---- 0.5b: zstd compression ----"
function HdrVersion($file) { $hb = [byte[]]::new(16); $fs = [IO.File]::OpenRead($file); [void]$fs.Read($hb, 0, 16); $fs.Close(); return $hb[8] }
function TsvRow($label) { $r = Run $sk @('list','--tsv'); foreach ($l in ($r.out -split "`n")) { $c = $l -split "`t"; if ($c.Count -ge 9 -and $c[4] -eq $label) { return $c } }; return $null }
$r = Run $sk @('selftest')
Result 'selftest: zstd 1.5.7 round trip at 3 levels' ($r.out -match 'PASS\s+zstd 1\.5\.7 round trip')
Result 'selftest: LZNT1 still decodes + XXH64 vector' ($r.out -match 'PASS\s+LZNT1 still decodes' -and $r.out -match 'PASS\s+XXH64 test vector')
$r = Run $sk32 @('selftest'); Result 'selftest 32-bit: zstd round trip' ($r.code -eq 0 -and $r.out -match 'PASS\s+zstd 1\.5\.7')
$hZ = HashTree 'T:\'
$sizes = @{}
foreach ($lv in 'fast','balanced','max') {
    $t0 = Get-Date
    $r = Run $sk @('create','T:','--store','S:','--keep','0','--level',$lv,'--desc',"zstd-$lv")
    $row = TsvRow "zstd-$lv"
    $want = @{fast='zstd-1'; balanced='zstd-7'; max='zstd-12'}[$lv]
    $ok = $r.code -eq 0 -and $row -ne $null -and $row.Count -ge 12 -and $row[11] -eq $want -and (HdrVersion $row[8]) -eq 3
    if ($row) { $sizes[$lv] = [int64]$row[3] }
    Result "create --level $lv (zstd, image format v3)" $ok ("{0:N0}s  {1:N1} MB  {2}" -f ((Get-Date)-$t0).TotalSeconds, ($sizes[$lv]/1MB), $(if ($row) { $row[11] } else { '-' }))
    if ($row) { $r = Run $sk @('verify',$row[0]); Result "verify zstd $lv snapshot" ($r.code -eq 0) }
}
Result 'max is not bigger than fast' ($sizes['max'] -gt 0 -and $sizes['max'] -le $sizes['fast']) ("fast={0:N1} MB max={1:N1} MB" -f ($sizes['fast']/1MB), ($sizes['max']/1MB))
# restore the max snapshot after damaging T:
Remove-Item 'T:\files\rand\r2*.bin' -Force -ErrorAction SilentlyContinue; "zstd damage" | Set-Content 'T:\files\note.txt'
$row = TsvRow 'zstd-max'
$r = Run $sk @('restore',$row[0],'--target','auto','--yes'); Start-Sleep 3
$d = Compare-Object $hZ (HashTree 'T:\')
Result 'restore of a zstd (max) snapshot: files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
$r = Run $sk @('extract',$row[0],'files\rand\r7.bin',"$ex\zstd"); Result 'extract from a zstd snapshot: hash identical' ($r.code -eq 0 -and (SameFile "$ex\zstd\r7.bin" 'T:\files\rand\r7.bin'))
# old-format image (0.4 / 0.5a LZNT1 layout) is still read
$r = Run $sk @('create','T:','--store','S:','--keep','0','--legacy-lznt1','--desc','legacy-lznt1')
$row = TsvRow 'legacy-lznt1'
Result 'old LZNT1 image (v1) written by the test hook' ($r.code -eq 0 -and $row -ne $null -and (HdrVersion $row[8]) -eq 1 -and $row[11] -eq 'lznt1')
$r = Run $sk @('list'); Result 'list shows Type full* for the old image' ($r.out -match 'full\*\s+legacy-lznt1')
if ($row) {
    # sec fix 5: an old image has no seal - used only after the user confirms (--trust-unverified)
    $r = Run $sk @('verify',$row[0],'--trust-unverified'); Result 'verify old LZNT1 image' ($r.code -eq 0)
    "legacy damage" | Set-Content 'T:\files\note.txt'
    $r = Run $sk @('restore',$row[0],'--target','auto','--yes','--trust-unverified'); Start-Sleep 3
    $d = Compare-Object $hZ (HashTree 'T:\'); Result 'restore of an old LZNT1 image: files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
}
# level from settings
$r = Run $sk @('config','level','max'); Result 'config level max' ($r.code -eq 0)
$r = Run $sk @('config','level','huge'); Result 'config refuses a bad level' ($r.code -ne 0)
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','zstd-cfg')
$row = TsvRow 'zstd-cfg'; Result 'create uses the configured level (max = zstd 12)' ($r.code -eq 0 -and $row -and $row[11] -eq 'zstd-12')
Run $sk @('config','level','balanced') | Out-Null
$r = Run $sk @('info',$row[0]); Result 'info shows zstd compression' ($r.out -match 'zstd')
# encrypted + zstd (needs a password)
Run $sk @('password','set','--new','Zstd-Pass1') | Out-Null
$r = Run $sk @('create','T:','--store','S:','--keep','0','--encrypt','--desc','zstd-enc')
$row = TsvRow 'zstd-enc'
Result 'encrypted zstd snapshot (v3 + AES-256-GCM)' ($r.code -eq 0 -and $row -and $row[6] -eq '1' -and (HdrVersion $row[8]) -eq 3)
if ($row) { $r = Run $sk @('verify',$row[0],'--no-recovery','--password','Zstd-Pass1'); Result 'verify encrypted zstd snapshot with the password' ($r.code -eq 0) }
Run $sk @('password','clear','--password','Zstd-Pass1') | Out-Null
# 32-bit engine writes + reads zstd too
$r = Run $sk32 @('create','T:','--novss','--store','S:','--keep','0','--level','fast','--desc','zstd-x86')
$row = TsvRow 'zstd-x86'
Result 'snapkit32: zstd snapshot (no VSS)' ($r.code -eq 0 -and $row -and $row[11] -eq 'zstd-1')
if ($row) { $r = Run $sk32 @('verify',$row[0]); Result 'snapkit32: verify zstd snapshot' ($r.code -eq 0) }
# licence notice (BSD)
$r = Run $sk @('licenses'); Result 'licenses shows the zstd BSD licence' ($r.code -eq 0 -and $r.out -match 'BSD License' -and $r.out -match 'Meta Platforms')
$r = Run $sk @('about'); Result 'about names zstd + credit' ($r.out -match 'zstd 1\.5\.7' -and $r.out -match 'Developed by Anis Ansari')
Test-Path "$root\third_party\zstd\LICENSE" | ForEach-Object { Result 'zstd LICENSE kept in the source tree' $_ }
# cleanup
foreach ($lbl in 'zstd-fast','zstd-balanced','zstd-max','legacy-lznt1','zstd-cfg','zstd-enc','zstd-x86') { $r = Run $sk @('list'); $n = SnapNum $r.out $lbl; if ($n) { Run $sk @('delete',"$n") | Out-Null } }
