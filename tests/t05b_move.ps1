# ---------------------------------------------------------------- 0.5b feature 8: store move (copy + verify + switch) and low-space alert
Log "---- 0.5b: store move + low-space alert ----"
$pd = Join-Path $env:ProgramData 'SnapKit'
$okM = NewVhd "$vdir\move.vhdx" 3072 'MOVESRC' 'M'
$okN = NewVhd "$vdir\tiny.vhdx" 400 'TINY' 'N'
$r = Run $sk @('store-init','M:'); $r2 = Run $sk @('store-init','N:')
Result 'two extra store disks ready (M: 3 GB, N: 400 MB)' ($okM -and $okN -and $r.code -eq 0 -and $r2.code -eq 0)
$r = Run $sk @('create','V:','--store','M:','--keep','0','--desc','mv-1'); $r2 = Run $sk @('create','V:','--store','M:','--keep','0','--desc','mv-2')
$rl = Run $sk @('list'); $n1 = SnapNum $rl.out 'mv-1'; Run $sk @('lock',"$n1") | Out-Null
Run $sk @('store-map','V:','M:') | Out-Null
$hV = HashTree 'V:\'
$r = Run $sk @('store-move','M:','K:'); Result 'store-move refuses a FAT32 target' ($r.code -ne 0 -and $r.out -match 'NTFS')
$r = Run $sk @('store-move','M:',"$($env:SystemDrive)\skmove"); Result 'store-move refuses the Windows drive' ($r.code -ne 0 -and $r.out -match 'Windows drive')
$r = Run $sk @('store-move','M:','M:'); Result 'store-move refuses the same store' ($r.code -ne 0)
$t0 = Get-Date
$r = Run $sk @('store-move','M:','E:\moved')
Result 'store-move M: -> E:\moved (copy + verify each snapshot)' ($r.code -eq 0 -and ([regex]::Matches($r.out, 'verified')).Count -ge 2 -and $r.out -match 'Done: 2 snapshot\(s\) moved and verified') ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Result 'old store emptied and unmarked' (-not (Test-Path 'M:\snapkit\snapkit.store') -and (Get-ChildItem 'M:\snapkit\*.ski' -ErrorAction SilentlyContinue).Count -eq 0)
Result 'new store has both snapshots + marker' ((Test-Path 'E:\moved\snapkit.store') -and (Get-ChildItem 'E:\moved\V_*.ski').Count -eq 2)
$r = Run $sk @('store-map'); Result 'per-drive map follows the move' ($r.out -match 'V: ->' -and $r.out -match 'moved')
$r = Run $sk @('list'); $n1 = SnapNum $r.out 'mv-1'; $n2 = SnapNum $r.out 'mv-2'
Result 'lock survives the move' ($r.out -match 'mv-1.*\[LOCKED\]')
$r = Run $sk @('verify',"$n2"); Result 'moved snapshot verifies' ($r.code -eq 0)
Get-ChildItem 'V:\f' | Select-Object -First 20 | Remove-Item -Force
$r = Run $sk @('restore',"$n2",'--target','V:','--yes'); Start-Sleep 3
$d = Compare-Object $hV (HashTree 'V:\'); Result 'restore from the moved store: files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"
$r = Run $sk @('create','V:','--keep','0','--desc','mv-3'); Result 'next snapshot of V: goes to the new store' ($r.code -eq 0 -and (Get-ChildItem 'E:\moved\V_*.ski').Count -eq 3)
# --keep-old and too-small target
$r = Run $sk @('store-move','E:\moved','M:','--keep-old'); Result 'store-move --keep-old keeps the old copies' ($r.code -eq 0 -and (Get-ChildItem 'E:\moved\V_*.ski').Count -eq 3 -and (Get-ChildItem 'M:\snapkit\V_*.ski').Count -eq 3)
$fake = 'M:\snapkit\V_29990101_000000.ski'; Copy-Item (Get-ChildItem 'M:\snapkit\V_*.ski' | Select-Object -Last 1).FullName $fake; (Get-Item $fake).Attributes = 'Normal'
$fs = [IO.File]::Open($fake, 'Open', 'ReadWrite'); $fs.SetLength(700MB); $fs.Close()
$r = Run $sk @('store-move','M:','N:'); Result 'store-move refuses a target that is too small (old store unchanged)' ($r.code -eq 27 -and (Get-ChildItem 'M:\snapkit\V_*.ski').Count -eq 4)
Remove-Item $fake -Force
# low-space alert
Remove-Item "$pd\alerts.log" -Force -ErrorAction SilentlyContinue
$r = Run $sk @('space','--store','N:'); Result 'space: the 400 MB store is reported LOW (exit 31)' ($r.code -eq 31 -and $r.out -match 'LOW')
$r = Run $sk @('space','--store','E:'); Result 'space: the 10 GB store is OK' ($r.code -eq 0 -and $r.out -match 'OK')
Result 'low-space alert logged with advice (move / delete / max compression)' ((Test-Path "$pd\alerts.log") -and ((Get-Content "$pd\alerts.log" -Raw) -match 'Low space on the snapshot store' -and (Get-Content "$pd\alerts.log" -Raw) -match 'store-move'))
Remove-Item "$pd\alerts.log" -Force -ErrorAction SilentlyContinue
$r = Run $sk @('create','V:','--store','N:','--keep','0','--desc','mv-tiny')
Result 'snapshot into a nearly full store warns after it is written' ($r.code -eq 0 -and $r.out -match 'ALERT: Low space' -and (Test-Path "$pd\alerts.log"))
$r = Run $sk @('space','--store','N:','--tsv'); Result 'space --tsv (for the GUI)' (($r.out -split "`t").Count -ge 7 -and $r.out -match 'LOW')
# cleanup
Run $sk @('store-map','V:','auto') | Out-Null
$rl = Run $sk @('list'); $n1 = SnapNum $rl.out 'mv-1'; if ($n1) { Run $sk @('unlock',"$n1") | Out-Null }
for ($k = 0; $k -lt 10; $k++) { $rl = Run $sk @('list'); $n = SnapNum $rl.out 'mv-'; if ($n) { Run $sk @('unlock',"$n") | Out-Null; Run $sk @('delete',"$n") | Out-Null } }
Remove-Item 'E:\moved','M:\snapkit','N:\snapkit' -Recurse -Force -ErrorAction SilentlyContinue
DiskPart @("select vdisk file=`"$vdir\move.vhdx`"", "detach vdisk") | Out-Null
DiskPart @("select vdisk file=`"$vdir\tiny.vhdx`"", "detach vdisk") | Out-Null
