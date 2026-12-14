# ---------------------------------------------------------------- 0.5b feature 7: store location per drive, cross-store on 2-disk PCs
Log "---- 0.5b: store location / cross-store ----"
$pd = Join-Path $env:ProgramData 'SnapKit'
# T: and V: are two disks; give each of them a store so each drive's snapshots can live on the OTHER disk
$r1 = Run $sk @('store-init','T:'); $r2 = Run $sk @('store-init','V:')
Result 'store-init on both data disks' ($r1.code -eq 0 -and $r2.code -eq 0 -and (Test-Path 'T:\snapkit\snapkit.store') -and (Test-Path 'V:\snapkit\snapkit.store'))
$r = Run $sk @('store-plan','T:','V:')
Result 'store-plan (2 disks): cross-store is the default' ($r.code -eq 0 -and $r.out -match '(?m)^T:.*snapkit\s+\(cross\)' -and $r.out -match '(?m)^V:.*snapkit\s+\(cross\)' -and $r.out -match 'Two or more disks: cross-store is the default') 
Result 'store-plan without --apply changes nothing' (-not (Test-Path "$pd\stores.map"))
$r = Run $sk @('store-plan','T:,V:','--apply'); Result 'store-plan --apply' ($r.code -eq 0 -and (Test-Path "$pd\stores.map"))
$r = Run $sk @('store-map'); Result 'store-map: T: and V: mapped' ($r.out -match 'T: ->' -and $r.out -match 'V: ->')
$dT = (Get-Partition -DriveLetter T).DiskNumber; $dV = (Get-Partition -DriveLetter V).DiskNumber
$r = Run $sk @('create','T:','--keep','0','--desc','xs-T')         # no --store: the map decides
Result 'snapshot of T: lands on the V: disk' ($r.code -eq 0 -and (Get-ChildItem 'V:\snapkit\T_*.ski' -ErrorAction SilentlyContinue).Count -ge 1)
$r = Run $sk @('create','V:','--keep','0','--desc','xs-V')
Result 'snapshot of V: lands on the T: disk' ($r.code -eq 0 -and (Get-ChildItem 'T:\snapkit\V_*.ski' -ErrorAction SilentlyContinue).Count -ge 1)
$r = Run $sk @('stores'); Result 'stores shows which drives each store is for' ($r.out -match '\[for T:\]' -and $r.out -match '\[for V:\]')
$r = Run $sk @('list'); $nT = SnapNum $r.out 'xs-T'; $nV = SnapNum $r.out 'xs-V'
$r = Run $sk @('verify',"$nT"); $r2 = Run $sk @('verify',"$nV"); Result 'both cross-stored snapshots verify' ($r.code -eq 0 -and $r2.code -eq 0)
# restoring V: must not roll back the T: snapshots that live on V: (store folder = skip + keep automatically)
$r = Run $sk @('create','T:','--keep','0','--desc','xs-T2'); $cntT = (Get-ChildItem 'V:\snapkit\T_*.ski').Count
$r = Run $sk @('list'); $nV = SnapNum $r.out 'xs-V'
$r = Run $sk @('restore',"$nV",'--target','V:','--yes'); Start-Sleep 3
Result 'restore V: keeps the store folder on V: (newer T: snapshots survive)' ($r.code -eq 0 -and (Get-ChildItem 'V:\snapkit\T_*.ski' -ErrorAction SilentlyContinue).Count -eq $cntT)
$r = Run $sk @('list'); $nT2 = SnapNum $r.out 'xs-T2'; $r = Run $sk @('verify',"$nT2"); Result 'T: snapshot on V: still verifies after the V: restore' ($nT2 -and $r.code -eq 0)
$r = Run $sk @('store-map','T:','auto'); $r2 = Run $sk @('store-map'); Result 'store-map T: auto (back to the default store)' ($r.code -eq 0 -and $r2.out -notmatch 'T: ->' -and $r2.out -match 'V: ->')
$r = Run $sk @('store-map','T:','K:\'); Result 'store-map refuses a folder that is not a store' ($r.code -ne 0)
$r = Run $sk @('store-map','T:','E:'); $r2 = Run $sk @('store-map'); Result 'store-map T: E: (third disk / USB)' ($r.code -eq 0 -and $r2.out -match 'T: ->')
$r = Run $sk @('store-map','V:','E:'); Result 'both drives on one chosen disk (option)' ($r.code -eq 0)
$r = Run $sk @('create','T:','V:','--keep','0','--desc','xs-both')
Result 'T: + V: both to the third disk E:' ($r.code -eq 0 -and (Get-ChildItem 'E:\snapkit\V_*.ski' -ErrorAction SilentlyContinue).Count -ge 1)
$r = Run $sk @('store-init','E:','--for','T:'); Result 'store-init --for writes the map' ($r.code -eq 0 -and $r.out -match 'Snapshots of T: go to')
# cleanup: map off, snapshots away, the two test stores removed
Run $sk @('store-map','T:','auto') | Out-Null; Run $sk @('store-map','V:','auto') | Out-Null
foreach ($lbl in 'xs-both','xs-both','xs-T2','xs-T','xs-V') { $r = Run $sk @('list'); $n = SnapNum $r.out $lbl; if ($n) { Run $sk @('delete',"$n") | Out-Null } }
Remove-Item 'T:\snapkit','V:\snapkit' -Recurse -Force -ErrorAction SilentlyContinue
Result 'store map cleared' (-not (Test-Path "$pd\stores.map"))
