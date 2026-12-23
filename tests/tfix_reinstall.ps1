# ---------------------------------------------------------------- reinstall fix (2026-12-23)
# Real Win10 32-bit MBR VM: after an uninstall (which keeps the hidden SNAPSTORE partition - snapshots are never deleted
# without asking) a reinstall shrank C: and then failed: System Reserved + C: + Recovery + the old store = 4 primary
# partitions. Checks (MBR virtual disks, SnapKitSetup /silent with a ready-made dummy restore image):
#  A. 4-primary disk like the VM: install (store = 3rd primary) + a 4th "recovery" partition; uninstall keeps the store,
#     the PC keys and says so (EN + AR); reinstall REUSES the store: no new partition, data drive not shrunk, EN + AR line
#     with the snapshot count, the old snapshot still listed and verified (same PC seal); uninstall window choices (test
#     hook); uninstall /delete-snapshots removes the partition, the data drive gets the space back, ProgramData removed
#  B. 3 primary partitions, no extended one: the store is made as extended partition + logical drive; delete removes both
#     and the data drive gets the space back
#  C. 4 primary partitions, no SnapKit store: setup stops BEFORE shrinking with the plain EN + AR message (Another drive)
Log "---- reinstall fix: reuse the hidden store partition of an earlier install ----"
$ri = "$vdir\ri"; Remove-Item $ri -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$ri\s" | Out-Null
$ip = "$env:ProgramFiles\SnapKit"; $ipe = "$ip\snapkit64.exe"
$reS = Test-Path 'S:\'
foreach ($f in 'store','sys','usb','deploy','sec2','sec7','sec9','vw','ria','rib') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
Remove-Item "$vdir\ria.vhdx", "$vdir\rib.vhdx" -Force -ErrorAction SilentlyContinue
$free = @([char[]]'GHIJKLMNOPQRUVWXYZ' | Where-Object { -not (Test-Path "$($_):\") })
$G = $free[0]; $H = $free[1]
Copy-Item (Join-Path $bin 'SnapKitSetup.exe') "$ri\s\SnapKitSetup.exe" -Force
[IO.File]::WriteAllBytes("$ri\s\boot.wim", [byte[]](1..64)); [IO.File]::WriteAllBytes("$ri\s\boot.sdi", [byte[]](1..64))
function RiDisk($path) { (Get-Disk | Where-Object { $_.Location -eq $path } | Select-Object -First 1).Number }
function RiParts($dn) { Update-HostStorageCache -ErrorAction SilentlyContinue; @(Get-Partition -DiskNumber $dn -ErrorAction SilentlyContinue | Sort-Object Offset) }
function RiIsExt($p) { $p.MbrType -eq 5 -or $p.MbrType -eq 15 }
# drive letter of the store volume right now (WMI, not the Storage cache)
function RiStoreLetter { @(Get-CimInstance Win32_Volume | Where-Object { $_.Label -eq 'SNAPSTORE' -and $_.DriveLetter }).Count }
function RiShow($dn, $why) { foreach ($p in (RiParts $dn)) { Log ("  disk $dn ($why): #{0} {1} type={2} mbr={3} off={4:N0} MB size={5:N0} MB letter={6}" -f $p.PartitionNumber, $p.Type, $p.Type, $p.MbrType, ($p.Offset / 1MB), ($p.Size / 1MB), $p.DriveLetter) } }
function RiSize($L) { (Get-Partition -DriveLetter $L).Size }
function RiStoreParts($dn) { @(RiParts $dn | Where-Object { -not (RiIsExt $_) -and ($_.MbrType -eq 0x27 -or ((Get-Volume -Partition $_ -ErrorAction SilentlyContinue).FileSystemLabel -eq 'SNAPSTORE')) }) }
function RiSetup($ini, $tag) {
    $ini | Set-Content "$ri\$tag.ini" -Encoding ascii
    return (Run "$ri\s\SnapKitSetup.exe" @('/silent', '/config', "$ri\$tag.ini", '/log', "$logs\ri-$tag.log") $null 1200)
}

# ---- A. VM layout: System Reserved + data drive + SnapKit store + Recovery = 4 primary partitions
DiskPart @("create vdisk file=`"$vdir\ria.vhdx`" maximum=9000 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary size=300", "format fs=ntfs label=ASYS quick",
           "create partition primary size=7000", "format fs=ntfs label=ADATA quick", "assign letter=$G") | Out-Null
Start-Sleep 2
$dA = RiDisk "$vdir\ria.vhdx"
New-Item -ItemType Directory -Force "${G}:\data" | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 20 | Copy-Item -Destination "${G}:\data" -ErrorAction SilentlyContinue
Result "ri A0: MBR test disk $dA with ${G}: (2 primary partitions)" ((Test-Path "${G}:\data") -and (RiParts $dA).Count -eq 2) "disk=$dA"
$iniA = "[SnapKit]`r`nProtect=$G`r`nStore=hidden`r`nStoreGB=2`r`nDailyTime=none`r`n"
$sizeA0 = RiSize $G
$r = RiSetup $iniA 'a1'
RiShow $dA 'after install 1'
$stA = RiStoreParts $dA
Result 'ri A1: first install exit 0, store = a new primary partition (shrunk from the data drive)' ($r.code -eq 0 -and $stA.Count -eq 1 -and $stA[0].Type -ne 'Logical' -and (RiSize $G) -lt $sizeA0) "exit $($r.code) stores=$($stA.Count)"
$l = Run $ipe @('list', '--store', 'auto')
$snapA = SnapNum $l.out 'First snapshot after install'
Result 'ri A1: first snapshot taken into the hidden store' ($snapA -ne $null) "n=$snapA"
# the 4th primary partition (like the Recovery partition of the VM): the store took the whole free end of the disk and
# Windows cannot shrink a hidden partition (Resize-Partition: "Not Supported", run 51321023880), so the virtual disk is
# made 1500 MB bigger (detach, expand, attach) and the "recovery" partition goes into the new space at its end
DiskPart @("select vdisk file=`"$vdir\ria.vhdx`"", "detach vdisk", "expand vdisk maximum=10500", "attach vdisk") | Out-Null
Start-Sleep 3
$dA = RiDisk "$vdir\ria.vhdx"
if (-not (Test-Path "${G}:\")) { $pg = RiParts $dA | Where-Object { $_.Size -gt 4GB -and $_.MbrType -eq 7 } | Select-Object -First 1; if ($pg) { $pg | Set-Partition -NewDriveLetter $G -ErrorAction SilentlyContinue; Start-Sleep 1 } }
DiskPart @("select disk $dA", "create partition primary", "format fs=ntfs label=AREC quick") | Out-Null
Start-Sleep 2
RiShow $dA 'with the 4th partition'
$nA = (RiParts $dA).Count
Result 'ri A1: disk now has 4 primary partitions (System Reserved, data, SnapKit store, Recovery) like the VM' ($nA -eq 4) "parts=$nA"
# uninstall from a script (no window): keeps the store and this PC's keys, says so in EN + AR
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd") $null 600
Result 'ri A2: uninstall keeps the hidden store partition (snapshots not deleted), exit 0' ((RiStoreParts $dA).Count -eq 1 -and (RiParts $dA).Count -eq 4 -and -not (Test-Path $ipe) -and $r.code -eq 0) "exit $($r.code)"
Result 'ri A2: uninstall says the snapshots were kept + how to remove them (EN + AR)' ($r.out -match 'Your snapshots were KEPT' -and $r.out -match 'Also delete all snapshots' -and $r.out -match 'تم الاحتفاظ بلقطاتك' -and $r.out -match 'uninstall.cmd /delete-snapshots') ''
Result "ri A2: this PC's keys kept in ProgramData (machine.key), the rest removed" ((Test-Path "$env:ProgramData\SnapKit\machine.key") -and -not (Test-Path "$env:ProgramData\SnapKit\drives.txt")) ''
# reinstall: the old store is used again - no shrink, no new partition
$sizeA1 = RiSize $G
$r = RiSetup $iniA 'a2'
RiShow $dA 'after reinstall'
Result 'ri A3: reinstall on the full 4-partition disk succeeds (exit 0)' ($r.code -eq 0) "exit $($r.code)"
Result 'ri A3: EN + AR line "Found the SnapKit snapshot store from an earlier install - using it again (1 snapshots kept)"' ($r.out -match 'Found the SnapKit snapshot store from an earlier install - using it again \(1 snapshots kept\)' -and $r.out -match 'تم العثور على مخزن لقطات SnapKit من تثبيت سابق') ''
Result 'ri A3: no new partition, data drive NOT shrunk, nothing tried to shrink' ((RiParts $dA).Count -eq 4 -and (RiStoreParts $dA).Count -eq 1 -and (RiSize $G) -eq $sizeA1 -and $r.out -notmatch 'Shrinking|shrunk the volume|No usable free extent') "size $sizeA1 -> $(RiSize $G)"
Result 'ri A3: store hidden again (no drive letter)' ((RiStoreLetter) -eq 0) ''
$l = Run $ipe @('list', '--store', 'auto')
$old = SnapNum $l.out 'First snapshot after install'
$cnt = @($l.out -split "`n" | Where-Object { $_ -match 'First snapshot after install' }).Count
Result 'ri A3: old snapshot still listed + the new first snapshot (2 in the reused store)' ($cnt -ge 2) "count=$cnt"
$v = Run $ipe @('verify', "$snapA", '--store', 'auto')
Result 'ri A3: old snapshot from the earlier install verifies (same PC seal, no "another PC" refusal)' ($v.code -eq 0 -and $v.out -notmatch 'ANOTHER PC') "exit $($v.code)"
$k = Run $ipe @('pc-key', 'status')
Result 'ri A3: reused store registered for the restore system of this PC' ($k.out -match 'registered \(generation') ''
$e = (Run 'bcdedit.exe' @('/enum', 'all')).out
$ne = ([regex]::Matches($e, 'SnapKit Restore - by Anis Ansari')).Count
Result 'ri A3: exactly one SnapKit Restore boot entry' ($ne -eq 1) "entries=$ne"
# uninstall window answers (TEST hook instead of the two windows), text EN + AR, default keep
$env:SK_TEST_UNINSTALL_ASK = 'keep';      $a1 = Run $ipe @('store-part', 'ask-uninstall')
$env:SK_TEST_UNINSTALL_ASK = 'delete-no'; $a2 = Run $ipe @('store-part', 'ask-uninstall')
$env:SK_TEST_UNINSTALL_ASK = 'delete';    $a3 = Run $ipe @('store-part', 'ask-uninstall')
Remove-Item Env:SK_TEST_UNINSTALL_ASK -ErrorAction SilentlyContinue
$a0 = Run $ipe @('store-part', 'ask-uninstall')
Result 'ri A4: uninstall window: keep -> 0, delete not confirmed -> 0 (keep), delete confirmed -> 10, no window from a script -> keep' ($a1.code -eq 0 -and $a2.code -eq 0 -and $a3.code -eq 10 -and $a0.code -eq 0) "$($a1.code) $($a2.code) $($a3.code) $($a0.code)"
Result 'ri A4: uninstall window text EN + AR (keep recommended, second window confirms)' ($a3.out -match 'Also delete all snapshots and give the space back to C:' -and $a3.out -match 'keep them \(recommended\)' -and $a3.out -match 'هل تريد أيضاً حذف كل اللقطات' -and $a3.out -match 'for good' -and $a2.out -match 'Choice: keep') ''
# uninstall with "Also delete all snapshots": partition gone, the data drive gets the space back
$sizeA2 = RiSize $G
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd", '/delete-snapshots') $null 900
RiShow $dA 'after uninstall /delete-snapshots'
Result 'ri A5: uninstall /delete-snapshots removes the store partition, no error left by the deleted script' ((RiStoreParts $dA).Count -eq 0 -and (RiParts $dA).Count -eq 3 -and $r.code -eq 0 -and $r.out -notmatch 'cannot find the path') "parts=$((RiParts $dA).Count) exit $($r.code)"
Result 'ri A5: data drive got the space back (EN + AR line)' ((RiSize $G) -gt $sizeA2 + 1GB -and $r.out -match 'got the space back' -and $r.out -match 'استعاد القرص') "size $sizeA2 -> $(RiSize $G)"
Result 'ri A5: ProgramData\SnapKit removed with the snapshots, program removed' (-not (Test-Path "$env:ProgramData\SnapKit") -and -not (Test-Path $ipe)) ''
DiskPart @("select vdisk file=`"$vdir\ria.vhdx`"", "detach vdisk") | Out-Null

# ---- B. 3 primary partitions, no extended one -> extended partition + logical drive
DiskPart @("create vdisk file=`"$vdir\rib.vhdx`" maximum=7700 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary size=300", "format fs=ntfs label=BSYS quick",
           "create partition primary size=7000", "format fs=ntfs label=BDATA quick", "assign letter=$H",
           "create partition primary size=300", "format fs=ntfs label=BREC quick") | Out-Null
Start-Sleep 2
$dB = RiDisk "$vdir\rib.vhdx"
New-Item -ItemType Directory -Force "${H}:\data" | Out-Null
"hello" | Set-Content "${H}:\data\note.txt"
RiShow $dB 'start'
$p = Run (Join-Path $bin 'snapkit64.exe') @('store-part', 'plan', "${H}:")
Result 'ri B0: plan for 3 primary partitions and no extended one = extended' ($p.out.Trim() -eq 'extended') $p.out
$iniB = "[SnapKit]`r`nProtect=$H`r`nStore=hidden`r`nStoreGB=2`r`nDailyTime=none`r`n"
$sizeB0 = RiSize $H
$r = RiSetup $iniB 'b1'
RiShow $dB 'after install'
$ext = @(RiParts $dB | Where-Object { RiIsExt $_ }).Count
$f = Run $ipe @('store-part', 'find', '--tsv')
Result 'ri B1: install exit 0, store = logical drive in a new extended partition' ($r.code -eq 0 -and $ext -eq 1 -and $f.out -match "^found\t.*\tlogical") "exit $($r.code) extended=$ext"
Result 'ri B1: first snapshot taken into the logical store' ((Run $ipe @('list', '--store', 'auto')).out -match 'First snapshot after install') ''
$sizeB1 = RiSize $H
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd", '/delete-snapshots') $null 900
RiShow $dB 'after uninstall /delete-snapshots'
$ext = @(RiParts $dB | Where-Object { RiIsExt $_ }).Count
Result 'ri B2: delete removes the logical store AND the empty extended partition' ((RiParts $dB).Count -eq 3 -and $ext -eq 0 -and (RiStoreParts $dB).Count -eq 0) "parts=$((RiParts $dB).Count) extended=$ext"
Result 'ri B2: data drive got the space back' ((RiSize $H) -gt $sizeB1 + 1GB -and $r.out -match 'got the space back') "size $sizeB1 -> $(RiSize $H)"

# ---- C. 4 primary partitions and no SnapKit store: stop before shrinking, plain message
DiskPart @("select disk $dB", "create partition primary", "format fs=ntfs label=BEXTRA quick") | Out-Null
Start-Sleep 2
RiShow $dB '4 primary, no store'
$p = Run (Join-Path $bin 'snapkit64.exe') @('store-part', 'plan', "${H}:")
$sizeC0 = RiSize $H
$r = RiSetup $iniB 'c1'
Result 'ri C1: plan = full; setup stops (exit 4), nothing installed' ($p.out.Trim() -eq 'full' -and $r.code -eq 4 -and -not (Test-Path $ipe)) "plan=$($p.out.Trim()) exit $($r.code)"
Result 'ri C1: data drive NOT shrunk, no partition added' ((RiSize $H) -eq $sizeC0 -and (RiParts $dB).Count -eq 4 -and $r.out -notmatch 'shrunk the volume') ''
Result 'ri C1: plain EN + AR message pointing to "Another drive"' ($r.out -match 'no room on this disk for the hidden SnapKit partition' -and $r.out -match 'Nothing was changed on your PC' -and $r.out -match 'Another drive' -and $r.out -match 'لا توجد مساحة على هذا القرص') ''

# clean up: test disks, smoke store back
DiskPart @("select vdisk file=`"$vdir\rib.vhdx`"", "detach vdisk") | Out-Null
Remove-Item "$vdir\ria.vhdx", "$vdir\rib.vhdx" -Force -ErrorAction SilentlyContinue
if (Test-Path "$ip\uninstall.cmd") { Run 'cmd.exe' @('/c', "$ip\uninstall.cmd", '/keep') | Out-Null }
if ($reS) { ReattachVhd "$vdir\store.vhdx" 'S' | Out-Null }
Remove-Item $ri -Recurse -Force -ErrorAction SilentlyContinue
