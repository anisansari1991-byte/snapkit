# ---------------------------------------------------------------- 0.6 feature 3: restore to different hardware (snapkit hwfix)
# Standalone (needs only the smoke section): builds its own disks as VHDX files with a fake offline Windows on them
# (SYSTEM + SOFTWARE hives made with reg save, dummy driver files, real boot files from the runner for bcdboot).
Log "---- 0.6: restore to different hardware (hwfix) ----"
Update-HostStorageCache -ErrorAction SilentlyContinue
function HFree() { [char[]](72..89) | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1 }
function HParts($dn) { Update-HostStorageCache -ErrorAction SilentlyContinue; @(Get-Partition -DiskNumber $dn -ErrorAction SilentlyContinue | Sort-Object Offset) }
function HMount($dn, $off) {   # drive letter for the partition at byte offset $off of disk $dn
    $p = HParts $dn | Where-Object { $_.Offset -eq $off } | Select-Object -First 1
    if (-not $p) { return $null }
    if ($p.DriveLetter -and $p.DriveLetter -ne [char]0) { return "$($p.DriveLetter)" }
    $g = @($p.AccessPaths | Where-Object { $_ -like '\\?\Volume*' }) | Select-Object -First 1; $l = HFree
    if ($g -and $l) { & mountvol.exe "${l}:" $g | Out-Null; Start-Sleep 1; if (Test-Path "${l}:\") { return "$l" } }
    return $null
}
function HSha($f) { if (Test-Path $f) { (Get-FileHash $f -Algorithm SHA1).Hash } else { 'none' } }
# fake offline Windows on drive $L: hives + driver files + boot files.  $svc = @{ name = @(Start, file-present, StartOverride) }
function HFakeWindows($L, [hashtable]$svc, $product, $build, $csd, [bool]$x64, [hashtable]$mounted) {
    $w = "${L}:\Windows"
    New-Item -ItemType Directory -Force "$w\System32\config", "$w\System32\drivers" | Out-Null
    if ($x64) { New-Item -ItemType Directory -Force "$w\SysWOW64" | Out-Null }
    Copy-Item "$env:WINDIR\Boot" "$w\" -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($f in 'bootstr.dll','winload.efi','winload.exe','winresume.efi','winresume.exe') { Copy-Item "$env:WINDIR\System32\$f" "$w\System32\" -Force -ErrorAction SilentlyContinue }
    Copy-Item "$env:WINDIR\System32\config\BCD-Template" "$w\System32\config\" -Force -ErrorAction SilentlyContinue
    if (Test-Path "$env:WINDIR\System32\Boot") { Copy-Item "$env:WINDIR\System32\Boot" "$w\System32\" -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($c in @('en-US', (Get-UICulture).Name) | Select-Object -Unique) {
        if (Test-Path "$env:WINDIR\System32\$c") { New-Item -ItemType Directory -Force "$w\System32\$c" | Out-Null
            Get-ChildItem "$env:WINDIR\System32\$c\*" -Include 'bootstr.dll.mui','winload*.mui','winresume*.mui' -ErrorAction SilentlyContinue | Copy-Item -Destination "$w\System32\$c\" -Force -ErrorAction SilentlyContinue }
    }
    $t = 'HKLM:\SOFTWARE\SkHwTmp'; Remove-Item $t -Recurse -Force -ErrorAction SilentlyContinue
    New-Item "$t\Select" -Force | Out-Null
    New-ItemProperty "$t\Select" -Name Current -Value 1 -PropertyType DWord | Out-Null
    New-ItemProperty "$t\Select" -Name Default -Value 1 -PropertyType DWord | Out-Null
    foreach ($cs in 'ControlSet001', 'ControlSet002') {
        foreach ($n in $svc.Keys) {
            $k = "$t\$cs\Services\$n"; New-Item $k -Force | Out-Null
            New-ItemProperty $k -Name Start -Value $svc[$n][0] -PropertyType DWord | Out-Null
            New-ItemProperty $k -Name Type -Value 1 -PropertyType DWord | Out-Null
            New-ItemProperty $k -Name ImagePath -Value "System32\drivers\$n.sys" -PropertyType ExpandString | Out-Null
            if ($svc[$n][2]) { New-Item "$k\StartOverride" -Force | Out-Null; New-ItemProperty "$k\StartOverride" -Name '0' -Value 3 -PropertyType DWord | Out-Null }
        }
    }
    New-Item "$t\MountedDevices" -Force | Out-Null
    foreach ($m in $mounted.Keys) { New-ItemProperty "$t\MountedDevices" -Name $m -Value ([byte[]]$mounted[$m]) -PropertyType Binary | Out-Null }
    & reg.exe save 'HKLM\SOFTWARE\SkHwTmp' "$w\System32\config\SYSTEM" /y | Out-Null
    Remove-Item $t -Recurse -Force -ErrorAction SilentlyContinue
    $s = 'HKLM:\SOFTWARE\SkHwSw'; $cv = "$s\Microsoft\Windows NT\CurrentVersion"; Remove-Item $s -Recurse -Force -ErrorAction SilentlyContinue
    New-Item $cv -Force | Out-Null
    New-ItemProperty $cv -Name ProductName -Value $product | Out-Null
    New-ItemProperty $cv -Name CurrentBuildNumber -Value "$build" | Out-Null
    if ($csd) { New-ItemProperty $cv -Name CSDVersion -Value $csd | Out-Null }
    New-ItemProperty $cv -Name SystemRoot -Value 'C:\Windows' | Out-Null
    & reg.exe save 'HKLM\SOFTWARE\SkHwSw' "$w\System32\config\SOFTWARE" /y | Out-Null
    Remove-Item $s -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($n in $svc.Keys) { if ($svc[$n][1]) { [IO.File]::WriteAllBytes("$w\System32\drivers\$n.sys", [byte[]](77, 90, 0, 0)) } }
    return (Test-Path "$w\System32\config\SYSTEM") -and (Test-Path "$w\System32\config\SOFTWARE") -and (Test-Path "$w\Boot")
}
# read the offline hive (loaded under HKLM\SkHwChk for the check, then unloaded again)
function HHive($L, [scriptblock]$sb) {
    $r = $null
    & reg.exe load 'HKLM\SkHwChk' "${L}:\Windows\System32\config\SYSTEM" | Out-Null
    try { $r = & $sb 'HKLM:\SkHwChk' } catch { Log "  hive read: $_" }
    [gc]::Collect(); Start-Sleep 1
    & reg.exe unload 'HKLM\SkHwChk' | Out-Null
    return ,$r
}
function HStart($base, $cs, $n) { try { (Get-ItemProperty -LiteralPath "$base\$cs\Services\$n" -Name Start -ErrorAction Stop).Start } catch { -1 } }
function HHex($b) { if ($b) { [BitConverter]::ToString([byte[]]$b) } else { 'none' } }
$OLDC = [byte[]](0x11,0x22,0x33,0x44,0,0,0x10,0,0,0,0,0); $OLDD = [byte[]](0x55,0x66,0x77,0x88,0,0,0x20,0,0,0,0,0)

# ---- disk 1: GPT like a UEFI PC (EFI + MSR + Windows), fake Windows 10 64-bit with AHCI StartOverride
$hv1 = "$vdir\hwgpt.vhdx"; $lE = HFree
DiskPart @("create vdisk file=`"$hv1`" maximum=1500 type=expandable", "attach vdisk", "convert gpt",
           "create partition primary size=100", "format fs=fat32 label=HWESP quick", "assign letter=$lE",
           "create partition msr size=16") | Out-Null
$lW = HFree
DiskPart @("select vdisk file=`"$hv1`"", "create partition primary", "format fs=ntfs label=HWWIN quick", "assign letter=$lW") | Out-Null
$d1 = (Get-Disk | Where-Object { $_.Location -eq $hv1 } | Select-Object -First 1).Number
$svc10 = @{ storahci = @(3, $true, $true); stornvme = @(3, $true, $false); pciide = @(3, $true, $false); atapi = @(0, $true, $false)
            usbstor = @(3, $true, $false); UASPStor = @(3, $true, $false); iaStorV = @(3, $false, $false); SkOtherDrv = @(3, $true, $false) }
$ok10 = HFakeWindows $lW $svc10 'Windows 10 Pro' 19045 '' $true @{ '\DosDevices\C:' = $OLDC; '\DosDevices\D:' = $OLDD; '\??\Volume{00000000-1111-2222-3333-444444444444}' = $OLDC }
[IO.File]::WriteAllBytes("${lW}:\Windows\System32\drivers\USBXHCI.SYS", [byte[]](77, 90))
"esp" | Set-Content "${lE}:\esp.txt"
# no letter for the EFI partition (like a real PC); EFI type set after the format
$espNo = (Get-Partition -DriveLetter $lE).PartitionNumber
DiskPart @("select vdisk file=`"$hv1`"", "select partition $espNo", "remove letter=$lE", "set id=c12a7328-f81f-11d2-ba4b-00a0c93ec93b override") | Out-Null
$pW1 = Get-Partition -DriveLetter $lW
Result 'hwfix: GPT test disk with a fake offline Windows 10 64-bit (EFI + MSR + Windows)' ($ok10 -and $d1 -ne $null -and (HParts $d1 | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' }))
$hiveW = "${lW}:\Windows\System32\config\SYSTEM"; $sha0 = HSha $hiveW

# ---- usage, refusals
$r = Run $sk @(); Result 'hwfix: usage lists snapkit hwfix' ($r.out -match 'snapkit hwfix <X:\|auto\|list> \[--drivers <folder>\] \[--dryrun\]')
$r = Run $sk @('hwfix', 'C:', '--dryrun'); Result 'hwfix: the running Windows is refused (exit 41)' ($r.code -eq 41 -and $r.out -match 'running now')
$lN = HFree; $hvN = "$vdir\hwnone.vhdx"
DiskPart @("create vdisk file=`"$hvN`" maximum=200 type=expandable", "attach vdisk", "convert mbr", "create partition primary", "format fs=ntfs label=HWNONE quick", "assign letter=$lN") | Out-Null
$r = Run $sk @('hwfix', "${lN}:", '--dryrun'); Result 'hwfix: a drive without Windows is refused (exit 40)' ($r.code -eq 40 -and $r.out -match 'no Windows')
$r = Run $sk @('hwfix', "${lW}:", '--drivers', "$vdir\no-such-folder", '--dryrun'); Result 'hwfix: missing driver folder refused (exit 43)' ($r.code -eq 43)
New-Item -ItemType Directory -Force "$vdir\hwempty" | Out-Null; 'x' | Set-Content "$vdir\hwempty\readme.txt"
$r = Run $sk @('hwfix', "${lW}:", '--drivers', "$vdir\hwempty", '--dryrun'); Result 'hwfix: driver folder without .inf refused (exit 43)' ($r.code -eq 43 -and $r.out -match 'no \.inf')
$r = Run $sk @('hwfix', "${lW}:", '--undo'); Result 'hwfix --undo without a backup refused (exit 48)' ($r.code -eq 48)
$r = Run $sk @('hwfix', 'list'); Result 'hwfix list: finds the offline Windows 10 (never the running one)' ($r.code -eq 0 -and $r.out -match "${lW}:\s+Windows 10 Pro \(build 19045\) 64-bit" -and $r.out -notmatch '\bC:\s')

# ---- dry run: plan from SnapKit's own hive reader, nothing written
$r = Run $sk @('hwfix', "${lW}:", '--dryrun')
$dryOut = $r.out
Result 'hwfix --dryrun: exit 0, DRY RUN, credit' ($r.code -eq 0 -and $r.out -match 'DRY RUN' -and $r.out -match 'Developed by Anis Ansari')
Result 'hwfix --dryrun: Windows version + 64-bit read from the offline hives' ($r.out -match 'Windows: Windows 10 Pro \(build 19045\) 64-bit')
Result 'hwfix --dryrun: plan storahci 3 -> 0 + StartOverride, stornvme/pciide/usbstor/UASPStor 3 -> 0, atapi already 0, iaStorV skipped (no file)' (
    $r.out -match 'storahci\s.*Start 3 -> 0 \+ remove StartOverride' -and $r.out -match 'stornvme\s.*Start 3 -> 0' -and $r.out -match 'pciide\s.*Start 3 -> 0' -and
    $r.out -match 'usbstor\s.*Start 3 -> 0' -and $r.out -match 'UASPStor\s.*Start 3 -> 0' -and $r.out -match 'atapi\s.*already 0' -and $r.out -match 'iaStorV\s.*skipped' -and $r.out -notmatch 'SkOtherDrv')
Result 'hwfix --dryrun: MountedDevices C: -> this partition, boot files bcdboot /f UEFI planned' ($r.out -match '\\DosDevices\\C: -> this partition DMIO:ID:' -and $r.out -match 'bcdboot .* /f UEFI')
Result 'hwfix --dryrun: facts - version/bitness never change, OEM licence note' ($r.out -match 'never changes them' -and $r.out -match 'OEM licence')
$espL = HMount $d1 (HParts $d1 | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' }).Offset
Result 'hwfix --dryrun: nothing written (SYSTEM hive unchanged, no backup, no BCD on the EFI partition)' ((HSha $hiveW) -eq $sha0 -and -not (Test-Path "$hiveW.snapkit-hwfix.bak") -and $espL -and -not (Test-Path "${espL}:\EFI\Microsoft\Boot\BCD"))
if ($espL) { & mountvol.exe "${espL}:" /D 2>$null | Out-Null }
$r = Run $sk @('hwfix', "${lW}:") 'N'; Result 'hwfix: answer N at the question -> cancelled (exit 1), hive unchanged' ($r.code -eq 1 -and (HSha $hiveW) -eq $sha0)

# ---- the real fix
$t0 = Get-Date
$r = Run $sk @('hwfix', "${lW}:", '--yes') $null 600
$fixOut = $r.out
Result 'hwfix: real run exit 0' ($r.code -eq 0 -and $r.out -match 'hwfix finished') ("{0:N0}s" -f ((Get-Date) - $t0).TotalSeconds)
Result 'hwfix: SYSTEM hive backed up first (identical to the original)' ((HSha "$hiveW.snapkit-hwfix.bak") -eq $sha0)
$st = HHive $lW { param($b) @{
    a1 = HStart $b 'ControlSet001' 'storahci'; a2 = HStart $b 'ControlSet002' 'storahci'
    o1 = Test-Path "$b\ControlSet001\Services\storahci\StartOverride"; o2 = Test-Path "$b\ControlSet002\Services\storahci\StartOverride"
    n1 = HStart $b 'ControlSet001' 'stornvme'; p1 = HStart $b 'ControlSet001' 'pciide'; t1 = HStart $b 'ControlSet001' 'atapi'
    u1 = HStart $b 'ControlSet001' 'usbstor'; s1 = HStart $b 'ControlSet002' 'UASPStor'; i1 = HStart $b 'ControlSet001' 'iaStorV'; x1 = HStart $b 'ControlSet001' 'SkOtherDrv'
    msa = Test-Path "$b\ControlSet001\Services\msahci"
    mc = (Get-ItemProperty -LiteralPath "$b\MountedDevices" -Name '\DosDevices\C:' -ErrorAction SilentlyContinue).'\DosDevices\C:'
    md = (Get-ItemProperty -LiteralPath "$b\MountedDevices" -Name '\DosDevices\D:' -ErrorAction SilentlyContinue).'\DosDevices\D:' } }
Log "  hive after: $(($st.GetEnumerator() | Sort-Object Name | ForEach-Object { "$($_.Name)=$(if ($_.Value -is [array]) { HHex $_.Value } else { $_.Value })" }) -join ' ')"
Result 'hwfix: storahci Start=0 in both control sets, StartOverride removed' ($st -and $st.a1 -eq 0 -and $st.a2 -eq 0 -and -not $st.o1 -and -not $st.o2)
Result 'hwfix: stornvme, pciide, usbstor, UASPStor Start=0; atapi stays 0' ($st.n1 -eq 0 -and $st.p1 -eq 0 -and $st.u1 -eq 0 -and $st.s1 -eq 0 -and $st.t1 -eq 0)
Result 'hwfix: driver without its .sys (iaStorV) and drivers not on the list untouched (3), nothing new created' ($st.i1 -eq 3 -and $st.x1 -eq 3 -and -not $st.msa)
$want1 = [byte[]]([Text.Encoding]::ASCII.GetBytes('DMIO:ID:') + ([Guid]"$($pW1.Guid)").ToByteArray())
Result 'hwfix: MountedDevices C: = this GPT partition, other letters kept' ((HHex $st.mc) -eq (HHex $want1) -and (HHex $st.md) -eq (HHex $OLDD)) "C=$(HHex $st.mc)"
$espL = HMount $d1 (HParts $d1 | Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' }).Offset
$bcd = if ($espL) { "${espL}:\EFI\Microsoft\Boot\BCD" } else { '' }
$b = if ($bcd -and (Test-Path $bcd)) { Run 'bcdedit.exe' @('/store', $bcd, '/enum', 'osloader') } else { @{ out = '' } }
Result 'hwfix: boot rebuilt - bcdboot wrote a BCD with a winload.efi loader on the EFI partition' ($bcd -and (Test-Path "${espL}:\EFI\Microsoft\Boot\bootmgfw.efi") -and $b.out -match 'winload\.efi')
if ($espL) { & mountvol.exe "${espL}:" /D 2>$null | Out-Null }
$r = Run $sk @('hwfix', "${lW}:", '--dryrun'); Result 'hwfix: second dry run shows everything already done (already 0, letter OK)' ($r.code -eq 0 -and $r.out -match 'storahci\s.*already 0' -and $r.out -match 'already points to this partition' -and $r.out -match 'DRY RUN: 0 driver')

# ---- --drivers with a real signed driver package from the runner's driver store (DISM on a fake image: outcome reported)
$pkg = Get-ChildItem "$env:WINDIR\System32\DriverStore\FileRepository" -Directory -Filter 'usbstor.inf_*' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $pkg) { $pkg = Get-ChildItem "$env:WINDIR\System32\DriverStore\FileRepository" -Directory | Where-Object { (Get-ChildItem $_.FullName -Filter *.inf).Count -eq 1 } | Select-Object -First 1 }
$drv = "$vdir\hwdrivers"; New-Item -ItemType Directory -Force $drv | Out-Null
if ($pkg) { Copy-Item $pkg.FullName "$drv\" -Recurse -Force }
$r = Run $sk @('hwfix', "${lW}:", '--drivers', "$drv\", '--dryrun')
Result 'hwfix --drivers --dryrun: driver package found, DISM /Add-Driver planned' ($pkg -and $r.code -eq 0 -and $r.out -match '1 driver package\(s\)' -and $r.out -match 'Add-Driver /Recurse')
$r = Run $sk @('hwfix', "${lW}:", '--drivers', $drv, '--yes') $null 900
Result 'hwfix --drivers: DISM called on the image and its result reported (fake image: 0 or 44)' (($r.code -eq 0 -and $r.out -match 'Drivers added with DISM') -or ($r.code -eq 44 -and $r.out -match 'DISM could not add')) "exit $($r.code)"
Result 'hwfix: a second run keeps the FIRST backup (original hive)' ((HSha "$hiveW.snapkit-hwfix.bak") -eq $sha0)

# ---- --undo puts the original hive back
$r = Run $sk @('hwfix', "${lW}:", '--undo')
$u = HHive $lW { param($b) @{ a = HStart $b 'ControlSet001' 'storahci'; o = Test-Path "$b\ControlSet001\Services\storahci\StartOverride" } }
Result 'hwfix --undo: original SYSTEM hive back (storahci 3 + StartOverride), backup removed' ($r.code -eq 0 -and $u.a -eq 3 -and $u.o -and -not (Test-Path "$hiveW.snapkit-hwfix.bak"))

# ---- disk 2: MBR like a BIOS PC, fake Windows 7 SP1 32-bit (msahci, no inbox NVMe / USB 3), fixed with the 32-bit engine
$hv2 = "$vdir\hwmbr.vhdx"; $l7 = HFree
DiskPart @("create vdisk file=`"$hv2`" maximum=900 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary", "format fs=ntfs label=HWWIN7 quick", "active", "assign letter=$l7") | Out-Null
$svc7 = @{ msahci = @(3, $true, $false); pciide = @(3, $true, $false); atapi = @(3, $true, $false); iaStorV = @(3, $true, $false); usbstor = @(3, $true, $false) }
$ok7 = HFakeWindows $l7 $svc7 'Windows 7 Professional' 7601 'Service Pack 1' $false @{ '\DosDevices\C:' = $OLDC }
$d2 = (Get-Disk | Where-Object { $_.Location -eq $hv2 } | Select-Object -First 1).Number
$r = Run $sk @('hwfix', 'auto', '--dryrun')
Result 'hwfix auto: two offline Windows attached -> refused, both listed (exit 47)' ($r.code -eq 47 -and $r.out -match "${lW}:" -and $r.out -match "${l7}:")
$r = Run (Join-Path $bin 'snapkit32.exe') @('hwfix', "${l7}:", '--yes') $null 600
Result 'hwfix (snapkit32): fake Windows 7 SP1 32-bit on MBR fixed (exit 0)' ($ok7 -and $r.code -eq 0 -and $r.out -match 'Windows 7 Professional Service Pack 1 \(build 7601\) 32-bit')
Result 'hwfix Windows 7: tells the user there is no inbox NVMe / USB 3 driver and to give --drivers' ($r.out -match 'no built-in NVMe driver' -and $r.out -match 'No built-in USB 3 driver' -and $r.out -match '--drivers <folder>')
$s7 = HHive $l7 { param($b) @{ m = HStart $b 'ControlSet001' 'msahci'; m2 = HStart $b 'ControlSet002' 'msahci'; i = HStart $b 'ControlSet001' 'iaStorV'; p = HStart $b 'ControlSet001' 'pciide'
    st = Test-Path "$b\ControlSet001\Services\storahci"
    mc = (Get-ItemProperty -LiteralPath "$b\MountedDevices" -Name '\DosDevices\C:' -ErrorAction SilentlyContinue).'\DosDevices\C:' } }
Result 'hwfix Windows 7: msahci, iaStorV, pciide Start=0 (both control sets); no storahci key invented' ($s7 -and $s7.m -eq 0 -and $s7.m2 -eq 0 -and $s7.i -eq 0 -and $s7.p -eq 0 -and -not $s7.st)
$p7 = Get-Partition -DriveLetter $l7; $want7 = [byte[]]([BitConverter]::GetBytes([uint32](Get-Disk -Number $d2).Signature) + [BitConverter]::GetBytes([uint64]$p7.Offset))
Result 'hwfix Windows 7: MountedDevices C: = disk signature + offset of the MBR partition' ((HHex $s7.mc) -eq (HHex $want7)) "C=$(HHex $s7.mc)"
Result 'hwfix Windows 7: BIOS boot files (bootmgr + \Boot\BCD) on the active partition' ((Test-Path "${l7}:\bootmgr") -and (Test-Path "${l7}:\Boot\BCD") -and $r.out -match '/f BIOS')

# ---- WinPE restore menu + GUI (EN + AR, from the GUI selftest logs of the smoke section)
$m = Get-Content (Join-Path $root 'winpe\restore-menu.cmd') -Raw
Result 'WinPE restore menu: H = fix for new hardware (dry run first, then --yes, optional driver folder)' ($m -match 'H\s+NEW PC' -and $m -match 'hwfix %HWD% %SKX% --dryrun' -and $m -match 'hwfix %HWD% %SKX% --yes' -and $m -match '--drivers' -and $m -match 'Developed by Anis Ansari')
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $gl = "$logs\gui-selftest-$gx.txt"; $t = if (Test-Path $gl) { Get-Content $gl -Raw } else { '' }
    Result "GUI $gx : Fix for new PC button EN + AR" (([regex]::Matches($t, 'PASS\s+0\.6: Stores dialog - Fix for new PC button')).Count -eq 2)
}
foreach ($f in 'hwgpt','hwnone','hwmbr') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
