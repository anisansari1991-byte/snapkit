# ---------------------------------------------------------------- 0.6 feature 2: disk clone HDD -> SSD (snapkit clone)
# Standalone (needs only the smoke section): builds its own source disks as VHDX files and clones them onto blank VHDX disks.
Log "---- 0.6: disk clone ----"
Update-HostStorageCache -ErrorAction SilentlyContinue
function CFree() { [char[]](71..88) | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1 }
function CMount($dn, $off) {   # drive letter for the partition at byte offset $off of disk $dn (mounted with mountvol when it has none)
    Update-HostStorageCache -ErrorAction SilentlyContinue
    $p = Get-Partition -DiskNumber $dn -ErrorAction SilentlyContinue | Where-Object { $_.Offset -eq $off } | Select-Object -First 1
    if (-not $p) { return $null }
    if ($p.DriveLetter -and $p.DriveLetter -ne [char]0) { return "$($p.DriveLetter)" }
    $g = @($p.AccessPaths | Where-Object { $_ -like '\\?\Volume*' }) | Select-Object -First 1
    $l = CFree
    if ($g -and $l) { & mountvol.exe "${l}:" $g | Out-Null; Start-Sleep 1; if (Test-Path "${l}:\") { return "$l" } }
    $l = CFree
    if ($l) { DiskPart @("select disk $dn", "select partition $($p.PartitionNumber)", "assign letter=$l") | Out-Null; Start-Sleep 1; if (Test-Path "${l}:\") { return "$l" } }
    return $null
}
function CHash($root) {   # hashes of all files below $root, paths relative to $root
    if (-not (Test-Path $root)) { return @() }
    $n = (Resolve-Path $root).Path.TrimEnd('\').Length
    Get-ChildItem $root -Recurse -File -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } |
      ForEach-Object { "{0}|{1}" -f $_.FullName.Substring($n), (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object
}
function CParts($dn) { Update-HostStorageCache -ErrorAction SilentlyContinue; @(Get-Partition -DiskNumber $dn -ErrorAction SilentlyContinue | Sort-Object Offset) }
function CFakeWindows($L, $letterInHive) {   # just enough of a Windows folder for bcdboot + a SYSTEM hive with MountedDevices
    New-Item -ItemType Directory -Force "${L}:\Windows\System32\config" | Out-Null
    Copy-Item "$env:WINDIR\Boot" "${L}:\Windows\" -Recurse -Force -ErrorAction SilentlyContinue
    Copy-Item "$env:WINDIR\System32\config\BCD-Template" "${L}:\Windows\System32\config\" -Force -ErrorAction SilentlyContinue
    # bcdboot also loads its strings from System32\bootstr.dll (+ .mui) and looks for the OS loaders
    foreach ($f in 'bootstr.dll','winload.efi','winload.exe','winresume.efi','winresume.exe') { Copy-Item "$env:WINDIR\System32\$f" "${L}:\Windows\System32\" -Force -ErrorAction SilentlyContinue }
    if (Test-Path "$env:WINDIR\System32\Boot") { Copy-Item "$env:WINDIR\System32\Boot" "${L}:\Windows\System32\" -Recurse -Force -ErrorAction SilentlyContinue }
    foreach ($c in @('en-US', (Get-UICulture).Name) | Select-Object -Unique) {
        if (Test-Path "$env:WINDIR\System32\$c") { New-Item -ItemType Directory -Force "${L}:\Windows\System32\$c" | Out-Null
            Get-ChildItem "$env:WINDIR\System32\$c\*" -Include 'bootstr.dll.mui','winload*.mui','winresume*.mui' -ErrorAction SilentlyContinue | Copy-Item -Destination "${L}:\Windows\System32\$c\" -Force -ErrorAction SilentlyContinue }
    }
    & reg.exe add 'HKLM\SOFTWARE\SkCloneTmp\MountedDevices' /v "\DosDevices\${letterInHive}:" /t REG_BINARY /d 0102030405060708090A0B0C /f | Out-Null
    & reg.exe save 'HKLM\SOFTWARE\SkCloneTmp' "${L}:\Windows\System32\config\SYSTEM" /y | Out-Null
    & reg.exe delete 'HKLM\SOFTWARE\SkCloneTmp' /f | Out-Null
    return (Test-Path "${L}:\Windows\System32\config\SYSTEM") -and (Test-Path "${L}:\Windows\Boot\EFI\bootmgfw.efi")
}
function CMountedDev($L, $name) {   # value bytes of MountedDevices\<name> in the SYSTEM hive of drive $L
    $v = $null
    & reg.exe load 'HKLM\SkCloneChk' "${L}:\Windows\System32\config\SYSTEM" | Out-Null
    try { $v = (Get-ItemProperty -LiteralPath 'HKLM:\SkCloneChk\MountedDevices' -Name $name -ErrorAction Stop).$name } catch {}
    [gc]::Collect(); Start-Sleep 1
    & reg.exe unload 'HKLM\SkCloneChk' | Out-Null
    return ,$v
}
function CSector0($dn) {   # first 512 bytes of a physical disk
    try { $fs = [IO.FileStream]::new("\\.\PhysicalDrive$dn", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite); $b = [byte[]]::new(512); [void]$fs.Read($b, 0, 512); $fs.Close(); return ,$b } catch { Log "  sector 0 read: $_"; return ,$null }
}

# ---- source 1: GPT disk like a UEFI PC: EFI (FAT32) + MSR + Windows (NTFS, VSS) + recovery (NTFS, no letter) at the end
$srcV = "$vdir\clsrc.vhdx"
DiskPart @("create vdisk file=`"$srcV`" maximum=3072 type=expandable", "attach vdisk", "convert gpt",
           "create partition primary size=100", "format fs=fat32 label=SKESP quick", "assign letter=O",
           "create partition msr size=16",
           "create partition primary size=2200", "format fs=ntfs label=SKSYS quick", "assign letter=P",
           "create partition primary", "format fs=ntfs label=SKREC quick", "assign letter=R") | Out-Null
$okSrc = (Test-Path 'O:\') -and (Test-Path 'P:\') -and (Test-Path 'R:\')
New-Item -ItemType Directory -Force 'O:\data','P:\data\dll','P:\data\rand','R:\Recovery\WindowsRE' | Out-Null
"esp test file" | Set-Content 'O:\data\esp.txt'
Get-ChildItem "$env:WINDIR\System32\*.dll" | Select-Object -First 400 | Copy-Item -Destination 'P:\data\dll' -ErrorAction SilentlyContinue
$crng = [System.Random]::new(7)
for ($i = 0; $i -lt 30; $i++) { $b = New-Object byte[] (1MB + $crng.Next(0, 3MB)); $crng.NextBytes($b); [IO.File]::WriteAllBytes("P:\data\rand\c$i.bin", $b) }
$b = New-Object byte[] 20MB; $crng.NextBytes($b); [IO.File]::WriteAllBytes('R:\Recovery\WindowsRE\winre-fake.wim', $b)
$okWin = CFakeWindows 'P' 'P'
$hP = CHash 'P:\data'; $hO = CHash 'O:\data'; $hR = CHash 'R:\Recovery'
# the recovery partition: Windows recovery type + "no drive letter" attribute, letter removed (like a real PC)
$dS = (Get-Disk | Where-Object { $_.Location -eq $srcV } | Select-Object -First 1).Number
$recNo = (Get-Partition -DriveLetter R).PartitionNumber; $espNo = (Get-Partition -DriveLetter O).PartitionNumber
DiskPart @("select vdisk file=`"$srcV`"", "select partition $recNo", "remove letter=R", "set id=de94bba4-06d1-4d40-a16a-bfd50179d6ac override", "gpt attributes=0x8000000000000001",
           "select partition $espNo", "remove letter=O", "set id=c12a7328-f81f-11d2-ba4b-00a0c93ec93b override") | Out-Null
function CByType($parts, $t) { $parts | Where-Object { $_.GptType -eq $t } | Select-Object -Last 1 }
$T_ESP = '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}'; $T_BAS = '{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}'; $T_REC = '{de94bba4-06d1-4d40-a16a-bfd50179d6ac}'
$srcParts = CParts $dS
$srcParts | ForEach-Object { Log "  source part $($_.PartitionNumber): $($_.Type) offset $([math]::Round($_.Offset/1MB)) MB size $([math]::Round($_.Size/1MB)) MB letter=$($_.DriveLetter) $($_.GptType)" }
$nSrc = $srcParts.Count
Result 'clone: source GPT disk (EFI + MSR + Windows + recovery) built' ($okSrc -and $okWin -and $dS -ne $null -and $nSrc -ge 4 -and (CByType $srcParts $T_ESP) -and (CByType $srcParts $T_REC) -and $hP.Count -gt 400 -and $hR.Count -eq 1 -and $hO.Count -eq 1)
$srcGuids = @($srcParts | ForEach-Object { "$($_.Guid)" }); $srcDiskGuid = "$((Get-Disk -Number $dS).Guid)"

# ---- refusals + usage + credit
$r = Run $sk @(); Result 'clone: usage lists snapkit clone' ($r.out -match 'snapkit clone <srcdisk> <dstdisk> \[--dryrun\]')
$r = Run $sk @('clone', "$dS", "$dS", '--yes'); Result 'clone: same disk refused (exit 30)' ($r.code -eq 30)
$dC = (Get-Partition -DriveLetter C).DiskNumber
$r = Run $sk @('clone', "$dS", "$dC", '--yes'); Result 'clone: the running Windows disk is never a target (exit 14)' ($r.code -eq 14)
$d3 = NewBlankVhd "$vdir\cltiny.vhdx" 400
$r = Run $sk @('clone', "$dS", "$d3", '--yes')
Result 'clone: target too small for the used data refused (exit 31), target untouched' ($r.code -eq 31 -and $r.out -match 'cannot hold the used data' -and (CParts $d3).Count -eq 0)

# ---- dry run, then the real clone onto a BIGGER disk (Windows partition grows, recovery moves to the end)
$d1 = NewBlankVhd "$vdir\clbig.vhdx" 4096
$r = Run $sk @('clone', "$dS", "$d1", '--dryrun')
Result 'clone --dryrun: plan (4 partitions, VSS for Windows, grow, recovery moved), nothing written' ($r.code -eq 0 -and $r.out -match 'DRY RUN' -and $r.out -match 'used blocks \(VSS\) \+ grow' -and $r.out -match 'recovery/hidden' -and $r.out -match '\(moved\)' -and $r.out -match 'bcdboot /f UEFI' -and (CParts $d1).Count -eq 0)
$r = Run (Join-Path $bin 'snapkit32.exe') @('clone', "$dS", "$d1", '--dryrun'); Result 'clone --dryrun with snapkit32 (WoW64, no VSS needed for a plan)' ($r.code -eq 0 -and $r.out -match 'DRY RUN')
$r = Run $sk @('clone', "$dS", "$dS", '--dryrun'); Result 'clone --dryrun: same disk still refused' ($r.code -eq 30)
$t0 = Get-Date
$r = Run $sk @('clone', "$dS", "$d1", '--yes') $null 1200
$cloneOut = $r.out
Result 'clone onto a bigger disk' ($r.code -eq 0 -and $r.out -match 'Clone finished') ("{0:N0}s" -f ((Get-Date) - $t0).TotalSeconds)
Result 'clone: credit line in the output' ($r.out -match 'Developed by Anis Ansari' -and $r.out -match 'anis.ansari1991@gmail.com')
Start-Sleep 3
$p1 = CParts $d1
$p1 | ForEach-Object { Log "  target part $($_.PartitionNumber): $($_.Type) offset $([math]::Round($_.Offset/1MB)) MB size $([math]::Round($_.Size/1MB)) MB $($_.GptType) $($_.Guid)" }
$disk1 = Get-Disk -Number $d1
Result 'clone: target is GPT with the same partition types in order' ($disk1.PartitionStyle -eq 'GPT' -and $p1.Count -eq $nSrc -and (($p1 | ForEach-Object { $_.GptType }) -join ',') -eq (($srcParts | ForEach-Object { $_.GptType }) -join ','))
Result 'clone: new disk + partition ids (both disks can stay connected)' ("$($disk1.Guid)" -ne $srcDiskGuid -and @($p1 | Where-Object { $srcGuids -contains "$($_.Guid)" }).Count -eq 0)
$sys1 = CByType $p1 $T_BAS; $rec1 = CByType $p1 $T_REC; $esp1 = CByType $p1 $T_ESP
Result 'clone: Windows partition grown, recovery moved to the end of the disk' ($sys1.Size -gt 3000MB -and ($rec1.Offset + $rec1.Size) -gt ($disk1.Size - 2MB) -and $rec1.Size -eq (CByType $srcParts $T_REC).Size) ("sys {0:N0} MB" -f ($sys1.Size / 1MB))
$L1 = CMount $d1 $sys1.Offset; $E1 = CMount $d1 $esp1.Offset; $R1 = CMount $d1 $rec1.Offset
Log "  target letters: Windows=$L1 EFI=$E1 recovery=$R1"
$vs = if ($L1) { (Get-Volume -DriveLetter $L1).Size } else { 0 }
Result 'clone: NTFS file system extended to the grown partition' ($vs -gt 2950MB) ("{0:N0} MB" -f ($vs / 1MB))
$d = if ($L1) { Compare-Object $hP (CHash "${L1}:\data") } else { @(1) }
Result 'clone: Windows partition files identical (VSS copy, used blocks only)' ($L1 -and $d.Count -eq 0) "files=$($hP.Count) diff=$(@($d).Count)"
$d = if ($E1) { Compare-Object $hO (CHash "${E1}:\data") } else { @(1) }
Result 'clone: EFI partition files identical' ($E1 -and $d.Count -eq 0)
$hR1 = if ($R1) { @(CHash "${R1}:\Recovery") } else { @() }
Result 'clone: recovery partition files identical' ($R1 -and $hR1.Count -eq $hR.Count -and (Compare-Object $hR $hR1).Count -eq 0)
if ($L1) { $c = Run 'chkdsk.exe' @("${L1}:"); Result 'clone: chkdsk clean on the grown Windows partition' ($c.code -eq 0) } else { Result 'clone: chkdsk clean on the grown Windows partition' $false }
$bcd = if ($E1) { "${E1}:\EFI\Microsoft\Boot\BCD" } else { '' }
$b = if ($bcd -and (Test-Path $bcd)) { Run 'bcdedit.exe' @('/store', $bcd, '/enum', 'osloader') } else { @{ out = '' } }
Result 'clone: boot fixed - bcdboot wrote a new BCD with a Windows loader on the EFI partition' ($bcd -and (Test-Path "${E1}:\EFI\Microsoft\Boot\bootmgfw.efi") -and $b.out -match 'winload\.efi') 
$mv = if ($L1) { CMountedDev $L1 '\DosDevices\P:' } else { $null }
$want = [byte[]]([Text.Encoding]::ASCII.GetBytes('DMIO:ID:') + ([Guid]"$($sys1.Guid)").ToByteArray())
Result 'clone: cloned Windows finds its system drive on the new partition (MountedDevices)' ($mv -ne $null -and ([BitConverter]::ToString($mv) -eq [BitConverter]::ToString($want))) $(if ($mv) { [BitConverter]::ToString($mv) } else { 'no value' })
Result 'clone: source disk untouched' ((Compare-Object $hP (CHash 'P:\data')).Count -eq 0 -and (CParts $dS).Count -eq $nSrc -and ((CParts $dS) | ForEach-Object { $_.Size }) -join ',' -eq (($srcParts | ForEach-Object { $_.Size }) -join ','))
foreach ($l in $L1, $E1, $R1) { if ($l) { & mountvol.exe "${l}:" /D 2>$null | Out-Null } }

# ---- clone onto a SMALLER disk: the Windows partition shrinks (its used data sits low), everything else fits
$d2 = NewBlankVhd "$vdir\clsmall.vhdx" 2800
$r = Run $sk @('clone', "$dS", "$d2", '--yes') $null 1200
Result 'clone onto a smaller disk (used data fits)' ($r.code -eq 0 -and $r.out -match 'shrink')
Start-Sleep 3
$p2 = CParts $d2
$p2 | ForEach-Object { Log "  small target part $($_.PartitionNumber): $($_.Type) offset $([math]::Round($_.Offset/1MB)) MB size $([math]::Round($_.Size/1MB)) MB" }
$sys2 = CByType $p2 $T_BAS
$L2 = if ($sys2) { CMount $d2 $sys2.Offset } else { $null }
$vs2 = if ($L2) { (Get-Volume -DriveLetter $L2).Size } else { 0 }
Result 'clone: smaller target - Windows volume shrunk to fit' ($p2.Count -eq $nSrc -and $sys2.Size -lt (CByType $srcParts $T_BAS).Size -and $vs2 -gt 1500MB -and $vs2 -lt $sys2.Size) ("{0:N0} MB" -f ($vs2 / 1MB))
$d = if ($L2) { Compare-Object $hP (CHash "${L2}:\data") } else { @(1) }
Result 'clone: smaller target - files identical' ($L2 -and $d.Count -eq 0) "diff=$(@($d).Count)"
if ($L2) { $c = Run 'chkdsk.exe' @("${L2}:"); Result 'clone: smaller target - chkdsk clean' ($c.code -eq 0); & mountvol.exe "${L2}:" /D 2>$null | Out-Null } else { Result 'clone: smaller target - chkdsk clean' $false }

# ---- source 2: MBR disk like a BIOS PC (one active NTFS Windows partition): BIOS boot fix + MBR boot code
$srcM = "$vdir\clmbr.vhdx"
DiskPart @("create vdisk file=`"$srcM`" maximum=1200 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary size=900", "format fs=ntfs label=SKMBR quick", "active", "assign letter=Q") | Out-Null
New-Item -ItemType Directory -Force 'Q:\data' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 120 | Copy-Item -Destination 'Q:\data' -ErrorAction SilentlyContinue
$okWinM = CFakeWindows 'Q' 'Q'
$hQ = CHash 'Q:\data'
$dM = (Get-Disk | Where-Object { $_.Location -eq $srcM } | Select-Object -First 1).Number
$dM2 = NewBlankVhd "$vdir\clmbr2.vhdx" 1600
$r = Run $sk @('clone', "$dM", "$dM2", '--yes') $null 900
Result 'clone: MBR / BIOS disk onto a bigger disk' ($okWinM -and $r.code -eq 0 -and $r.out -match 'bcdboot' -and $r.out -match 'MBR boot code copied')
Start-Sleep 3
$pm = CParts $dM2; $diskM = Get-Disk -Number $dM2
Result 'clone: MBR target - active partition, grown, new disk signature' ($diskM.PartitionStyle -eq 'MBR' -and $pm.Count -eq 1 -and $pm[0].IsActive -and $pm[0].Size -gt 1400MB -and $diskM.Signature -ne (Get-Disk -Number $dM).Signature)
$LM = if ($pm.Count -ge 1) { CMount $dM2 $pm[0].Offset } else { $null }
$d = if ($LM) { Compare-Object $hQ (CHash "${LM}:\data") } else { @(1) }
Result 'clone: MBR target - files identical' ($LM -and $d.Count -eq 0)
Result 'clone: MBR target - BIOS boot files (bootmgr + \Boot\BCD) written by bcdboot' ($LM -and (Test-Path "${LM}:\bootmgr") -and (Test-Path "${LM}:\Boot\BCD"))
$s0 = CSector0 $dM; $t0b = CSector0 $dM2
Result 'clone: MBR boot code (first 440 bytes) copied from the source' ($s0 -and $t0b -and ([BitConverter]::ToString($s0, 0, 440) -eq [BitConverter]::ToString($t0b, 0, 440)))
$mvm = if ($LM) { CMountedDev $LM '\DosDevices\Q:' } else { $null }
$wantM = [byte[]]([BitConverter]::GetBytes([uint32]$diskM.Signature) + [BitConverter]::GetBytes([uint64]$pm[0].Offset))
Result 'clone: MBR target - MountedDevices = new signature + offset' ($mvm -ne $null -and ([BitConverter]::ToString($mvm) -eq [BitConverter]::ToString($wantM)))
if ($LM) { & mountvol.exe "${LM}:" /D 2>$null | Out-Null }

# ---- the real Windows disk of this runner: plan only (dry run) onto a 1 TB virtual disk and onto the tiny one
$dB = NewBlankVhd "$vdir\cl1tb.vhdx" 1048576
$r = Run $sk @('clone', "$dC", "$dB", '--dryrun') $null 900
Result 'clone --dryrun of the running Windows disk onto a 1 TB disk: plan OK (Windows found, boot fix planned)' ($r.code -eq 0 -and $r.out -match 'Windows' -and $r.out -match 'Boot fix: bcdboot')
$r = Run $sk @('clone', "$dC", "$d3", '--dryrun') $null 900
Result 'clone --dryrun of the running Windows disk onto 400 MB: refused (exit 31)' ($r.code -eq 31)

# ---- GUI: Clone disk button in the Stores dialog, English + Arabic (from the GUI selftest logs of the smoke section)
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $gl = "$logs\gui-selftest-$gx.txt"; $t = if (Test-Path $gl) { Get-Content $gl -Raw } else { '' }
    Result "GUI $gx : Clone disk button EN + AR" (([regex]::Matches($t, 'PASS\s+0\.6: Stores dialog - Clone disk button')).Count -eq 2)
}
foreach ($f in 'clsrc','cltiny','clbig','clsmall','clmbr','clmbr2','cl1tb') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
