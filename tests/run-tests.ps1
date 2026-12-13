# SnapKit automated tests on a GitHub Actions Windows runner (runs as Administrator).
# Uses throw-away VHDX disks; never touches the runner's real data except a BCD entry in test 9.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
$bin  = Join-Path $root 'bin'
$logs = Join-Path $root 'logs'; New-Item -ItemType Directory -Force $logs | Out-Null
$sk   = Join-Path $bin 'snapkit64.exe'
$results = [System.Collections.Generic.List[string]]::new()

function Log($m) { $line = '[' + (Get-Date).ToString('HH:mm:ss') + '] ' + $m; Write-Host $line; Add-Content "$logs\all.log" $line }
function Result($name, $ok, $info='') { $s = if ($ok) {'PASS'} else {'FAIL'}; $results.Add("$s  $name  $info"); Log "==> $s : $name $info" }
function Run($exe, $argList, $stdin=$null) {
    Log "> $exe $argList"
    if ($stdin -ne $null) { $out = $stdin | & $exe @argList 2>&1 } else { $out = & $exe @argList 2>&1 }
    $code = $LASTEXITCODE
    $out | ForEach-Object { Log "    $_" }
    Log "    (exit $code)"
    return @{ code = $code; out = ($out -join "`n") }
}
function DiskPart([string[]]$lines) {
    $f = "$env:TEMP\dp_$([guid]::NewGuid()).txt"; $lines | Set-Content $f -Encoding ascii
    $r = Run 'diskpart.exe' @('/s', $f); Remove-Item $f; return $r
}
function NewVhd($path, $mb, $label, $letter) {
    DiskPart @("create vdisk file=`"$path`" maximum=$mb type=expandable", "attach vdisk", "convert gpt",
               "create partition primary", "format fs=ntfs label=$label quick", "assign letter=$letter") | Out-Null
    return (Test-Path "${letter}:\")
}
function HashTree($dir) {
    Get-ChildItem $dir -Recurse -File -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } |
      ForEach-Object { "{0}|{1}" -f $_.FullName.Substring(3), (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object
}

# ---------------------------------------------------------------- 1. environment
Log "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
Run 'reagentc.exe' @('/info') | Out-Null
Run 'bcdedit.exe' @('/enum','{current}') | Out-Null
$winre = Test-Path "$env:WINDIR\System32\Recovery\Winre.wim"
Log "Winre.wim in System32\Recovery: $winre"
Get-PSDrive -PSProvider FileSystem | ForEach-Object { Log "Drive $($_.Name): free $([math]::Round($_.Free/1GB,1)) GB" }
$vdir = if (Test-Path 'D:\') { 'D:\sktest' } else { 'C:\sktest' }
New-Item -ItemType Directory -Force $vdir | Out-Null
Result 'exe starts (usage)' ((Run $sk @()).out -match 'snapkit')

# ---------------------------------------------------------------- 2. test disks
$okT = NewVhd "$vdir\data.vhdx" 6144 'DATA' 'T'
$okS = NewVhd "$vdir\store.vhdx" 4096 'SNAPSTORE' 'S'
Result 'create test VHDs' ($okT -and $okS)
New-Item -ItemType Directory -Force 'T:\files\dll','T:\files\rand' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.dll" | Select-Object -First 600 | Copy-Item -Destination 'T:\files\dll' -ErrorAction SilentlyContinue
$rng = [System.Random]::new(42)
for ($i=0; $i -lt 40; $i++) { $b = New-Object byte[] (1MB + $rng.Next(0,4MB)); $rng.NextBytes($b); [IO.File]::WriteAllBytes("T:\files\rand\r$i.bin", $b) }
"hello snapkit" | Set-Content 'T:\files\note.txt'
$before = HashTree 'T:\'
Log "T: files hashed: $($before.Count)"

# ---------------------------------------------------------------- 3. create / list / verify
Run $sk @('volumes') | Out-Null
$t0 = Get-Date
$r = Run $sk @('create','T:','--store','auto','--keep','5','--desc','test base')
Result 'create T: snapshot' ($r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$r = Run $sk @('list','--store','auto');      Result 'list shows snapshot' ($r.code -eq 0 -and $r.out -match 'test base')
$r = Run $sk @('verify','1','--store','auto'); Result 'verify #1' ($r.code -eq 0)
Get-ChildItem 'S:\' -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { Log "store: $($_.FullName) $([math]::Round($_.Length/1MB,1)) MB" }

# ---------------------------------------------------------------- 4. damage, then restore
Get-ChildItem 'T:\files\dll' | Select-Object -First 300 | Remove-Item -Force
Remove-Item 'T:\files\rand\r1*.bin' -Force
"changed" | Set-Content 'T:\files\note.txt'
$b = New-Object byte[] 50MB; $rng.NextBytes($b); [IO.File]::WriteAllBytes('T:\junk.bin', $b)
$mid = HashTree 'T:\'
Result 'damage applied (sanity)' ((Compare-Object $before $mid).Count -gt 0)
$t0 = Get-Date
$r = Run $sk @('restore','1','--target','auto','--yes','--store','auto')
Result 'restore #1 to T:' ($r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Start-Sleep 3
$after = HashTree 'T:\'
$diff = Compare-Object $before $after
Result 'files identical after restore' ($diff.Count -eq 0 -and $after.Count -eq $before.Count) "before=$($before.Count) after=$($after.Count) diff=$($diff.Count)"
$diff | Select-Object -First 20 | ForEach-Object { Log "  diff: $($_.SideIndicator) $($_.InputObject)" }
$r = Run 'chkdsk.exe' @('T:'); Result 'chkdsk T: clean after restore' ($r.code -eq 0)

# ---------------------------------------------------------------- 5. restore by letter + rotation
$r = Run $sk @('restore','1','--target','T:','--yes','--store','auto'); Result 'restore with --target T:' ($r.code -eq 0)
Run $sk @('create','T:','--store','auto','--keep','2','--desc','second') | Out-Null
Run $sk @('create','T:','--store','auto','--keep','2','--desc','third') | Out-Null
$r = Run $sk @('list','--store','auto')
Result 'keep=2 rotation' (($r.out -notmatch 'test base') -and ($r.out -match 'third')) 
$r = Run $sk @('delete','1','--store','auto'); Result 'delete #1' ($r.code -eq 0)

# ---------------------------------------------------------------- 6. 32-bit build
$r = Run (Join-Path $bin 'snapkit32.exe') @('list','--store','auto')
Result 'snapkit32 list (WoW64)' ($r.code -eq 0)
$r = Run (Join-Path $bin 'snapkit32.exe') @('create','T:','--store','auto','--keep','3','--desc','x86')
Log "INFO: snapkit32 create on 64-bit Windows exit=$($r.code) (VSS from WoW64 is expected to be unsupported; setup uses snapkit64 there)"


# ---------------------------------------------------------------- 6b. 0.4: multi-drive, other-drive store, new-disk rescue
function SnapNum($out, $pattern) { $n = $null; foreach ($l in ($out -split "`n")) { if ($l -match $pattern -and $l -match '^\s*(\d+)\s') { $n = $Matches[1] } }; return $n }
function NewBlankVhd($path, $mb) {
    DiskPart @("create vdisk file=`"$path`" maximum=$mb type=expandable", "attach vdisk") | Out-Null
    Start-Sleep 2
    return (Get-Disk | Where-Object { $_.Location -eq $path } | Select-Object -First 1).Number
}
$r = Run $sk @('about'); Result 'credit shown (about)' ($r.out -match 'Developed by Anis Ansari' -and $r.out -match 'anis.ansari1991@gmail.com')
Result 'exe properties: company Anis Ansari' ((Get-Item $sk).VersionInfo.CompanyName -eq 'Anis Ansari')
$okV = NewVhd "$vdir\data2.vhdx" 2048 'DATA2' 'V'
New-Item -ItemType Directory -Force 'V:\f' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 150 | Copy-Item -Destination 'V:\f' -ErrorAction SilentlyContinue
$beforeV = HashTree 'V:\'
$r = Run $sk @('create','T:','V:','--store','auto','--keep','5','--desc','multi')
Result 'create T: + V: in one command' ($okV -and $r.code -eq 0 -and $r.out -match '2 drive\(s\): 2 ok')
$r = Run $sk @('list')
$nV = SnapNum $r.out 'V:.*multi'
Result 'list shows the V: snapshot' ($nV -ne $null)
Get-ChildItem 'V:\f' | Select-Object -First 80 | Remove-Item -Force
$r = Run $sk @('restore',"$nV",'--target','auto','--yes')
Start-Sleep 2
$afterV = HashTree 'V:\'
Result 'second drive V: restored identical' ($r.code -eq 0 -and (Compare-Object $beforeV $afterV).Count -eq 0) "files=$($afterV.Count)"

DiskPart @("create vdisk file=`"$vdir\fat.vhdx`" maximum=1024 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary", "format fs=fat32 label=FATUSB quick", "assign letter=K") | Out-Null
$r = Run $sk @('store-init','K:'); Result 'FAT32 drive refused as store' ((Test-Path 'K:\') -and $r.code -ne 0 -and $r.out -match 'NTFS')

$okE = NewVhd "$vdir\ext.vhdx" 10240 'USBHDD' 'E'
$r = Run $sk @('store-init','E:'); Result 'store-init E: (second disk)' ($okE -and $r.code -eq 0 -and (Test-Path 'E:\snapkit\snapkit.store'))
$r = Run $sk @('stores'); Result 'stores lists SNAPSTORE and E:' ((($r.out -split "`n") | Where-Object { $_ -match 'snapkit' }).Count -ge 2)
$r = Run $sk @('create','T:','--store','T:\x'); Result 'store on the protected drive itself refused' ($r.code -ne 0)
$beforeBM = HashTree 'T:\'
$r = Run $sk @('create','T:','--store','E:','--keep','3','--desc','baremetal')
Result 'snapshot T: to the other disk E:' ($r.code -eq 0 -and (Get-ChildItem 'E:\snapkit\T_*.ski').Count -ge 1)
$r = Run $sk @('list'); Result 'list merges all stores' ($r.out -match 'baremetal' -and $r.out -match 'multi')
$nBM = SnapNum $r.out 'baremetal'
$dE = (Get-Partition -DriveLetter E).DiskNumber
$r = Run $sk @('checkdisk',"$dE"); Result 'checkdisk refuses the disk holding snapshots' ($r.code -eq 11)
$dN = NewBlankVhd "$vdir\newdisk.vhdx" 8192
Log "blank disk number: $dN"
$r = Run $sk @('disks') | Out-Null
$env:SK_EXE = $sk; $env:SK_FW = 'UEFI'
$t0 = Get-Date
$r = Run 'cmd.exe' @('/c', (Join-Path $root 'winpe\rescue.cmd'), '/auto', "$nBM", "$dN")
Result 'rescue.cmd: restore onto a blank new disk' ($dN -ne $null -and $r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Remove-Item Env:SK_EXE, Env:SK_FW -ErrorAction SilentlyContinue
Start-Sleep 3
$np = Get-Partition -DiskNumber $dN -ErrorAction SilentlyContinue
$np | ForEach-Object { Log "  new disk part: $($_.PartitionNumber) $($_.Type) $([math]::Round($_.Size/1MB)) MB letter=$($_.DriveLetter)" }
$wl = ($np | Where-Object { $_.Type -eq 'Basic' -and $_.DriveLetter } | Select-Object -First 1).DriveLetter
if ($wl) {
    $afterBM = HashTree "${wl}:\"
    $d = Compare-Object $beforeBM $afterBM
    Result 'new disk: files identical to snapshot' ($d.Count -eq 0 -and $afterBM.Count -eq $beforeBM.Count) "files=$($afterBM.Count) diff=$($d.Count)"
    Result 'new disk: GPT + EFI partition' ((Get-Disk -Number $dN).PartitionStyle -eq 'GPT' -and ($np | Where-Object Type -eq 'System'))
    $vs = (Get-Volume -DriveLetter $wl).Size
    Result 'new disk: drive grown to full disk' ($vs -gt 7GB) ("{0:N1} GB" -f ($vs/1GB))
    $r = Run 'chkdsk.exe' @("${wl}:"); Result 'new disk: chkdsk clean' ($r.code -eq 0)
} else { Result 'new disk has a data partition' $false }
foreach ($f in 'newdisk','ext','fat','data2') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }

# ---------------------------------------------------------------- 7. full setup on a fresh disk
DiskPart @("select vdisk file=`"$vdir\store.vhdx`"", "detach vdisk") | Out-Null   # avoid two SNAPSTORE volumes
$okU = NewVhd "$vdir\sys.vhdx" 8192 'SYSDATA' 'Y'
New-Item -ItemType Directory -Force 'Y:\data' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 200 | Copy-Item -Destination 'Y:\data' -ErrorAction SilentlyContinue
$dSizeBefore = (Get-Partition -DriveLetter D -ErrorAction SilentlyContinue).Size
Run $sk @('volumes') | Out-Null
$t0 = Get-Date
# answers: protect Y, keep snapshots on hidden partition (1), store size = suggested default, no daily task, YES
$r = Run (Join-Path $bin 'SnapKitSetup.exe') @() "Y`r`n`r`n`r`nN`r`nYES`r`n`r`n"
Result 'setup banner shows credit' ($r.out -match 'Developed by Anis Ansari' -and $r.out -match 'anis.ansari1991@gmail.com')
Result 'SnapKitSetup.exe end-to-end on Y:' ($okU -and $r.code -eq 0) ("exit=$($r.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$bcd = Run 'bcdedit.exe' @('/enum','osloader')
Result 'boot entry "SnapKit Restore" exists' ($bcd.out -match 'SnapKit Restore')
Result 'boot entry shows "by Anis Ansari"' ($bcd.out -match 'SnapKit Restore - by Anis Ansari')
$arp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit' -ErrorAction SilentlyContinue
Result 'Apps list: publisher Anis Ansari + email' ($arp -and $arp.Publisher -eq 'Anis Ansari' -and $arp.Contact -eq 'anis.ansari1991@gmail.com') "$($arp.DisplayName) $($arp.DisplayVersion)"
Result 'drives.txt = Y:' ((Get-Content "$env:ProgramFiles\SnapKit\drives.txt" -ErrorAction SilentlyContinue) -match 'Y:')
Result 'Program Files\SnapKit installed' (Test-Path "$env:ProgramFiles\SnapKit\snapkit64.exe")
$r = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('list')
Result 'hidden SNAPSTORE found + first snapshot listed' ($r.code -eq 0 -and $r.out -match 'First snapshot')
Result 'first snapshot is of Y: (the chosen drive)' ($r.out -match 'Y:')
Result 'other drives untouched (D: same size)' ((Get-Partition -DriveLetter D -ErrorAction SilentlyContinue).Size -eq $dSizeBefore)
$v = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('volumes')
Result 'SNAPSTORE has no drive letter (hidden)' (-not ($v.out -match '(?m)^\s*[A-Z]:\s+SNAPSTORE'))
$r = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('verify','1'); Result 'verify first snapshot from hidden store' ($r.code -eq 0)
Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('volumes') | Out-Null
# inspect the restore image that setup built
$vol = (Get-Volume | Where-Object FileSystemLabel -eq 'SNAPSTORE' | Select-Object -First 1)
if ($vol) {
    $p = $vol.Path
    Log "SNAPSTORE path: $p"
    $wim = Join-Path $p 'sources\boot.wim'
    Result 'boot.wim + boot.sdi on SNAPSTORE' ((Test-Path -LiteralPath $wim) -and (Test-Path -LiteralPath (Join-Path $p 'boot\boot.sdi')))
    if (Test-Path -LiteralPath $wim) {
        Copy-Item -LiteralPath $wim "$vdir\check.wim"
        New-Item -ItemType Directory -Force "$vdir\mnt" | Out-Null
        Run 'dism.exe' @('/Mount-Wim',"/WimFile:$vdir\check.wim",'/Index:1',"/MountDir:$vdir\mnt",'/ReadOnly') | Out-Null
        $ok = (Test-Path "$vdir\mnt\Windows\System32\snapkit.exe") -and (Test-Path "$vdir\mnt\Windows\System32\restore-menu.cmd") -and (Test-Path "$vdir\mnt\Windows\System32\rescue.cmd")
        Result 'restore menu shows credit' ((Get-Content "$vdir\mnt\Windows\System32\restore-menu.cmd" -Raw) -match 'Developed by Anis Ansari')
        if (Test-Path "$vdir\mnt\Windows\System32\winpeshl.ini") { Get-Content "$vdir\mnt\Windows\System32\winpeshl.ini" | ForEach-Object { Log "  winpeshl.ini: $_" } }
        Result 'restore image contains snapkit.exe + menu + rescue' $ok
        Run 'dism.exe' @('/Unmount-Wim',"/MountDir:$vdir\mnt",'/Discard') | Out-Null
    }
} else { Result 'SNAPSTORE volume after setup' $false }
Run 'reagentc.exe' @('/info') | Out-Null

# ---------------------------------------------------------------- 8. Rescue USB (on a 20 GB virtual disk standing in for a USB HDD)
$skp = "$env:ProgramFiles\SnapKit\snapkit64.exe"
$dC = (Get-Partition -DriveLetter C).DiskNumber
$r = Run $skp @('checkdisk',"$dC",'--usb'); Result 'make-rescue safety: Windows disk refused' ($r.code -eq 14)
$dU = NewBlankVhd "$vdir\usb.vhdx" 20480
$r = Run $skp @('checkdisk',"$dU",'--usb'); Result 'make-rescue safety: non-USB disk refused without --fixed-ok' ($r.code -eq 15)
$t0 = Get-Date
$r = Run 'cmd.exe' @('/c', "$env:ProgramFiles\SnapKit\make-rescue-usb.cmd", "$dU", '--fixed-ok', '--yes', '--default-store')
Result 'make-rescue-usb.cmd' ($dU -ne $null -and $r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$rv = Get-Volume | Where-Object FileSystemLabel -eq 'SKRESCUE' | Select-Object -First 1
if ($rv -and $rv.DriveLetter) {
    $L = "$($rv.DriveLetter):"
    Get-ChildItem "$L\" -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 40 | ForEach-Object { Log "  usb: $($_.FullName) $($_.Length)" }
    Result 'rescue USB: boot.wim + boot.sdi' ((Test-Path "$L\sources\boot.wim") -and (Test-Path "$L\boot\boot.sdi"))
    Result 'rescue USB: UEFI boot file' (Test-Path "$L\EFI\Boot\bootx64.efi")
    foreach ($st in "$L\EFI\Microsoft\Boot\BCD", "$L\Boot\BCD") {
        if (Test-Path $st) {
            $b = Run 'bcdedit.exe' @('/store', $st, '/enum', 'all')
            $ok = ($b.out -match 'SnapKit Rescue - by Anis Ansari') -and ($b.out -match 'ramdisk=\[boot\]\\sources\\boot\.wim')
            $def = Run 'bcdedit.exe' @('/store', $st, '/enum', '{bootmgr}')
            Result "rescue USB BCD ($(Split-Path (Split-Path $st -Parent) -Leaf)): SnapKit Rescue ramdisk entry" $ok
        } else { Log "  (no $st)" }
    }
    $sv = Get-Volume | Where-Object FileSystemLabel -eq 'SNAPDATA' | Select-Object -First 1
    Result 'rescue USB: SNAPDATA store part' ($sv -and $sv.DriveLetter -and (Test-Path "$($sv.DriveLetter):\snapkit\snapkit.store"))
    $r = Run $skp @('stores'); Result 'SNAPDATA is the default store' ($r.out -match 'default')
} else { Result 'rescue USB volume SKRESCUE' $false }

# ---------------------------------------------------------------- summary
Log ""; Log "================ SUMMARY ================"
$results | ForEach-Object { Log $_ }
$results | Set-Content "$logs\summary.txt"
$fails = ($results | Where-Object { $_ -like 'FAIL*' }).Count
Log "Failures: $fails of $($results.Count)"
exit 0
