# ---------------------------------------------------------------- self-repair of the program files (2026-12-24, Anis)
# Real Win10 32-bit test PC: a file-infector virus (Virut / Sality style) changed C:\Program Files\SnapKit\snapkit32.exe after
# setup: last section (.reloc) grown 39,424 -> 618,496 bytes and flagged RWX (0x42000040 -> 0xE2000040), 3 bytes patched in
# the code section, SizeOfImage + checksum changed. The self-check stopped SnapKit (87); now SnapKit repairs itself.
# The infected-like copies here are made from the clean installed files with the SAME kind of byte changes (harmless: the
# grown section is filled with random bytes that are never run, the 3 bytes are patched in the unused end of the code
# section) - the real sample is never used.
#  A. fresh install: sealed copies on the hidden store + %ProgramData%\SnapKit-Sealed (owner SYSTEM, read only), program
#     folder locked (owner SYSTEM, Administrators + Users read + run), status OK, installed window app selftest passes
#  B. infected-like engine 64 + 32-bit: the next start repairs it from the sealed copy, runs again, notice EN + AR,
#     logged (progfiles.log, license.log, audit) with old / new SHA-256, file hash = original
#  C. window app start repairs the ENGINE (test hook = what SnapKit.exe does at start); engine repairs the WINDOW APP and a
#     script; a file in use (running) is renamed aside + replaced, the aside copy is removed later
#  D. sealed copies changed too -> refused (87 + "/update", check 92); sealed copies missing -> 87 + "/update", check 91
#  E. SnapKitSetup /update with the locked folder: files replaced, sealed again, locked again; a SYSTEM task repairs too
#  F. restore system copy (simulated WinPE): repaired for this start from the sealed copy, told to refresh the image
#  G. two SnapKit partitions + full uninstall (/keep): uninstall works with the locked folder (folder + sealed copies gone),
#     "store-part find" (what a reinstall reuses) names the partition WITH the snapshots (gap from New 3)
Log "---- self-repair: changed program files are put back from the sealed copies ----"
$sr = "$vdir\sr"; Remove-Item $sr -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$sr\s", "$sr\pe" | Out-Null
$ip = "$env:ProgramFiles\SnapKit"; $ipe = "$ip\snapkit64.exe"; $ipe32 = "$ip\snapkit32.exe"; $igui = "$ip\SnapKit.exe"
$pds = "$env:ProgramData\SnapKit-Sealed"
$reS = Test-Path 'S:\'
foreach ($f in 'store','sys','usb','deploy','sec2','sec7','sec9','vw','ria','rib','sca','sra') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
Remove-Item "$vdir\sra.vhdx" -Force -ErrorAction SilentlyContinue
$free = @([char[]]'GHIJKLMNOPQRUVWXYZ' | Where-Object { -not (Test-Path "$($_):\") }); $G = $free[0]
Copy-Item (Join-Path $bin 'SnapKitSetup.exe') "$sr\s\SnapKitSetup.exe" -Force
[IO.File]::WriteAllBytes("$sr\s\boot.wim", [byte[]](1..64)); [IO.File]::WriteAllBytes("$sr\s\boot.sdi", [byte[]](1..64))
function SrHash($p) { if (Test-Path $p) { return (Get-FileHash $p -Algorithm SHA256).Hash } return 'missing' }
$H64 = SrHash (Join-Path $bin 'snapkit64.exe'); $H32 = SrHash (Join-Path $bin 'snapkit32.exe'); $HGUI = SrHash (Join-Path $bin 'SnapKit-x86.exe')
# the virus-like change (same kind as the sample): last section grown by 578,048 bytes + RWX, SizeOfImage + checksum changed,
# 3 bytes patched at the end of the code section (file slack after the code, never run)
function SrInfect($path) {
    $b = [IO.File]::ReadAllBytes($path); $len0 = $b.Length
    $pe = [BitConverter]::ToUInt32($b, 0x3C); $opt = $pe + 24
    $nsec = [BitConverter]::ToUInt16($b, $pe + 6); $optsz = [BitConverter]::ToUInt16($b, $pe + 20)
    $st = $opt + $optsz; $last = $st + 40 * ($nsec - 1)
    $salign = [BitConverter]::ToUInt32($b, $opt + 32)
    $va = [BitConverter]::ToUInt32($b, $last + 12); $raw = [BitConverter]::ToUInt32($b, $last + 16); $rawPtr = [BitConverter]::ToUInt32($b, $last + 20)
    $grow = 578048
    $newRaw = [uint32]($raw + $grow); $newVs = [uint32]($newRaw + 0x1000)
    [Array]::Copy([BitConverter]::GetBytes($newVs), 0, $b, $last + 8, 4)
    [Array]::Copy([BitConverter]::GetBytes($newRaw), 0, $b, $last + 16, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]3791650880), 0, $b, $last + 36, 4)
    $soi = [uint32]([Math]::Ceiling(($va + $newVs) / $salign) * $salign)
    [Array]::Copy([BitConverter]::GetBytes($soi), 0, $b, $opt + 56, 4)
    [Array]::Copy([BitConverter]::GetBytes([uint32](0x00334000 + ($len0 -band 0xFFF))), 0, $b, $opt + 64, 4)
    $tvs = [BitConverter]::ToUInt32($b, $st + 8); $traw = [BitConverter]::ToUInt32($b, $st + 16); $tptr = [BitConverter]::ToUInt32($b, $st + 20)
    $at = if ($traw -gt $tvs + 8) { $tptr + $tvs + 4 } else { $tptr + $traw - 3 }
    for ($i = 0; $i -lt 3; $i++) { $b[$at + $i] = $b[$at + $i] -bxor 0xA5 }
    $tail = New-Object byte[] $grow; (New-Object Random 4711).NextBytes($tail)
    $ok = ($rawPtr + $raw -eq $len0)
    $out = New-Object byte[] ($len0 + $grow); [Array]::Copy($b, $out, $len0); [Array]::Copy($tail, 0, $out, $len0, $grow)
    [IO.File]::WriteAllBytes($path, $out)
    return @{ ok = $ok; grew = $grow; flags = [BitConverter]::ToUInt32($out, $last + 36) }
}
# the folder is locked: a healthy SnapKit engine opens it for the test (like a virus running as administrator could), then locks it
function SrTamper($file, [scriptblock]$what) {
    $helper = if ($file -like '*snapkit64.exe') { $ipe32 } else { $ipe }
    Run $helper @('progfiles', 'unlock') | Out-Null
    $r = & $what
    Run $helper @('progfiles', 'lock') | Out-Null
    return $r
}
function SrAclOwner($p) { try { return (Get-Acl $p).Owner } catch { return '?' } }
function SrAdminsWrite($p) {   # does Administrators have any write-ish right on it?
    $rules = @((Get-Acl $p).Access | Where-Object { $_.IdentityReference -match 'Administrators' -and $_.AccessControlType -eq 'Allow' })
    return @($rules | Where-Object { $_.FileSystemRights -match 'Write|Modify|FullControl|Delete|ChangePermissions|TakeOwnership' }).Count -gt 0
}
function SrStores { Update-HostStorageCache -ErrorAction SilentlyContinue; @(Get-CimInstance Win32_Volume | Where-Object { $_.Label -eq 'SNAPSTORE' }) }
# run a block with the hidden store(s) given a temporary letter; returns what the block returns per store
function SrOnStores([scriptblock]$what) {
    $res = @()
    foreach ($v in SrStores) {
        $L = @([char[]]'KLMNOPQRUVWXYZ' | Where-Object { -not (Test-Path "$($_):\") })[0]
        & mountvol.exe "${L}:" $v.DeviceID | Out-Null; Start-Sleep 1
        try { $res += , (& $what "${L}:") } finally { & mountvol.exe "${L}:" /D | Out-Null }
    }
    return $res
}
function SrIcaclsOwn($f) { & takeown.exe /f $f /a | Out-Null; & icacls.exe $f /grant '*S-1-5-32-544:F' /c /q | Out-Null }   # like a virus running as administrator
function SrFlip($f) { $b = [IO.File]::ReadAllBytes($f); $b[$b.Length - 9] = $b[$b.Length - 9] -bxor 0x5A; [IO.File]::WriteAllBytes($f, $b) }

# ---- A. fresh install
DiskPart @("create vdisk file=`"$vdir\sra.vhdx`" maximum=9000 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary size=300", "format fs=ntfs label=SSYS quick",
           "create partition primary size=7000", "format fs=ntfs label=SDATA quick", "assign letter=$G") | Out-Null
Start-Sleep 2
New-Item -ItemType Directory -Force "${G}:\data" | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 20 | Copy-Item -Destination "${G}:\data" -ErrorAction SilentlyContinue
"[SnapKit]`r`nProtect=$G`r`nStore=hidden`r`nStoreGB=2`r`nDailyTime=none`r`n" | Set-Content "$sr\a.ini" -Encoding ascii
$env:SK_LIC_TEST_BYPASS = '1'
$r = Run "$sr\s\SnapKitSetup.exe" @('/silent', '/config', "$sr\a.ini", '/log', "$logs\sr-a.log") $null 1200
Result 'sr A1: fresh install exit 0, engines + window app installed, sealed copies made' ($r.code -eq 0 -and (Test-Path $ipe) -and (Test-Path $ipe32) -and (Test-Path $igui) -and $r.out -match 'Sealed clean copies of \d+ program files') "exit $($r.code)"
$man = Get-Content "$pds\manifest.txt" -Raw -ErrorAction SilentlyContinue
$sealedOk = (Test-Path "$pds\snapkit64.exe.sealed") -and (SrHash "$pds\snapkit64.exe.sealed") -eq $H64 -and (SrHash "$pds\snapkit32.exe.sealed") -eq $H32 -and (SrHash "$pds\SnapKit.exe.sealed") -eq $HGUI -and (Test-Path "$pds\uninstall.cmd.sealed")
$storeSealed = @(SrOnStores { param($L) (Test-Path "$L\SnapKit-Sealed\manifest.txt") -and (SrHash "$L\SnapKit-Sealed\snapkit32.exe.sealed") -eq $H32 })
Result 'sr A2: sealed copies (not .exe) = the original files, in %ProgramData%\SnapKit-Sealed AND on the hidden store partition, manifest names the program folder' ($sealedOk -and $man -match 'SNAPKIT-SEALED-1' -and $man -match [regex]::Escape("dir=$ip") -and @($storeSealed | Where-Object { $_ }).Count -ge 1) "store copies: $($storeSealed -join ',')"
Result 'sr A3: sealed copies: owner SYSTEM, Administrators read only' ((SrAclOwner $pds) -match 'SYSTEM' -and (SrAclOwner "$pds\snapkit64.exe.sealed") -match 'SYSTEM' -and -not (SrAdminsWrite $pds) -and -not (SrAdminsWrite "$pds\snapkit64.exe.sealed")) "$(SrAclOwner $pds)"
$probe = 'ok'; try { [IO.File]::WriteAllText("$ip\probe.txt", 'x') } catch { $probe = 'denied' }
$wr = 'ok'; try { $fs = [IO.File]::Open($ipe32, 'Open', 'ReadWrite', 'ReadWrite'); $fs.Close() } catch { $wr = 'denied' }
$us = @((Get-Acl $ip).Access | Where-Object { $_.IdentityReference -match 'Users' -and $_.FileSystemRights -match 'ReadAndExecute' })
Result 'sr A4: program folder locked: owner SYSTEM, Administrators + Users read + run only (an administrator program cannot add or change a file)' ((SrAclOwner $ip) -match 'SYSTEM' -and (SrAclOwner $ipe32) -match 'SYSTEM' -and -not (SrAdminsWrite $ip) -and -not (SrAdminsWrite $ipe32) -and $us.Count -ge 1 -and $probe -eq 'denied' -and $wr -eq 'denied') "owner $(SrAclOwner $ip) probe=$probe write=$wr"
$s0 = Run $ipe @('progfiles', 'status', '--tsv'); $s1 = Run $ipe @('progfiles', 'status')
Result 'sr A5: progfiles status: every file OK, folder locked, 2 sealed places' ($s0.code -eq 0 -and $s0.out -match "summary`tok" -and $s0.out -match "lock`tyes" -and $s0.out -match "summary`tok`t[^`t]*`t2" -and $s0.out -match "file`tSnapKit.exe`tok" -and $s1.out -match 'Program folder locked: yes') ''
$glog = "$logs\gui-selftest-sr.txt"
$p = Start-Process $igui -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
$gt = Get-Content $glog -Raw -ErrorAction SilentlyContinue
Result 'sr A6: installed window app (locked folder) selftest passes, self-repair strings EN + AR + About status line' ($p.ExitCode -eq 0 -and $gt -match '\b0 failure' -and $gt -match 'PASS  self-repair: notice EN \+ AR') "exit $($p.ExitCode)"

# ---- B. infected-like engines repair themselves at the next start
$env:SK_LIC_TEST_BYPASS = '0'; $env:SK_LIC_TEST_TAG = 'sr'
$inf = SrTamper $ipe { SrInfect $ipe }
$hInf = SrHash $ipe; $lenInf = (Get-Item $ipe).Length
Result 'sr B0: infected-like snapkit64.exe made like the sample (last section +578,048 bytes, RWX flags, 3 code bytes, header fields)' ($inf.ok -and $inf.flags -eq 3791650880 -and $hInf -ne $H64 -and $lenInf -eq (Get-Item (Join-Path $bin 'snapkit64.exe')).Length + 578048) "flags $('{0:X8}' -f $inf.flags) len $lenInf"
$b1 = Run $ipe @('license', 'status', '--tsv')
$st1 = ($b1.out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1)
Result 'sr B1: the changed 64-bit engine repaired itself at start: notice EN + AR, then the command ran (trial, not "changed"), file = original' ($b1.code -eq 0 -and $st1 -match '^trial' -and $b1.out -match 'changed by another program \(often a virus\) and repaired it\. Please scan this PC for viruses' -and $b1.out -match 'غالباً فيروس' -and (SrHash $ipe) -eq $H64) "exit $($b1.code) $st1"
$pl = Get-Content "$env:ProgramData\SnapKit\progfiles.log" -Raw -ErrorAction SilentlyContinue; $ll = Get-Content "$env:ProgramData\SnapKit\license.log" -Raw -ErrorAction SilentlyContinue
$au = Run $ipe @('audit', '200')
Result 'sr B2: logged with the old + new SHA-256 (progfiles.log, license.log, audit log)' ($pl -match [regex]::Escape("$ipe was changed (SHA-256 $($hInf.ToLower()))") -and $pl -match "SHA-256 $($H64.ToLower())" -and $ll -match 'program files: .*snapkit64\.exe was changed' -and $au.out -match 'progfiles\s+repaired\s+snapkit64\.exe old [0-9a-f]{64} new [0-9a-f]{64}') ''
$inf32 = SrTamper $ipe32 { SrInfect $ipe32 }
$b3 = Run $ipe32 @('license', 'status', '--tsv'); $st3 = ($b3.out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1)
Result 'sr B3: the case of the real PC - infected-like snapkit32.exe repaired itself at start, command ran, file = original' ($inf32.ok -and $b3.code -eq 0 -and $st3 -match '^trial' -and $b3.out -match 'often a virus' -and (SrHash $ipe32) -eq $H32) "exit $($b3.code)"
Result 'sr B4: after the repairs the program folder is locked again (owner SYSTEM)' ((SrAclOwner $ip) -match 'SYSTEM' -and -not (SrAdminsWrite $ip) -and (Run $ipe @('progfiles', 'status', '--tsv')).out -match "lock`tyes") ''

# ---- C. window app repairs the engine; engine repairs the window app, a script and a running file
SrTamper $ipe { SrInfect $ipe } | Out-Null
$tl = "$logs\gui-progfiles-sr.txt"
$p = Start-Process $igui -ArgumentList @('--test-progfiles', "`"$tl`"") -Wait -PassThru
$tt = Get-Content $tl -Raw -ErrorAction SilentlyContinue
Log "  window app start check: $($tt -replace "`r?`n", ' | ')"
Result 'sr C1: window app start repairs the ENGINE (not the damaged file itself), engine then finds everything OK, notice EN + AR' ($p.ExitCode -eq 0 -and $tt -match 'gui-engine=1' -and $tt -match 'repaired by the window app' -and $tt -match 'engine-rc=0' -and $tt -match 'notice=SnapKit found that one of its program files was changed' -and (SrHash $ipe) -eq $H64) "exit $($p.ExitCode)"
SrTamper $igui { SrInfect $igui } | Out-Null
$c2 = Run $ipe @('progfiles', 'check', '--repair', '--tsv')
Result 'sr C2: engine repairs the changed WINDOW APP (exit 90, row repaired, old + new SHA-256), file = original' ($c2.code -eq 90 -and $c2.out -match "file`tSnapKit.exe`trepaired" -and (SrHash $igui) -eq $HGUI) "exit $($c2.code)"
$hUn = SrHash "$ip\uninstall.cmd"
SrTamper "$ip\uninstall.cmd" { Add-Content "$ip\uninstall.cmd" "`r`ncertutil -addstore Root evil.cer`r`n" } | Out-Null
$c3 = Run $ipe @('progfiles', 'check', '--repair', '--tsv')
Result 'sr C3: a changed script (uninstall.cmd) is put back too' ($c3.code -eq 90 -and $c3.out -match "file`tuninstall.cmd`trepaired" -and (SrHash "$ip\uninstall.cmd") -eq $hUn) "exit $($c3.code)"
SrTamper $ipe32 { SrInfect $ipe32 } | Out-Null
$env:SK_PF_REPAIRED = '1'; $env:SK_PF_TEST_HOLD = '40'
$held = Start-Process $ipe32 -ArgumentList @('about') -PassThru -WindowStyle Hidden
Remove-Item Env:SK_PF_REPAIRED, Env:SK_PF_TEST_HOLD
Start-Sleep 3
$c4 = Run $ipe @('progfiles', 'check', '--repair', '--tsv')
$aside = @(Get-ChildItem $ip -Filter '*.damaged-*' -Force -ErrorAction SilentlyContinue)
Result 'sr C4: a changed engine that is RUNNING (in use) is renamed aside and replaced at once, file = original' (-not $held.HasExited -and $c4.code -eq 90 -and $c4.out -match "file`tsnapkit32.exe`trepaired" -and (SrHash $ipe32) -eq $H32 -and $aside.Count -ge 1) "exit $($c4.code) aside=$($aside.Count) running=$(-not $held.HasExited)"
$held | Wait-Process -Timeout 90 -ErrorAction SilentlyContinue
$c5 = Run $ipe @('progfiles', 'check', '--repair', '--tsv')
Result 'sr C5: when the old copy has ended, the next check removes the renamed damaged copy' ($c5.code -eq 0 -and @(Get-ChildItem $ip -Filter '*.damaged-*' -Force -ErrorAction SilentlyContinue).Count -eq 0) "exit $($c5.code)"

# ---- D. sealed copies changed too / missing -> the old stop + "/update"
SrIcaclsOwn "$pds\snapkit64.exe.sealed"; SrFlip "$pds\snapkit64.exe.sealed"
SrOnStores { param($L) if (Test-Path "$L\SnapKit-Sealed\snapkit64.exe.sealed") { SrIcaclsOwn "$L\SnapKit-Sealed\snapkit64.exe.sealed"; SrFlip "$L\SnapKit-Sealed\snapkit64.exe.sealed" } } | Out-Null
SrTamper $ipe { SrInfect $ipe } | Out-Null
$hInf = SrHash $ipe
$d1 = Run $ipe @('license', 'status'); $d2 = Run $ipe32 @('progfiles', 'check', '--repair', '--tsv')
Result 'sr D1: sealed copies changed too -> refused: the old stop (87) + why + "run SnapKitSetup.exe /update"; check exit 92; file NOT replaced' ($d1.code -eq 87 -and $d1.out -match 'not the original file from setup' -and $d1.out -match 'SnapKitSetup.exe /update' -and $d1.out -match 'changed too' -and $d2.code -eq 92 -and $d2.out -match "file`tsnapkit64.exe`tsealedbad" -and (SrHash $ipe) -eq $hInf) "exit $($d1.code) / $($d2.code)"
# back to the original + fresh sealed copies, then remove them all
Run $ipe32 @('progfiles', 'unlock') | Out-Null; Copy-Item (Join-Path $bin 'snapkit64.exe') $ipe -Force
$rs = Run $ipe @('progfiles', 'seal'); Run $ipe @('progfiles', 'lock') | Out-Null
Result 'sr D2: sealing again replaces changed sealed copies (both places)' ($rs.code -eq 0 -and (SrHash "$pds\snapkit64.exe.sealed") -eq $H64 -and ([regex]::Matches($rs.out, 'Sealed clean copies')).Count -eq 2) "exit $($rs.code)"
$un = Run $ipe32 @('progfiles', 'unseal')
SrTamper $ipe { SrInfect $ipe } | Out-Null
$d3 = Run $ipe @('license', 'status'); $d4 = Run $ipe32 @('progfiles', 'check', '--repair', '--tsv')
Result 'sr D3: no sealed copy -> the old stop (87) + "no sealed copy" + "run SnapKitSetup.exe /update"; check exit 91' (-not (Test-Path $pds) -and $d3.code -eq 87 -and $d3.out -match 'no sealed copy' -and $d3.out -match 'SnapKitSetup.exe /update' -and $d4.code -eq 91 -and $d4.out -match "file`tsnapkit64.exe`tnosealed") "exit $($d3.code) / $($d4.code)"

# ---- E. update + SYSTEM task with the locked folder
$env:SK_LIC_TEST_BYPASS = '1'
$u = Run "$sr\s\SnapKitSetup.exe" @('/update', '/log', "$logs\sr-update.log") $null 900
$s2 = Run $ipe @('progfiles', 'status', '--tsv')
Result 'sr E1: SnapKitSetup /update works with the locked folder: files replaced (changed engine = original again), sealed again, locked again' (($u.code -eq 0 -or $u.code -eq 14) -and $u.out -match 'SnapKit is updated' -and (SrHash $ipe) -eq $H64 -and (Test-Path "$pds\manifest.txt") -and (SrAclOwner $ip) -match 'SYSTEM' -and $s2.out -match "summary`tok" -and $s2.out -match "lock`tyes") "exit $($u.code) (14 = test image not refreshed)"
SrTamper $ipe32 { SrInfect $ipe32 } | Out-Null
$tn = 'SnapKit SR Test'
Run 'schtasks.exe' @('/create', '/f', '/tn', $tn, '/sc', 'once', '/st', '23:59', '/ru', 'SYSTEM', '/rl', 'HIGHEST', '/tr', "`"$ipe`" progfiles check --repair") | Out-Null
Run 'schtasks.exe' @('/run', '/tn', $tn) | Out-Null
for ($i = 0; $i -lt 30 -and (SrHash $ipe32) -ne $H32; $i++) { Start-Sleep 2 }
Run 'schtasks.exe' @('/delete', '/f', '/tn', $tn) | Out-Null
Result 'sr E2: a SYSTEM scheduled task (like the daily check) repairs a changed engine in the locked folder' ((SrHash $ipe32) -eq $H32 -and (SrAclOwner $ip) -match 'SYSTEM') ''

# ---- F. restore system copy (simulated WinPE: SK_LIC_TEST_PE=1, engine named snapkit.exe in another folder)
Copy-Item $ipe "$sr\pe\snapkit.exe" -Force; SrInfect "$sr\pe\snapkit.exe" | Out-Null
$env:SK_LIC_TEST_PE = '1'
$f1 = Run "$sr\pe\snapkit.exe" @('about')
Remove-Item Env:SK_LIC_TEST_PE
Result 'sr F1: restore-system copy of the engine changed -> repaired for this start from the sealed copy, told to refresh the restore system' ($f1.code -eq 0 -and $f1.out -match 'often a virus' -and $f1.out -match 'repaired for this start only' -and $f1.out -match '/refreshimage' -and (SrHash "$sr\pe\snapkit.exe") -eq $H64) "exit $($f1.code)"

# ---- G. two SnapKit partitions + full uninstall
$dn = (Get-Disk | Where-Object { $_.Location -eq "$vdir\sra.vhdx" } | Select-Object -First 1).Number
Resize-Partition -DriveLetter $G -Size ((Get-Partition -DriveLetter $G).Size - 800MB) -ErrorAction SilentlyContinue
DiskPart @("select disk $dn", "create partition primary size=700", "format fs=ntfs label=SNAPSTORE quick", "set id=27 override noerr") | Out-Null
Start-Sleep 2
foreach ($v in @(Get-CimInstance Win32_Volume | Where-Object { $_.Label -eq 'SNAPSTORE' -and $_.DriveLetter })) { & mountvol.exe $v.DriveLetter /D | Out-Null }
$g0 = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd", '/keep') $null 900
$leftSealed = @(SrOnStores { param($L) Test-Path "$L\SnapKit-Sealed" } | Where-Object { $_ })
Result 'sr G1: uninstall (keep snapshots) works with the locked folder: program folder + every sealed copy removed' ($g0.out -match 'SnapKit removed' -and -not (Test-Path $ip) -and -not (Test-Path $pds) -and $leftSealed.Count -eq 0) "folder left: $(Test-Path $ip) sealed left: $($leftSealed.Count)"
$fd = Run (Join-Path $bin 'snapkit64.exe') @('store-part', 'find', "${G}:", '--tsv')
$row = ($fd.out -split "`n" | Where-Object { $_ -match "^found`t" } | Select-Object -First 1)
$snaps = if ($row) { [int](($row -split "`t")[5]) } else { -1 }
Result 'sr G2: two SnapKit partitions, no boot entry (full reinstall): store-part find names the one WITH the snapshots (two stores gap of New 3)' (@(SrStores).Count -eq 2 -and $snaps -ge 1) "row: $row"

# clean up
$env:SK_LIC_TEST_BYPASS = '1'; Remove-Item Env:SK_LIC_TEST_TAG -ErrorAction SilentlyContinue
if (Test-Path "$ip\uninstall.cmd") { Run 'cmd.exe' @('/c', "$ip\uninstall.cmd", '/delete-snapshots') $null 900 | Out-Null }
if (Test-Path $pds) { Run (Join-Path $bin 'snapkit64.exe') @('progfiles', 'unseal') | Out-Null }
DiskPart @("select vdisk file=`"$vdir\sra.vhdx`"", "detach vdisk") | Out-Null
Remove-Item "$vdir\sra.vhdx" -Force -ErrorAction SilentlyContinue
if ($reS) { ReattachVhd "$vdir\store.vhdx" 'S' | Out-Null }
Remove-Item $sr -Recurse -Force -ErrorAction SilentlyContinue
