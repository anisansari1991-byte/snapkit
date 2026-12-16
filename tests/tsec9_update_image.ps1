# sec fix 9 (follow-up to sec fixes 3-8) - dot-sourced by run-tests.ps1 (TSEC list, after the smoke check).
# SnapKitSetup /update must also bring the restore image (boot entry "SnapKit Restore", sources\boot.wim on the hidden
# SnapKit partition) up to the new engine + menus, otherwise the boot gate (H3), seal checks (H2), parser bounds (H6)
# and NTFS / path fixes (H7, M4) are missing at boot on updated PCs:
#  - real silent install (hidden SNAPSTORE partition + boot entry), then the image is turned into an OLD-style image
#    (old 0.4 engine from bin\, old text menu with "set /p", old version marker 0.6, no PC key, no note next to boot.wim);
#  - failure injection (SK_SETUP_TEST_IMGFAIL=mount, then =swap after the new image was written next to the old one):
#    exit 14, the old image byte-identical, nothing left over, the boot entry intact, plain EN + AR line, notice for the
#    window app;
#  - real /update: the image on the partition now holds the new engine / boot screen / menus / PC key / marker, the
#    boot entry still starts it, the note next to it matches, EN + AR line, Rescue USB notice;
#  - /refreshimage right after: nothing to do (the note says the image is current), image unchanged;
#  - a new Rescue USB (copy-boot) gets the new image; the window app shows the notices in English and Arabic.
Log "---- sec fix 9: /update refreshes the restore image"
$ud = "$vdir\sec9"
Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $ud | Out-Null
$setup = Join-Path $bin 'SnapKitSetup.exe'
$ip = "$env:ProgramFiles\SnapKit"
$note = "$env:ProgramData\SnapKit\restore-image.txt"
$engNew = (Get-FileHash (Join-Path $bin 'snapkit64.exe')).Hash.ToLower()
$bootNew = (Get-FileHash (Join-Path $bin 'skboot64.exe')).Hash.ToLower()
function Norm($p) { if (Test-Path -LiteralPath $p) { ((Get-Content -LiteralPath $p -Raw) -replace "`r", '') } else { '<missing>' } }
function WimHash($p) {   # .NET directly: paths on the hidden partition are \\?\Volume{...}\ paths
    try { $fs = [IO.File]::OpenRead($p); try { return ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($fs)) -replace '-', '').ToLower() } finally { $fs.Dispose() } } catch { return '' }
}
function ReadText($p) { try { return [IO.File]::ReadAllText($p) } catch { return '' } }
function MountWim($wim, $dir, [switch]$rw) {
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $dir | Out-Null
    $a = @('/Mount-Wim', "/WimFile:$wim", '/Index:1', "/MountDir:$dir"); if (-not $rw) { $a += '/ReadOnly' }
    return ((Run 'dism.exe' $a $null 900).code -eq 0)
}
function UnmountWim($dir, [switch]$commit) { Run 'dism.exe' @('/Unmount-Wim', "/MountDir:$dir", $(if ($commit) { '/Commit' } else { '/Discard' })) $null 900 | Out-Null }

# ---- test disk to protect (only one SNAPSTORE at a time: the smoke store S: is detached meanwhile)
$reS = Test-Path 'S:\'
foreach ($f in 'store','sys','usb','deploy','sec2','sec7','sec9') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
Remove-Item "$vdir\sec9.vhdx" -Force -ErrorAction SilentlyContinue
$G = [char[]]'GHIKLMNOP' | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1
$okG = NewVhd "$vdir\sec9.vhdx" 8192 'SEC9DATA' $G
New-Item -ItemType Directory -Force "${G}:\data" | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 60 | Copy-Item -Destination "${G}:\data" -ErrorAction SilentlyContinue
Result "sec9: test disk ${G}: to protect" $okG

# ---- A. real install (restore image built from WinRE, hidden SNAPSTORE partition, boot entry)
"[SnapKit]`r`nProtect=$G`r`nStore=hidden`r`nStoreGB=auto`r`nDailyTime=none`r`n" | Set-Content "$ud\sec9.ini" -Encoding ascii
$t0 = Get-Date
$r = Run $setup @('/silent', '/config', "$ud\sec9.ini", '/log', "$logs\sec9-setup.log") $null 1800
Result 'sec9: silent install succeeds' ($r.code -eq 0 -and (Test-Path "$ip\snapkit64.exe")) ("exit=$($r.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$guid = if (Test-Path "$ip\bootentry.txt") { (Get-Content "$ip\bootentry.txt" -Raw).Trim() } else { '' }
function EntryOk { if (-not $guid) { return $false }; $o = (Run 'bcdedit.exe' @('/enum', $guid, '/v')).out; return ($o -match [regex]::Escape($guid) -and $o -match '(?m)^device\s+ramdisk=\[[^\]]+\]\\sources\\boot\.wim' -and $o -match 'SnapKit Restore - by Anis Ansari') }
Result 'sec9: boot entry SnapKit Restore starts \sources\boot.wim' (EntryOk) "$guid"
$vol = Get-Volume | Where-Object FileSystemLabel -eq 'SNAPSTORE' | Select-Object -First 1
$wim = if ($vol) { Join-Path $vol.Path 'sources\boot.wim' } else { '' }
$mark = if ($vol) { Join-Path $vol.Path 'sources\snapkit-image.txt' } else { '' }
$m0 = if ($mark) { ReadText $mark } else { '' }
Result 'sec9: install writes the version note next to boot.wim (version, engine hash, boot.wim hash)' ($m0 -match '(?m)^SKIMG1' -and $m0 -match '(?m)^version=0\.7' -and $m0 -match "(?m)^engine=$engNew" -and $m0 -match "(?m)^wim=$(WimHash $wim)") ($m0 -replace "`r?`n", ' ')

# ---- B. turn it into an OLD-style image (as on a PC installed before this fix)
$okOld = $false
if ($wim -and [IO.File]::Exists($wim)) {
    [IO.File]::Copy($wim, "$ud\old.wim", $true)
    if (MountWim "$ud\old.wim" "$ud\m" -rw) {
        $s32 = "$ud\m\Windows\System32"
        $oldEng = Join-Path $root 'bin\snapkit64.exe'; if (-not (Test-Path $oldEng)) { $oldEng = Join-Path $bin 'snapkit32.exe' }
        Copy-Item $oldEng "$s32\snapkit.exe" -Force
        $menu = Get-Content "$s32\restore-menu.cmd" -Raw
        ("@echo off`r`nrem SnapKit OLD menu (before sec fix 3)`r`nset /p CH=Choice: `r`n" + $menu) | Set-Content "$s32\restore-menu.cmd" -Encoding ascii -NoNewline
        "SKIMG1`r`nversion=0.6`r`narch=64`r`nengine=$((Get-FileHash $oldEng).Hash.ToLower())`r`n" | Set-Content "$s32\snapkit-image.txt" -Encoding ascii -NoNewline
        Remove-Item "$s32\snapkit-pc.key" -Force -ErrorAction SilentlyContinue
        UnmountWim "$ud\m" -commit
        try { [IO.File]::Copy("$ud\old.wim", $wim, $true); [IO.File]::Delete($mark) } catch { Log "    old image copy: $($_.Exception.Message)" }
        $okOld = (WimHash $wim) -eq (WimHash "$ud\old.wim") -and -not [IO.File]::Exists($mark)
    }
}
$oldSha = WimHash $wim
Result 'sec9: old-style image in place (0.4 engine, set /p menu, version marker 0.6, no PC key, no note)' $okOld "$oldSha"
Remove-Item $note -Force -ErrorAction SilentlyContinue

# ---- C. failure injection: the old image must stay, byte-identical, with the boot entry intact
function Leftovers { if (-not $vol) { return 'no volume' }; try { @([IO.Directory]::GetFileSystemEntries((Join-Path $vol.Path 'sources')) | ForEach-Object { Split-Path $_ -Leaf } | Where-Object { $_ -ne 'boot.wim' }) -join ',' } catch { "error $($_.Exception.Message)" } }
$env:SK_SETUP_TEST_IMGFAIL = 'mount'
$u1 = Run $setup @('/update', '/log', "$logs\sec9-update-fail-mount.log") $null 1800
$env:SK_SETUP_TEST_IMGFAIL = 'swap'
$u2 = Run $setup @('/update', '/log', "$logs\sec9-update-fail-swap.log") $null 1800
Remove-Item Env:SK_SETUP_TEST_IMGFAIL
$lf = if (Test-Path "$logs\sec9-update-fail-swap.log") { Get-Content "$logs\sec9-update-fail-swap.log" -Raw -Encoding UTF8 } else { '' }
Result 'sec9: failure while opening the image -> exit 14, old image kept' ($u1.code -eq 14 -and (WimHash $wim) -eq $oldSha -and $u1.out -match 'could not be opened') "exit=$($u1.code)"
Result 'sec9: failure while swapping in the new image -> exit 14, the old image put back (byte-identical)' ($u2.code -eq 14 -and $u2.out -match 'previous restore system was put back' -and (WimHash $wim) -eq $oldSha) "exit=$($u2.code)"
Result 'sec9: after the failures: no boot.wim.new / .old / temp files left, boot entry intact' ((Leftovers) -eq '' -and (EntryOk)) "left=$(Leftovers)"
Result 'sec9: program files were still updated (engine = the built one)' ((Get-FileHash "$ip\snapkit64.exe").Hash.ToLower() -eq $engNew)
Result 'sec9: failure told in plain English + Arabic (console + log)' ($u2.out -match 'could NOT be updated - the previous one is kept and still works' -and $lf -match 'تعذّر تحديث نظام استعادة SnapKit')
$nf = if (Test-Path $note) { Get-Content $note -Raw } else { '' }
Result 'sec9: window app notice written: failed, with the reason' ($nf -match '(?m)^state=failed' -and $nf -match '(?m)^notice=1' -and $nf -match '(?m)^reason=.+') ($nf -replace "`r?`n", ' ')
Copy-Item $note "$ud\note-failed.txt" -Force -ErrorAction SilentlyContinue

# ---- D. real /update: the image gets the new engine, boot screen, menus, PC key and marker
$t0 = Get-Date
$u = Run $setup @('/update', '/log', "$logs\sec9-update.log") $null 1800
$lu = if (Test-Path "$logs\sec9-update.log") { Get-Content "$logs\sec9-update.log" -Raw -Encoding UTF8 } else { '' }
Result 'sec9: /update succeeds and refreshes the restore image' ($u.code -eq 0 -and $u.out -match 'SnapKit is updated' -and $u.out -match 'Restore system updated' -and $u.out -match 'made before version markers') ("exit=$($u.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$newSha = WimHash $wim
Result 'sec9: boot.wim on the SnapKit partition replaced, boot entry kept and intact, nothing left over' ($newSha -and $newSha -ne $oldSha -and $u.out -match "Boot entry \{[0-9a-fA-F-]+\} kept" -and (EntryOk) -and (Leftovers) -eq 'snapkit-image.txt') "left=$(Leftovers)"
$ok = $false; $info = ''
if ($newSha) {
    [IO.File]::Copy($wim, "$ud\new.wim", $true)
    if (MountWim "$ud\new.wim" "$ud\n") {
        $s32 = "$ud\n\Windows\System32"
        $he = WimHash "$s32\snapkit.exe"; $hb = WimHash "$s32\skboot.exe"
        $mn = Norm "$s32\restore-menu.cmd"; $mr = Norm (Join-Path $root 'winpe\restore-menu.cmd')
        $rs = Norm "$s32\rescue.cmd"; $rr = Norm (Join-Path $root 'winpe\rescue.cmd')
        $st = Norm "$s32\restore-start.cmd"; $sr = Norm (Join-Path $root 'winpe\restore-start.cmd')
        $im = Norm "$s32\snapkit-image.txt"; $wi = Norm "$s32\winpeshl.ini"
        Run "$ip\snapkit64.exe" @('pc-key', 'export', "$ud\pc.key") | Out-Null
        $hk = WimHash "$s32\snapkit-pc.key"; $hk2 = WimHash "$ud\pc.key"
        $info = "engine=$($he -eq $engNew) skboot=$($hb -eq $bootNew) menu=$($mn -eq $mr) rescue=$($rs -eq $rr) start=$($st -eq $sr) key=$($hk -and $hk -eq $hk2)"
        Result 'sec9: image holds the NEW engine and boot screen (SHA-256 = the built ones)' ($he -eq $engNew -and $hb -eq $bootNew) $info
        Result 'sec9: image holds the NEW text menu (no set /p), rescue menu and start script' ($mn -eq $mr -and $mn -notmatch 'set /p' -and $rs -eq $rr -and $st -eq $sr -and $wi -match 'restore-start\.cmd') $info
        Result "sec9: image holds this PC's key (= pc-key export)" ($hk -and $hk -eq $hk2)
        Result 'sec9: image marker says 0.7 with the new engine hash and the PC key hash (old 0.6 marker gone)' ($im -match '(?m)^version=0\.7' -and $im -match "(?m)^engine=$engNew" -and $im -match "(?m)^pckey=$hk2" -and $im -notmatch 'version=0\.6') ($im -replace "`n", ' ')
        UnmountWim "$ud\n"
        $ok = $true
    }
}
if (-not $ok) { Result 'sec9: refreshed image can be opened for the checks' $false }
$m1 = ReadText $mark
Result 'sec9: version note next to boot.wim updated (engine hash + new boot.wim hash)' ($m1 -match "(?m)^engine=$engNew" -and $m1 -match "(?m)^wim=$newSha") ($m1 -replace "`r?`n", ' ')
Result 'sec9: success told in plain English + Arabic, with the Rescue USB advice' ($u.out -match 'Restore system on this PC was updated too' -and $u.out -match 'Rescue USB, make it again' -and $lu -match 'تم تحديث نظام استعادة SnapKit' -and $lu -match 'Developed by Anis Ansari')
$nu = if (Test-Path $note) { Get-Content $note -Raw } else { '' }
Result 'sec9: window app notice written: updated, remake the Rescue USB' ($nu -match '(?m)^state=updated' -and $nu -match '(?m)^usb=remake' -and $nu -match '(?m)^notice=1') ($nu -replace "`r?`n", ' ')

# ---- E. /refreshimage right after: the note says the image is current -> nothing changes
$t0 = Get-Date
$rf = Run $setup @('/refreshimage') $null 900
Result 'sec9: /refreshimage on a current image: nothing to do, image unchanged' ($rf.code -eq 0 -and $rf.out -match 'already has SnapKit' -and (WimHash $wim) -eq $newSha) ("exit=$($rf.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)

# ---- F. a new Rescue USB gets the new image (make-rescue-usb.cmd copies it with copy-boot)
New-Item -ItemType Directory -Force "$ud\usb" | Out-Null   # copy-boot writes into an existing drive / folder (the USB's FAT32 part)
$rb = Run "$ip\snapkit64.exe" @('copy-boot', "$ud\usb")
Result 'sec9: Rescue USB builder output (copy-boot) = the refreshed image' ($rb.code -eq 0 -and (WimHash "$ud\usb\sources\boot.wim") -eq $newSha)

# ---- G. the window app shows the notices (EN + AR, credit) - real note files written by setup
foreach ($nfile in $note, "$ud\note-failed.txt") {
    $env:SK_SELFTEST_IMGNOTE = $nfile
    $gf = "$logs\gui-selftest-sec9-$(Split-Path $nfile -Leaf).txt"
    $gp = Start-Process (Join-Path $bin 'SnapKit.exe') -ArgumentList @('--selftest', "`"$gf`"") -PassThru
    if (-not $gp.WaitForExit(180000)) { try { $gp.Kill() } catch {} }
    Remove-Item Env:SK_SELFTEST_IMGNOTE
    $gt = if (Test-Path $gf) { Get-Content $gf -Raw -Encoding UTF8 } else { '' }
    ($gt -split "`r?`n") | Where-Object { $_ -match 'sec fix 9|image notice|failure' } | ForEach-Object { Log "    | $_" }
    Result "sec9: window app notice ($(Split-Path $nfile -Leaf)) in English + Arabic with the credit" ($gt -match '\b0 failure' -and ([regex]::Matches($gt, 'PASS\s+sec fix 9: restore system notice in plain words')).Count -eq 2)
}

# ---- clean up
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd"); Result 'sec9: uninstall after the test install' (-not (Test-Path "$ip\snapkit64.exe"))
DiskPart @("select vdisk file=`"$vdir\sec9.vhdx`"", "detach vdisk") | Out-Null
Remove-Item "$vdir\sec9.vhdx" -Force -ErrorAction SilentlyContinue
if ($reS) { ReattachVhd "$vdir\store.vhdx" 'S' | Out-Null }
Remove-Item $ud -Recurse -Force -ErrorAction SilentlyContinue
