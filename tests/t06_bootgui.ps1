# ---------------------------------------------------------------- 0.6 feature 7: simple boot restore screen (skboot.exe)
# Standalone (needs only the smoke section). Checks: Win32/GDI-only build, headless selftest of every screen in English and
# Arabic (RTL) at 640x480 / 800x600 / 1024x768, Arabic font fallback, text-menu fallback of restore-start.cmd, a real
# restore through the screen's own buttons (test hook) on a test drive with progress + time left and the restore
# password (wrong + right), bring back deleted files (Arabic), copy files to another drive, and the screen inside the
# restore image that setup builds from the runner's WinRE (with the Arabic fonts).
Log "---- 0.6: boot restore screen (skboot) ----"
$bg64 = Join-Path $bin 'skboot64.exe'; $bg32 = Join-Path $bin 'skboot32.exe'
$bgDir = "$vdir\bootgui"; New-Item -ItemType Directory -Force $bgDir | Out-Null
function BgRun($exe, [string[]]$a, $timeoutSec = 900) {
    Log "> $exe $($a -join ' ')"
    $p = Start-Process $exe -ArgumentList $a -PassThru
    if (-not $p.WaitForExit($timeoutSec * 1000)) { try { $p.Kill() } catch {}; Log "    TIMEOUT"; return -999 }
    $p.WaitForExit(); Log "    (exit $($p.ExitCode))"; return $p.ExitCode
}
function BgLog($f) { if (Test-Path $f) { $t = Get-Content $f -Raw -Encoding UTF8; ($t -split "`r?`n") | Where-Object { $_ } | Select-Object -Last 400 | ForEach-Object { Log "    | $_" }; return $t } ; return '' }
function BgHash($dir) { Get-ChildItem $dir -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } | ForEach-Object { "{0}|{1}" -f $_.FullName.Substring(3), (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object }

# ---- 1. build: both exes, only kernel32/user32/gdi32 (+ C runtime), credit in the exe properties
Result 'boot screen: skboot64.exe + skboot32.exe built' ((Test-Path $bg64) -and (Test-Path $bg32))
foreach ($e in $bg64, $bg32) {
    $txt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($e))
    $bad = @('COMCTL32', 'comctl32', 'gdiplus', 'GDIPLUS', 'mscoree', 'MSCOREE', 'ole32.dll', 'OLE32.dll', 'SHELL32.dll', 'shell32.dll') | Where-Object { $txt.Contains($_) }
    Result "boot screen $(Split-Path $e -Leaf): Win32 + GDI only (no common controls, GDI+, .NET, COM, shell)" ($bad.Count -eq 0 -and $txt.Contains('USER32.dll') -and $txt.Contains('GDI32.dll')) ($bad -join ',')
    Result "boot screen $(Split-Path $e -Leaf): exe properties Anis Ansari, 0.6" ((Get-Item $e).VersionInfo.CompanyName -eq 'Anis Ansari' -and (Get-Item $e).VersionInfo.ProductVersion -eq '0.6')
}

# ---- 2. headless selftest: every screen, both languages, three screen sizes (64 + 32-bit)
foreach ($e in $bg64, $bg32) {
    $f = "$logs\skboot-selftest-$(Split-Path $e -LeafBase).txt"
    $rc = BgRun $e @('--selftest', "`"$f`"") 120
    $t = BgLog $f
    Result "boot screen $(Split-Path $e -Leaf) --selftest: all screens + controls, fit 640x480..1024x768, credit (0 failures)" ($rc -eq 0 -and $t -match '\b0 failure')
    Result "boot screen $(Split-Path $e -Leaf): Arabic layout right-to-left on every screen" ($t -match 'arabic available: yes' -and $t -match 'PASS  AR 800x600 home: layout direction right-to-left' -and $t -match 'PASS  AR 640x480 rescue: layout direction right-to-left' -and $t -match 'PASS  AR 800x600 confirm: Arabic text shown' -and $t -match 'PASS  every Arabic letter has a glyph')
    Result "boot screen $(Split-Path $e -Leaf): 640x480 screens fit (no overlap, inside, texts fit)" ($t -match 'PASS  EN 640x480 home: button and title texts fit' -and $t -match 'PASS  AR 640x480 home: button and title texts fit' -and $t -match 'PASS  AR 640x480 copy: no controls overlap' -and -not ($t -match 'FAIL  '))
}
$env:SK_BOOTGUI_NOARABIC = '1'
$f = "$logs\skboot-selftest-noarabic.txt"; $rc = BgRun $bg64 @('--selftest', "`"$f`"") 300; $t = BgLog $f
Remove-Item Env:SK_BOOTGUI_NOARABIC
Result 'boot screen: no Arabic font -> Arabic button off, stays English (never boxes)' ($rc -eq 0 -and $t -match 'arabic available: no' -and $t -match 'PASS  Arabic fallback: language button disabled' -and $t -match 'PASS  Arabic fallback: switching to Arabic is refused')

# ---- 3. restore-start.cmd: picture screen first, text menu as automatic fallback
$start = Join-Path $root 'winpe\restore-start.cmd'
$fake = "$bgDir\fake-menu.cmd"; $mark = "$bgDir\textmenu.txt"
"@echo off`r`necho TEXT MENU STARTED`r`necho started> `"$mark`"`r`n" | Set-Content $fake -Encoding ascii
function BgStart([hashtable]$envs) {
    Remove-Item $mark -ErrorAction SilentlyContinue
    $env:SK_MENU = $fake; $env:SK_ONCE = '1'; $env:SK_REBOOT = 'echo REBOOT-CALLED'; $env:SK_POWEROFF = 'echo POWEROFF-CALLED'
    foreach ($k in $envs.Keys) { Set-Item "Env:$k" $envs[$k] }
    $r = Run 'cmd.exe' @('/c', $start) $null 120
    foreach ($k in @('SK_MENU','SK_ONCE','SK_REBOOT','SK_POWEROFF') + @($envs.Keys)) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
    return $r
}
$r = BgStart @{ SK_BOOTGUI = $bg64; SK_BOOTGUI_FAIL = '99' }
Result 'restore-start: screen fails (code 99) -> text menu opens automatically' ($r.code -eq 13 -and (Test-Path $mark) -and $r.out -match 'could not start \(code 99\)')
$r = BgStart @{ SK_BOOTGUI = "$bgDir\missing-skboot.exe" }
Result 'restore-start: screen missing from the image -> text menu' ($r.code -eq 13 -and (Test-Path $mark))
$r = BgStart @{ SK_BOOTGUI = $bg64; SK_BOOTGUI_FAIL = '-1073741819' }
Result 'restore-start: screen crashes (access violation code) -> text menu' ($r.code -eq 13 -and (Test-Path $mark))
$r = BgStart @{ SK_BOOTGUI = $bg64; SK_BOOTGUI_FAIL = '10' }
Result 'restore-start: Restart on the screen -> wpeutil reboot, no text menu' ($r.code -eq 10 -and $r.out -match 'REBOOT-CALLED' -and -not (Test-Path $mark))
$r = BgStart @{ SK_BOOTGUI = $bg64; SK_BOOTGUI_FAIL = '11' }
Result 'restore-start: Turn off on the screen -> wpeutil shutdown' ($r.code -eq 11 -and $r.out -match 'POWEROFF-CALLED' -and -not (Test-Path $mark))
$m = Get-Content (Join-Path $root 'winpe\restore-menu.cmd') -Raw
Result 'text menu kept as fallback (restore, deleted files, new disk, new PC, password gate)' ($m -match 'restore %CH% --target auto' -and $m -match 'restore-deleted' -and $m -match 'rescue\.cmd' -and $m -match ':hwfix' -and $m -match ':pwgate')

# ---- 4. real restore through the screen (test hook clicks the real buttons) on a test drive, with password + progress
$BL = [char[]](75..82) | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1      # K..R
$okV = $BL -and (NewVhd "$bgDir\bgdata.vhdx" 2048 'BGDATA' $BL)
Result 'boot screen test drive' $okV "$BL"
if ($okV) {
    New-Item -ItemType Directory -Force "${BL}:\files\docs", "${BL}:\files\big" | Out-Null
    $rng = [System.Random]::new(7)
    for ($i = 0; $i -lt 28; $i++) { $b = New-Object byte[] (16MB); $rng.NextBytes($b); [IO.File]::WriteAllBytes("${BL}:\files\big\b$i.bin", $b) }
    for ($i = 0; $i -lt 40; $i++) { "document $i - SnapKit boot screen test" | Set-Content "${BL}:\files\docs\d$i.txt" }
    New-Item -ItemType Directory -Force "${BL}:\Users\Tester\Documents\Letters", "${BL}:\Users\Tester\Desktop", "${BL}:\Users\Public" | Out-Null
    for ($i = 0; $i -lt 12; $i++) { "letter $i" | Set-Content "${BL}:\Users\Tester\Documents\Letters\l$i.txt" }
    "my notes" | Set-Content "${BL}:\Users\Tester\Documents\notes.txt"; "shortcut" | Set-Content "${BL}:\Users\Tester\Desktop\todo.txt"
    $orig = BgHash "${BL}:\"
    $r = Run $sk @('create', "${BL}:", '--store', 'auto', '--desc', 'bootgui test')
    $l = Run $sk @('list', '--tsv')
    $num = $null; foreach ($row in ($l.out -split "`n")) { $c = $row -split "`t"; if ($c.Count -gt 4 -and $c[4] -eq 'bootgui test') { $num = $c[0] } }
    Result 'boot screen: snapshot of the test drive' ($r.code -eq 0 -and $num) "#$num"
    $pw = 'Gui-Pass-7'
    $r = Run $sk @('password', 'set', '--new', $pw); Result 'boot screen: restore password set for the test' ($r.code -eq 0)
    # damage
    Remove-Item "${BL}:\files\docs\d1*.txt" -Force; Remove-Item "${BL}:\files\big\b3.bin" -Force
    'changed' | Set-Content "${BL}:\files\docs\d2.txt"; $b = New-Object byte[] (30MB); $rng.NextBytes($b); [IO.File]::WriteAllBytes("${BL}:\junk.bin", $b)
    $dam = BgHash "${BL}:\"
    # wrong password: refused, drive untouched
    $f = "$logs\skboot-auto-wrongpw.txt"
    $rc = BgRun $bg64 @('--auto', "restore:${num}:wrong-password", '--log', "`"$f`"") 150; $t = BgLog $f
    Result 'boot screen: wrong restore password refused, nothing restored' ($rc -eq 20 -and $t -match 'PASSWORD check refused' -and -not ($t -match 'JOB ') -and ((Compare-Object $dam (BgHash "${BL}:\")).Count -eq 0))
    # right password: Restore my PC -> password -> pick -> confirm -> progress -> done
    $f = "$logs\skboot-auto-restore.txt"
    $t0 = Get-Date
    $rc = BgRun $bg64 @('--auto', "restore:${num}:$pw", '--log', "`"$f`"") 420; $t = BgLog $f
    $pcts = @([regex]::Matches($t, 'PROGRESS (\d+) \|') | ForEach-Object { [int]$_.Groups[1].Value })
    $up = $true; for ($i = 1; $i -lt $pcts.Count; $i++) { if ($pcts[$i] -lt $pcts[$i-1]) { $up = $false } }
    Result 'boot screen: password accepted, screens home -> password -> pick -> confirm -> progress -> done' ($rc -eq 0 -and $t -match 'PASSWORD check accepted' -and $t -match 'SCREEN pick' -and $t -match 'SCREEN confirm' -and $t -match 'SCREEN progress' -and $t -match 'SCREEN done' -and $t -match 'RESULT 0') ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
    Result 'boot screen: confirm text in plain words (drive + date)' ($t -match "AUTO confirm: Drive ${BL}: will go back to how it was on \d+ \w+ 20\d\d")
    Result 'boot screen: progress bar percent rises to 100 with time left shown' ($pcts.Count -ge 5 -and $up -and ($pcts | Measure-Object -Maximum).Maximum -eq 100 -and $t -match 'minute') "updates=$($pcts.Count)"
    Result 'boot screen: engine command restore <#> --target auto --yes' ($t -match "JOB restore $num --target auto --yes")
    Start-Sleep 2
    $after = BgHash "${BL}:\"
    Result 'boot screen: drive restored byte-identical' ((Compare-Object $orig $after).Count -eq 0) "files=$($after.Count)"
    # bring back deleted files, in Arabic
    Remove-Item "${BL}:\files\docs\d3*.txt" -Force
    'kept new' | Set-Content "${BL}:\files\docs\d4.txt"
    $f = "$logs\skboot-auto-deleted-ar.txt"
    $rc = BgRun $bg64 @('--lang', 'ar', '--auto', "deleted:${num}:$pw", '--log', "`"$f`"") 240; $t = BgLog $f
    Result 'boot screen (Arabic): bring back deleted files - preview then copy back' ($rc -eq 0 -and $t -match 'SCREEN delpreview ar' -and $t -match 'items=11' -and $t -match 'RESULT 0' -and $t -match 'SCREEN done ar')
    Result 'boot screen: deleted files back, existing file not overwritten' ((Test-Path "${BL}:\files\docs\d3.txt") -and (Test-Path "${BL}:\files\docs\d39.txt") -and ((Get-Content "${BL}:\files\docs\d4.txt") -eq 'kept new'))
    # copy files to another drive
    $dest = if (Test-Path 'D:\') { 'D:' } else { 'C:' }
    Get-ChildItem "$dest\SnapKit copy *" -Directory -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force
    $f = "$logs\skboot-auto-copy.txt"
    $rc = BgRun $bg64 @('--auto', "copy:${num}:${pw}:$dest\Users\Tester\Documents", '--log', "`"$f`"") 240; $t = BgLog $f
    $cd = Get-ChildItem "$dest\SnapKit copy *" -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
    $okC = $cd -and (Test-Path "$($cd.FullName)\Documents\notes.txt") -and ((Get-ChildItem "$($cd.FullName)\Documents\Letters" -File).Count -eq 12) -and ((Get-FileHash "$($cd.FullName)\Documents\Letters\l5.txt").Hash -eq (Get-FileHash "${BL}:\Users\Tester\Documents\Letters\l5.txt").Hash)
    Result 'boot screen: user folders offered in plain words (Tester - Desktop / Documents ..., Public skipped)' ($t -match 'folder \\Users\\Tester\\Documents = Tester' -and $t -match 'folder \\Users\\Tester\\Desktop' -and -not ($t -match 'folder \\Users\\Public'))
    Result 'boot screen: copy Documents to another drive (target drive list, files identical)' ($rc -eq 0 -and $t -match 'RESULT 0' -and $okC) "$($cd.FullName)"
    if ($cd) { Remove-Item $cd.FullName -Recurse -Force -ErrorAction SilentlyContinue }
    # clean up: password off, drive detached, snapshot deleted
    $env:SK_PASSWORD = 'hex:' + (([Text.Encoding]::UTF8.GetBytes($pw) | ForEach-Object { $_.ToString('x2') }) -join '')
    $r = Run $sk @('password', 'clear'); Result 'boot screen: test password cleared' ($r.code -eq 0)
    Run $sk @('delete', "$num", '--store', 'auto') | Out-Null
    Remove-Item Env:SK_PASSWORD
    DiskPart @("select vdisk file=`"$bgDir\bgdata.vhdx`"", 'detach vdisk') | Out-Null
}

# ---- 5. the screen inside the restore image setup builds from this PC's WinRE
$img = "$bgDir\img"
$t0 = Get-Date
$r = Run (Join-Path $bin 'SnapKitSetup.exe') @('/silent', '/buildimage', $img) $null 1500
Result 'setup /buildimage: restore image from WinRE' ($r.code -eq 0 -and (Test-Path "$img\boot.wim") -and (Test-Path "$img\boot.sdi")) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
if (Test-Path "$img\boot.wim") {
    $mnt = "$bgDir\mnt"; New-Item -ItemType Directory -Force $mnt | Out-Null
    Run 'dism.exe' @('/Mount-Wim', "/WimFile:$img\boot.wim", '/Index:1', "/MountDir:$mnt", '/ReadOnly') | Out-Null
    $s32 = "$mnt\Windows\System32"
    $ini = Get-Content "$s32\winpeshl.ini" -Raw -ErrorAction SilentlyContinue
    Log "  winpeshl.ini: $ini"
    Result 'restore image: skboot.exe + restore-start.cmd + text menu + engine' ((Test-Path "$s32\skboot.exe") -and (Test-Path "$s32\restore-start.cmd") -and (Test-Path "$s32\restore-menu.cmd") -and (Test-Path "$s32\snapkit.exe") -and (Test-Path "$s32\rescue.cmd"))
    Result 'restore image: starts restore-start.cmd (picture screen first)' ($ini -match 'restore-start\.cmd')
    $pe = [IO.File]::ReadAllBytes("$s32\skboot.exe"); $off = [BitConverter]::ToInt32($pe, 60); $mach = [BitConverter]::ToUInt16($pe, $off + 4)
    Result 'restore image: skboot.exe matches the image (64-bit)' ($mach -eq 0x8664) ('0x{0:x}' -f $mach)
    $fonts = @(Get-ChildItem "$s32\SnapKitFonts\*.ttf" -ErrorAction SilentlyContinue)
    Result 'restore image: Arabic-capable fonts added (SnapKitFonts)' ($fonts.Count -ge 1) (($fonts | ForEach-Object Name) -join ',')
    # run the copy that is inside the image: it loads those fonts privately
    $f = "$logs\skboot-selftest-image.txt"
    $rc = BgRun "$s32\skboot.exe" @('--selftest', "`"$f`"") 300; $t = BgLog $f
    Result 'restore image: its skboot.exe passes the selftest and loads the image fonts' ($rc -eq 0 -and $t -match '\b0 failure' -and $t -match 'private fonts loaded: [1-9]')
    Run 'dism.exe' @('/Unmount-Wim', "/MountDir:$mnt", '/Discard') | Out-Null
}
Remove-Item $img -Recurse -Force -ErrorAction SilentlyContinue
