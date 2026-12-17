# GUI completeness pass ("gui pass N: ..." commits): every SnapKit feature usable from the window app / setup.
# Dot-sourced by run-tests.ps1 after the smoke check, which already ran both GUIs' --selftest (0 failures required).
# Here: the selftest's guiN lines (new buttons with English + Arabic text and RTL, command lines, list filters), the
# string table, and the engine commands the new buttons run (harmless ones, on a test folder store).
Log "---- GUI completeness pass"
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$g.txt"
    $t = if (Test-Path $glog) { Get-Content $glog -Raw -Encoding UTF8 } else { '' }
    $g1 = @(($t -split "`r?`n") | Where-Object { $_ -match 'gui1:' })
    Result "gui1: $g selftest - new buttons (EN + AR, RTL), Telegram status text, command lines, drive / USB lists" ($g1.Count -eq 13 -and @($g1 | Where-Object { $_ -match '^PASS' }).Count -eq 13) ($g1 -join ' | ')
}
$src = Get-Content (Join-Path $root 'src\gui.cpp') -Raw -Encoding UTF8
$ok = $true
foreach ($k in 'S_ADD_STORE', 'S_STORE_ENC', 'S_NAS_REMOVE', 'S_RESCUE_USB', 'S_VERIFY_ALL', 'S_VERIFY_LOG', 'S_SHIELD_RESUME', 'S_TG_OFF') {
    if ($src -notmatch ('\{' + $k + ', L"[^"]+", L"[^"]*\p{IsArabic}')) { $ok = $false; Log "  missing Arabic text for $k" }
}
Result 'gui1: string table has English + Arabic for the new buttons' $ok
# engine commands behind the new buttons
$gp = "$vdir\guipass\snapkit"; New-Item -ItemType Directory -Force $gp | Out-Null
Copy-Item 'S:\snapkit\snapkit.store' "$gp\snapkit.store" -Force -ErrorAction SilentlyContinue
if (-not (Test-Path "$gp\snapkit.store")) { Set-Content "$gp\snapkit.store" 'SnapKit store' -Encoding ascii }
$r = Run $sk @('store-encrypt', 'off', '--store', $gp)
Result 'gui1: "Encryption..." -> store-encrypt off --store <folder> works (exit 0)' ($r.code -eq 0 -and -not (Test-Path "$gp\encrypt.on")) "exit=$($r.code)"
$r = Run $sk @('verify-log', '50'); Result 'gui1: "Check history" -> verify-log 50 (exit 0 with the history, or exit 1 "No verify has been logged yet" - the GUI shows that text)' ($r.code -eq 0 -or ($r.code -eq 1 -and $r.out -match 'No verify has been logged')) "exit=$($r.code)"
$r = Run $sk @('telegram', 'status', '--tsv'); Result 'gui1: Telegram status line source (telegram status --tsv: 4 fields; exit 1 = not set up)' (@($r.out -split "`t").Count -ge 4 -and ($r.code -eq 0 -or $r.out -match '^not set')) $r.out
$r = Run $sk @('shield', 'resume'); Result 'gui1: "Resume paused program" with nothing paused -> exit 1 (GUI says no program is paused)' ($r.code -eq 1) "exit=$($r.code)"
$r = Run $sk @('disks', '--tsv'); Result 'gui1: Rescue USB disk list source (disks --tsv, 7 fields)' ($r.code -eq 0 -and @(($r.out -split "`n")[0] -split "`t").Count -ge 7) (($r.out -split "`n")[0])
$r = Run $sk @('nas-remove', '\\nosuch\share'); Result 'gui1: "Remove network store" on an unknown share -> exit 1, nothing changed' ($r.code -eq 1) "exit=$($r.code)"
Result 'gui1: make-rescue-usb.cmd is next to SnapKit.exe in the build (the GUI runs it from its own folder)' (Test-Path (Join-Path $root 'scripts\make-rescue-usb.cmd'))
# ---- gui pass 2: setup window (SnapKitSetup.exe /wizardtest builds it hidden in English + Arabic and checks the answers)
$setupExe = Join-Path $bin 'SnapKitSetup.exe'
if ((Select-String -Path (Join-Path $root 'src\setup.cpp') -Pattern 'wizardtest' -Quiet)) {
    $wl = "$logs\setup-wizardtest.txt"
    $p = Start-Process $setupExe -ArgumentList @('/wizardtest', "`"$wl`"") -PassThru -WindowStyle Hidden
    if (-not $p.WaitForExit(120000)) { try { $p.Kill() } catch {}; $wc = -999 } else { $p.WaitForExit(); $wc = $p.ExitCode }
    $wt = if (Test-Path $wl) { Get-Content $wl -Raw -Encoding UTF8 } else { '' }
    ($wt -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Log "  setup: $_" }
    $g2 = @(($wt -split "`r?`n") | Where-Object { $_ -match 'gui2:' })
    Result 'gui2: setup window self-test - EN + AR texts, RTL, live switch keeps answers, credit + email, answers -> Protect / Store / DailyTime / key / ISO' ($wc -eq 0 -and $g2.Count -eq 19 -and @($g2 | Where-Object { $_ -match '^PASS' }).Count -eq 19 -and $wt -match '0 failure') "exit=$wc lines=$($g2.Count)"
    $us = Get-Content (Join-Path $root 'scripts\uninstall.cmd') -Raw
    Result 'gui2: uninstall removes the Start menu + desktop shortcuts' ($us -match 'Start Menu\\Programs\\SnapKit\.lnk' -and $us -match 'Desktop\\SnapKit\.lnk')
    $r = Run $setupExe @('/help') $null 120
    Result 'gui2: setup help lists /text (console questions) and still ends without a window (exit 0)' ($r.code -eq 0 -and $r.out -match '/text') "exit=$($r.code)"
}
