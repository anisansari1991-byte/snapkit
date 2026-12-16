# sec fix 10: "Trust this backup drive" button in the window app (Stores and disks) = snapkit store-register.
# Dot-sourced by run-tests.ps1 after the smoke check (which ran both GUIs' --selftest: the sec10 lines are checked here).
# A USB-style store is a folder with the snapkit.store marker (store-register takes "X:" or a folder); the GUI test hook
# SnapKit.exe --test-store-register <where> --log <f> runs the same engine call + exit-code messages as the button.
Log "---- sec fix 10: store-register from the GUI"
$s10 = "$vdir\sec10"; Remove-Item $s10 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $s10 | Out-Null
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$g.txt"
    $t = if (Test-Path $glog) { Get-Content $glog -Raw -Encoding UTF8 } else { '' }
    $sec = @(($t -split "`r?`n") | Where-Object { $_ -match 'sec10:' })
    Result "sec10: $g selftest - Trust button + messages in English and Arabic (RTL)" ($sec.Count -eq 4 -and @($sec | Where-Object { $_ -match '^PASS' }).Count -eq 4) ($sec -join ' | ')
}
$src = Get-Content (Join-Path $root 'src\gui.cpp') -Raw -Encoding UTF8
Result 'sec10: button text EN "Trust this backup drive" + Arabic in the string table' ($src -match 'S_TRUST_STORE, L"Trust this backup drive", L"[^"]*\p{IsArabic}')
function GuiReg($where, $name) {
    $f = "$logs\gui-storereg-$name.txt"
    Log "> $gui --test-store-register $where"
    $p = Start-Process $gui -ArgumentList @('--test-store-register', "`"$where`"", '--log', "`"$f`"") -PassThru
    if (-not $p.WaitForExit(120000)) { try { $p.Kill() } catch {}; $rc = -999 } else { $p.WaitForExit(); $rc = $p.ExitCode }
    $t = if (Test-Path $f) { Get-Content $f -Raw -Encoding UTF8 } else { '' }
    ($t -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Log "    | $_" }
    Log "    (exit $rc)"
    return @{ code = $rc; log = $t }
}
$pw = Run $sk @('password', 'status'); Log "  restore password set: $($pw.code -eq 0)"
$usb = "$s10\usb\snapkit"; New-Item -ItemType Directory -Force $usb | Out-Null
Copy-Item 'S:\snapkit\snapkit.store' "$usb\snapkit.store" -Force -ErrorAction SilentlyContinue
if (-not (Test-Path "$usb\snapkit.store")) { Set-Content "$usb\snapkit.store" 'SnapKit store' -Encoding ascii }
$r = GuiReg $usb 'ok'
$sig = "$usb\store.sig"
Result 'sec10: GUI action runs store-register on a USB-style store (exit 0, store.sig 96 bytes)' ($r.code -eq 0 -and (Test-Path $sig) -and (Get-Item $sig -Force).Length -eq 96) "exit=$($r.code)"
Result 'sec10: success message in English and Arabic' ($r.log -match 'EN: Done\. This PC now trusts' -and $r.log -match 'AR: تم\.' -and $r.log -match 'registered')
$r2 = GuiReg $usb 'again'
Result 'sec10: trusting the same drive again is fine (exit 0)' ($r2.code -eq 0)
$no = "$s10\notastore"; New-Item -ItemType Directory -Force $no | Out-Null
$r3 = GuiReg $no 'notstore'
Result 'sec10: a folder that is not a store -> exit 4 + plain message (EN + AR), nothing written' ($r3.code -eq 4 -and $r3.log -match 'EN: .*is not a SnapKit backup drive' -and $r3.log -match 'AR: .*\p{IsArabic}' -and -not (Test-Path "$no\store.sig"))
