# sec fix 27 - Arabic text for the new messages of the security fixes:
#  - GUI: chat id rule (sec fix 22, checked before the engine), refused reset code (sec fix 17), SYSTEM task refused for a
#    portable copy (sec fix 18) - English + Arabic (GUI selftest line "sec27:" in both languages, 64 + 32-bit GUI);
#  - setup: snapkit-deploy.ini ignored (sec fix 23) also told in Arabic.
# Dot-sourced by run-tests.ps1 (TSEC list). Reads the GUI selftest logs the smoke part wrote; setup runs /silent /dryrun.
Log "---- sec fix 27: Arabic text for the new security messages"
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$gx.txt"
    $t = if (Test-Path $glog) { Get-Content $glog -Raw -Encoding UTF8 } else { '' }
    $sec = @(($t -split "`r?`n") | Where-Object { $_ -match 'sec27:' })
    Result "sec27 A: $gx - chat id rule, refused reset code, schedule refusal texts (English + Arabic), chat id check" ($sec.Count -eq 2 -and @($sec | Where-Object { $_ -match '^PASS' }).Count -eq 2) ($sec -join ' | ')
}
$setup27 = Join-Path $bin 'SnapKitSetup.exe'; $d27 = 'C:\sk27-user'
Remove-Item $d27 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d27 | Out-Null
Copy-Item $setup27 "$d27\SnapKitSetup.exe" -Force; "[SnapKit]`r`nProtect=C`r`n" | Set-Content "$d27\snapkit-deploy.ini" -Encoding ascii -NoNewline
icacls "$d27\snapkit-deploy.ini" /setowner '*S-1-5-32-545' | Out-Null
$r27 = Run "$d27\SnapKitSetup.exe" @('/silent', '/dryrun') $null 300
$ar27 = $r27.out -match '\u0644\u0645 \u064A\u064F\u0633\u062A\u062E\u062F\u0645 \u0627\u0644\u0645\u0644\u0641 snapkit-deploy\.ini'
Result 'sec27 B: setup tells in English AND Arabic that a snapkit-deploy.ini not owned by an administrator was not used' ($r27.out -match 'snapkit-deploy\.ini next to SnapKitSetup\.exe NOT used' -and $r27.out -match 'not to an administrator' -and $ar27) (($r27.out -split "`n" | Select-String 'snapkit-deploy') -join ' | ')
Remove-Item $d27 -Recurse -Force -ErrorAction SilentlyContinue
