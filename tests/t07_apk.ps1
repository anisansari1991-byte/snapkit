# ---------------------------------------------------------------- 0.7 feature 3: Android apps <-> Windows engine
# Standalone (needs only the smoke section). The two Android apps' licence code (android/common, the same Java source that
# is inside the APKs) runs here on the runner's desktop Java as out-android\skcore-cli.jar (built by the CI android job).
# Keys made by that code must activate in the TEST engine (TEST master key from tests/keys), the distributor quota must hold,
# and changed / rolled-back phone data must be refused. Fake motherboards: SK_LIC_TEST_SMBIOS like t07_license.ps1.
Log "---- 0.7 F3: Android apps (phone licence code) <-> Windows engine ----"
$ad = "$vdir\apk"; Remove-Item $ad -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $ad | Out-Null
$jar = Join-Path $root 'out-android\skcore-cli.jar'
$java = 'java.exe'
foreach ($h in $env:JAVA_HOME_17_X64, $env:JAVA_HOME_21_X64, $env:JAVA_HOME) { if ($h -and (Test-Path (Join-Path $h 'bin\java.exe'))) { $java = Join-Path $h 'bin\java.exe'; break } }
function J([string[]]$a) { return Run $java (@('-jar', $jar) + $a) }
function Line($r, $pat) { return [string]($r.out -split "`n" | Where-Object { $_ -match $pat } | Select-Object -First 1) }
$master = Join-Path $root 'tests\keys\test-license-master-private.txt'
$mpub = (Get-Content (Join-Path $root 'src\sk_build.h') | Select-String 'define SK_TEST_LIC_PUBKEY_HEX +"([0-9a-f]{128})"').Matches[0].Groups[1].Value
$env:SK_LIC_TEST_BYPASS = '0'
$atags = @()
function ATag($t) { $script:atags += $t; $env:SK_LIC_TEST_TAG = $t; Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue }
function ATsv() { $r = Run $sk @('license', 'status', '--tsv'); $f = ($r.out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1) -split "`t"; return ,$f }
function ABoard($n) { $env:SK_LIC_TEST_SMBIOS = "$ad\$n.bin"; $env:SK_LIC_TEST_DISKSERIAL = "DISK-$n" }
function AReq() { $r = Run $sk @('license', 'request'); if ($r.out -match 'Request code: ([A-Z2-7-]+)') { return $Matches[1] }; return '' }
function AFlip($key, $idx) { $c = ($key -replace '^SK1-', '') -replace '-', ''; $ch = if ($c[$idx] -eq 'A') { 'B' } else { 'A' }; return 'SK1-' + $c.Substring(0, $idx) + $ch + $c.Substring($idx + 1) }
function ASmbios($path, [byte[]]$uuid, $serial) {
    $b = [System.Collections.Generic.List[byte]]::new()
    function Strs($list, [string[]]$s) { foreach ($x in $s) { $list.AddRange([Text.Encoding]::ASCII.GetBytes($x)); $list.Add(0) }; $list.Add(0) }
    $t1 = [byte[]]::new(27); $t1[0] = 1; $t1[1] = 27; $t1[4] = 1; $t1[5] = 2; $t1[6] = 3; $t1[7] = 4; [Array]::Copy($uuid, 0, $t1, 8, 16)
    $b.AddRange($t1); Strs $b @('SnapKitApk', 'PC', '1.0', "SYS-$serial")
    $t2 = [byte[]]::new(15); $t2[0] = 2; $t2[1] = 15; $t2[4] = 1; $t2[5] = 2; $t2[6] = 3; $t2[7] = 4
    $b.AddRange($t2); Strs $b @('BoardMaker', 'APK-BOARD', '1.0', "BRD-$serial")
    $t4 = [byte[]]::new(26); $t4[0] = 4; $t4[1] = 26; [Array]::Copy([byte[]](0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08), 0, $t4, 8, 8)
    $b.AddRange($t4); $b.Add(0); $b.Add(0)
    $b.AddRange([byte[]](127, 4, 0, 0)); $b.Add(0); $b.Add(0)
    [IO.File]::WriteAllBytes($path, $b.ToArray())
}
foreach ($i in 1..4) { ASmbios "$ad\pc$i.bin" ([byte[]](($i * 20)..($i * 20 + 15))) "APK$i" }

# ---- 1. the phone code itself
$st = J @('selftest')
Result 'phone licence code (skcore-cli.jar, same source as the APKs): selftest on Windows Java' ((Test-Path $jar) -and $st.code -eq 0 -and $st.out -match 'Failures: 0 of') (Line $st 'Failures:')
$ms = J @('master-setup', '--phone', "$ad\m", '--pin', '246810', '--import', $master)
Result 'master app code: TEST master key imported (PIN-locked vault), public key = the engine''s TEST key' ($ms.code -eq 0 -and $ms.out -match "PUBLIC KEY: $mpub")

# ---- 2. distributor asks for credits, master signs a pack for that phone, distributor adds it
J @('dist-setup', '--phone', "$ad\d", '--pin', '135790', '--android-id', 'win-ci-phone') | Out-Null
$preq = Line (J @('dist-request', '--phone', "$ad\d", '--pin', '135790')) '^SKPREQ1-'
$pack = Line (J @('master-pack', '--phone', "$ad\m", '--pin', '246810', '--preq', $preq, '--dist', '9', '--quota', '3', '--first', '700000')) '^SKPACK1-'
$imp = J @('dist-import', '--phone', "$ad\d", '--pin', '135790', '--pack', $pack)
Result 'credit pack: distributor 9, 3 keys (serials 700000-700002), bound to the distributor phone, added' ($preq -and $pack -and $imp.code -eq 0 -and $imp.out -match 'added 3 keys, serials 700000-700002, distributor 9')

# ---- 3. keys for 3 PCs, the 4th is refused (quota)
$req = @{}; $key = @{}
$eds = @{ 1 = @('--edition', 'pro'); 2 = @('--edition', 'home', '--expires', '2027-12-31'); 3 = @('--edition', 'business') }
foreach ($i in 1..4) { ATag "apk$i"; ABoard "pc$i"; $req[$i] = AReq }
foreach ($i in 1..3) { $key[$i] = Line (J (@('dist-key', '--phone', "$ad\d", '--pin', '135790', '--request', $req[$i]) + $eds[$i])) '^SK1-' }
$k4 = J @('dist-key', '--phone', "$ad\d", '--pin', '135790', '--request', $req[4])
Result 'distributor app code: 3 keys made, the 4th refused - quota used up (exit 10)' ($key[1] -and $key[2] -and $key[3] -and $k4.code -eq 10 -and $req[1] -ne $req[2]) (Line $k4 'ERROR')
$again = J @('dist-key', '--phone', "$ad\d", '--pin', '135790', '--request', $req[1], '--edition', 'pro')
Result 'same customer code again: the same key is shown, no credit used' ($again.code -eq 0 -and (Line $again '^SK1-') -eq $key[1] -and $again.out -match 'reused')

# ---- 4. the engine activates the phone keys
$act = @{}
foreach ($i in 1..3) { ATag "apk$i"; ABoard "pc$i"; $a = Run $sk @('license', 'activate', $key[$i]); $act[$i] = @($a.code) + (ATsv) }
Result 'SnapKit activates phone key 1: licensed, serial 700000, distributor 9, Pro, no end date' ($act[1][0] -eq 0 -and $act[1][1] -eq 'licensed' -and $act[1][7] -eq '700000' -and $act[1][8] -eq '9' -and $act[1][6] -eq 'Pro' -and $act[1][9] -eq 'never') ($act[1] -join ' | ')
Result 'SnapKit activates phone key 2: serial 700001, Home, ends 2027-12-31' ($act[2][0] -eq 0 -and $act[2][1] -eq 'licensed' -and $act[2][7] -eq '700001' -and $act[2][6] -eq 'Home' -and $act[2][9] -match '2027') ($act[2] -join ' | ')
Result 'SnapKit activates phone key 3: serial 700002, Business' ($act[3][0] -eq 0 -and $act[3][1] -eq 'licensed' -and $act[3][7] -eq '700002' -and $act[3][6] -eq 'Business') ($act[3] -join ' | ')
ATag 'apk5'; ABoard 'pc1'
$x1 = Run $sk @('license', 'activate', $key[2]); $x2 = Run $sk @('license', 'activate', (AFlip $key[1] 300)); $x3 = Run $sk @('license', 'activate', (AFlip $key[1] 10))
Result 'SnapKit refuses: phone key of another PC (85), changed key signature (82), changed credit pack (82)' ($x1.code -eq 85 -and $x2.code -eq 82 -and $x3.code -eq 82) "$($x1.code) $($x2.code) $($x3.code)"

# ---- 5. master app's own key (distributor 1)
ATag 'apk4'; ABoard 'pc4'
$mk = Line (J @('master-key', '--phone', "$ad\m", '--pin', '246810', '--request', $req[4], '--edition', 'business')) '^SK1-'
$a = Run $sk @('license', 'activate', $mk); $f = ATsv
Result 'master app code: own key activates (distributor 1, serial 1, Business)' ($a.code -eq 0 -and $f[0] -eq 'licensed' -and $f[6] -eq '1' -and $f[7] -eq '1' -and $f[5] -eq 'Business') ($f -join ' | ')

# ---- 6. a pack from another master key
J @('genkey', "$ad\rogue.txt") | Out-Null
$rs = J @('master-setup', '--phone', "$ad\r", '--pin', '999888', '--import', "$ad\rogue.txt"); $rpub = if ($rs.out -match 'PUBLIC KEY: ([0-9a-f]{128})') { $Matches[1] } else { '' }
J @('dist-setup', '--phone', "$ad\d2", '--pin', '123123', '--android-id', 'win-ci-phone-2') | Out-Null
$preq2 = Line (J @('dist-request', '--phone', "$ad\d2", '--pin', '123123')) '^SKPREQ1-'
$rpack = Line (J @('master-pack', '--phone', "$ad\r", '--pin', '999888', '--preq', $preq2, '--dist', '66', '--quota', '5', '--first', '900000')) '^SKPACK1-'
$ri = J @('dist-import', '--phone', "$ad\d2", '--pin', '123123', '--pack', $rpack)
J @('dist-import', '--phone', "$ad\d2", '--pin', '123123', '--pack', $rpack, '--master-pub', $rpub) | Out-Null
ATag 'apk6'; ABoard 'pc1'
$rk = Line (J @('dist-key', '--phone', "$ad\d2", '--pin', '123123', '--request', $req[1], '--master-pub', $rpub)) '^SK1-'
$ra = Run $sk @('license', 'activate', $rk)
Result 'pack from another master key: the Key Maker refuses it (15); a key made from it anyway is refused by SnapKit (82)' ($rpub -and $ri.code -eq 15 -and $rk -and $ra.code -eq 82) "$($ri.code) $($ra.code)"

# ---- 7. counter tamper / rollback / data moved to another phone
Copy-Item "$ad\d" "$ad\dt" -Recurse -Force
$sb = [IO.File]::ReadAllBytes("$ad\dt\data\state.b"); $sb[$sb.Length - 20] = $sb[$sb.Length - 20] -bxor 1; [IO.File]::WriteAllBytes("$ad\dt\data\state.b", $sb)
$t1 = J @('dist-status', '--phone', "$ad\dt", '--pin', '135790')
J @('dist-setup', '--phone', "$ad\rb", '--pin', '555666', '--android-id', 'win-ci-rb') | Out-Null
$p3 = Line (J @('dist-request', '--phone', "$ad\rb", '--pin', '555666')) '^SKPREQ1-'
$pk3 = Line (J @('master-pack', '--phone', "$ad\m", '--pin', '246810', '--preq', $p3, '--dist', '10', '--quota', '2', '--first', '710000')) '^SKPACK1-'
J @('dist-import', '--phone', "$ad\rb", '--pin', '555666', '--pack', $pk3) | Out-Null
J @('dist-key', '--phone', "$ad\rb", '--pin', '555666', '--request', $req[1]) | Out-Null
Copy-Item "$ad\rb\data" "$ad\rb-backup" -Recurse -Force                     # backup taken with 1 credit left
J @('dist-key', '--phone', "$ad\rb", '--pin', '555666', '--request', $req[2]) | Out-Null
Remove-Item "$ad\rb\data" -Recurse -Force; Copy-Item "$ad\rb-backup" "$ad\rb\data" -Recurse -Force
$t2 = J @('dist-key', '--phone', "$ad\rb", '--pin', '555666', '--request', $req[3])
Copy-Item "$ad\d" "$ad\dm" -Recurse -Force; Set-Content "$ad\dm\androidid" 'another-phone' -NoNewline
$t3 = J @('dist-status', '--phone', "$ad\dm", '--pin', '135790')
$t4 = J @('dist-status', '--phone', "$ad\d", '--pin', '000000')
Result 'Key Maker data: changed byte -> refused (11), older copy put back -> refused (12), copied to another phone -> refused (11), wrong PIN (13)' ($t1.code -eq 11 -and $t2.code -eq 12 -and $t3.code -eq 11 -and $t4.code -eq 13) "$($t1.code) $($t2.code) $($t3.code) $($t4.code)"

# ---- cleanup
foreach ($tg in ($atags | Select-Object -Unique)) {
    Remove-Item "HKLM:\SOFTWARE\Classes\SnapKit.License$tg" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "$env:ProgramData\SnapKit\trial$tg.dat", "$env:ProgramData\SnapKitLicense\trial$tg.dat", "$env:ProgramData\SnapKitLicense\license$tg.txt" -Force -ErrorAction SilentlyContinue
    foreach ($m in @(Get-ChildItem 'S:\snapkit' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^sk-(trial|license)-[0-9a-f]{16}$tg\.(dat|txt)$" })) { $m.Attributes = 'Normal'; Remove-Item $m.FullName -Force }
}
foreach ($v in 'SK_LIC_TEST_TAG', 'SK_LIC_SHIFT_DAYS', 'SK_LIC_TEST_SMBIOS', 'SK_LIC_TEST_DISKSERIAL') { Remove-Item "Env:$v" -ErrorAction SilentlyContinue }
$env:SK_LIC_TEST_BYPASS = '1'
