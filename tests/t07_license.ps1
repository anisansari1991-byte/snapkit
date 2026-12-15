# ---------------------------------------------------------------- 0.7 feature 1: licensing + 15-day trial
# Standalone (needs only the smoke section: T: data drive, S: store, snapshot 'test base').
# Keys: TEST master key (tests/keys) -> credit packs -> activation keys made with tools/sklicense. Fake motherboards come from
# raw SMBIOS tables written here (SK_LIC_TEST_SMBIOS), the disk serial from SK_LIC_TEST_DISKSERIAL, the clock from
# SK_LIC_SHIFT_DAYS - all test-only switches that a release build (real master key) ignores. Each scenario uses its own
# marker names (SK_LIC_TEST_TAG) so it starts from a clean PC.
Log "---- 0.7: licensing + trial ----"
$skl = Join-Path $bin 'sklicense.exe'
$ld = "$vdir\lic"; Remove-Item $ld -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $ld | Out-Null
$master = Join-Path $root 'tests\keys\test-license-master-private.txt'
$env:SK_LIC_TEST_BYPASS = '0'           # the rest of the suite runs with the bypass marker; this file tests the real gate
$tags = @()
function LTag($t) { $script:tags += $t; $env:SK_LIC_TEST_TAG = $t; Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue }
function LRun([string[]]$a, $exe = $sk) { return Run $exe $a }
function LTsv() { $r = LRun @('license', 'status', '--tsv'); $f = ($r.out -split "`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1) -split "`t"; return ,$f }
function LShift($d) { $env:SK_LIC_SHIFT_DAYS = "$d" }
function StoreHash() { Get-ChildItem 'S:\' -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch 'System Volume Information' } |
                       ForEach-Object { "{0}|{1}|{2}" -f $_.FullName, $_.Length, (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object }
# raw SMBIOS structure table: type 1 (system: serial, UUID), type 2 (board: product, serial), type 4 (CPU id), type 127
function Smbios($path, [byte[]]$uuid, $bbSerial, $sysSerial, $prod, [byte[]]$cpu) {
    $b = [System.Collections.Generic.List[byte]]::new()
    function Strs($list, [string[]]$s) { foreach ($x in $s) { $list.AddRange([Text.Encoding]::ASCII.GetBytes($x)); $list.Add(0) }; $list.Add(0) }
    $t1 = [byte[]]::new(27); $t1[0] = 1; $t1[1] = 27; $t1[4] = 1; $t1[5] = 2; $t1[6] = 3; $t1[7] = 4; [Array]::Copy($uuid, 0, $t1, 8, 16)
    $b.AddRange($t1); Strs $b @('SnapKitTest', 'PC', '1.0', $sysSerial)
    $t2 = [byte[]]::new(15); $t2[0] = 2; $t2[1] = 15; $t2[4] = 1; $t2[5] = 2; $t2[6] = 3; $t2[7] = 4
    $b.AddRange($t2); Strs $b @('BoardMaker', $prod, '1.0', $bbSerial)
    $t4 = [byte[]]::new(26); $t4[0] = 4; $t4[1] = 26; [Array]::Copy($cpu, 0, $t4, 8, 8)
    $b.AddRange($t4); $b.Add(0); $b.Add(0)
    $b.AddRange([byte[]](127, 4, 0, 0)); $b.Add(0); $b.Add(0)
    [IO.File]::WriteAllBytes($path, $b.ToArray())
}
$u1 = [byte[]](1..16); $u2 = [byte[]](101..116); $ff = [byte[]](@(255) * 16)
$cpu = [byte[]](0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x08)
Smbios "$ld\board1.bin" $u1 'BRD-111' 'SYS-111' 'Z390-ONE' $cpu
Smbios "$ld\board2.bin" $u2 'BRD-222' 'SYS-222' 'B450-TWO' $cpu
Smbios "$ld\board3.bin" ([byte[]](201..216)) 'BRD-333' 'SYS-333' 'H610-THREE' $cpu
Smbios "$ld\blank.bin" $ff 'To be filled by O.E.M.' 'Default string' 'Z390-BLANK' $cpu
function OnBoard($n, $disk = 'DISK-AAA') { $env:SK_LIC_TEST_SMBIOS = "$ld\$n.bin"; $env:SK_LIC_TEST_DISKSERIAL = $disk }
function ReqCode() { $r = LRun @('license', 'request'); if ($r.out -match 'Request code: ([A-Z2-7-]+)') { return $Matches[1] }; return '' }
function MakeKey([string[]]$a) { $r = Run $skl (@('key') + $a); $k = ($r.out -split "`n" | Where-Object { $_ -match '^SK1-' } | Select-Object -First 1); return [string]$k }
function Flip($key, $idx) {   # change one base32 character of the key body (pack: chars 1-246, key signature: chars 280-382)
    $c = ($key -replace '^SK1-', '') -replace '-', ''
    $ch = if ($c[$idx] -eq 'A') { 'B' } else { 'A' }
    return 'SK1-' + $c.Substring(0, $idx) + $ch + $c.Substring($idx + 1)
}
function GuiSelftest($exe, $state) {
    $env:SK_SELFTEST_LICENSE = $state
    $f = "$logs\gui-selftest-license-$(Split-Path $exe -LeafBase)-$state.txt"
    $p = Start-Process $exe -ArgumentList @('--selftest', "`"$f`"") -PassThru
    if (-not $p.WaitForExit(180000)) { try { $p.Kill() } catch {} }
    Remove-Item Env:SK_SELFTEST_LICENSE
    $t = if (Test-Path $f) { Get-Content $f -Raw -Encoding UTF8 } else { '' }
    ($t -split "`r?`n") | Where-Object { $_ -match '0\.7|failure' } | ForEach-Object { Log "    | $_" }
    return $t
}

# ---- 1. no private key material in anything shipped; only the public master key
$secret = @()
foreach ($kf in 'test-license-master-private.txt', 'test-reset-private.txt') {
    $lines = Get-Content (Join-Path $root "tests\keys\$kf") | Where-Object { $_ -match '^[0-9a-f]{64}$' }
    if ($lines.Count -ge 3) { $secret += $lines[2] }   # d = the private scalar
}
$shipped = 'snapkit32.exe', 'snapkit64.exe', 'SnapKit.exe', 'SnapKit-x86.exe', 'skboot32.exe', 'skboot64.exe', 'SnapKitSetup.exe' | ForEach-Object { Join-Path $bin $_ }
$leaks = @()
foreach ($e in $shipped) {
    if (-not (Test-Path $e)) { $leaks += "missing $e"; continue }
    $bytes = [IO.File]::ReadAllBytes($e); $txt = [Text.Encoding]::GetEncoding(28591).GetString($bytes)
    foreach ($d in $secret) {
        $raw = [byte[]]::new(32); for ($i = 0; $i -lt 32; $i++) { $raw[$i] = [Convert]::ToByte($d.Substring(2 * $i, 2), 16) }
        $hexHit = $txt.IndexOf($d, [StringComparison]::OrdinalIgnoreCase) -ge 0
        $rawHit = $txt.Contains([Text.Encoding]::GetEncoding(28591).GetString($raw))
        if ($hexHit -or $rawHit) { $leaks += "$(Split-Path $e -Leaf) contains a private key" }
    }
    foreach ($m in 'SKLIC-P256-PRIVATE', 'SKRESET-P256-PRIVATE') { if ($txt.Contains($m)) { $leaks += "$(Split-Path $e -Leaf) has $m" } }
}
Result 'licence: no private key / key-making secret in any shipped exe (engine, GUI, boot screen, setup)' ($secret.Count -eq 2 -and $leaks.Count -eq 0) ($leaks -join '; ')
$mpub = (Get-Content (Join-Path $root 'src\sk_lic_pub.h') | Select-String 'define SK_LIC_MASTER_PUBKEY_HEX "([0-9a-f]{128})"').Matches[0].Groups[1].Value
Result 'licence: engine carries only the master PUBLIC key' ($mpub -and [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($sk)).Contains($mpub))

# ---- 2. credit packs + keys (vendor tool)
foreach ($k in 'packA', 'packB', 'rogue') { Run $skl @('genkey', "$ld\$k.txt") | Out-Null }
$r = Run $skl @('pack', '--master', $master, '--packkey', "$ld\packA.txt", '--dist', '7', '--quota', '100', '--first', '1000', '--device', '0102030405060708')
$packA = ($r.out -split "`n" | Where-Object { $_ -match '^SKPACK1-' } | Select-Object -First 1); Set-Content "$ld\packA.pack" $packA
$r = Run $skl @('pack', '--master', $master, '--packkey', "$ld\packB.txt", '--dist', '8', '--quota', '10', '--first', '5000')
$packB = ($r.out -split "`n" | Where-Object { $_ -match '^SKPACK1-' } | Select-Object -First 1); Set-Content "$ld\packB.pack" $packB
Result 'licence: vendor tool makes credit packs signed by the master key' ($packA -and $packB)

# ---- 3. anti-tamper: a changed engine stops licensed work (exit 87)
LTag 'x'; OnBoard 'board1'
New-Item -ItemType Directory -Force "$ld\tamper" | Out-Null
Copy-Item $sk "$ld\tamper\snapkit64.exe" -Force; Copy-Item $sk "$ld\tamper\orig64.exe" -Force
$tb = [IO.File]::ReadAllBytes("$ld\tamper\snapkit64.exe")
$at = [Text.Encoding]::GetEncoding(28591).GetString($tb).IndexOf('Meta Platforms')       # a text byte, never executed
if ($at -lt 0) { $at = 2 * [Text.Encoding]::Unicode.GetString($tb, 0, $tb.Length - ($tb.Length % 2)).IndexOf('Meta Platforms') }
if ($at -lt 0) { $at = [int]($tb.Length / 2) }
$tb[$at] = $tb[$at] -bxor 0x20; [IO.File]::WriteAllBytes("$ld\tamper\snapkit64.exe", $tb)
$r1 = LRun @('license', 'status') "$ld\tamper\orig64.exe"; $r2 = LRun @('license', 'status') "$ld\tamper\snapkit64.exe"; $r3 = LRun @('create', 'T:', '--store', 'auto') "$ld\tamper\snapkit64.exe"
Result 'anti-tamper: original engine passes its self-check, a patched copy is refused (87)' ($r1.code -eq 0 -and $r2.code -eq 87 -and $r2.out -match 'changed or damaged' -and $r3.code -eq 87)

# ---- 4. trial: starts at install, counts days with the clock, ends after 15 days (everything stops, nothing deleted)
LTag 't1'; OnBoard 'board1'
LRun @('license', 'init') | Out-Null
$f = LTsv
Result 'trial: starts at install - 15 of 15 days left, request code shown' ($f[0] -eq 'trial' -and $f[1] -eq '15' -and $f[2] -eq '15' -and $f[9] -match '^[A-Z2-7]{5}(-[A-Z2-7]{1,5}){4}$') ($f -join ' | ')
$tbase = SnapNum (Run $sk @('list', '--store', 'auto')).out 'test base'
LShift 10;   $f = LTsv; $d10 = $f[1]
LShift 14.5; $f = LTsv; $d14 = $f[1]
$r = LRun @('verify', "$tbase", '--store', 'auto')
Result 'trial: day 10 -> 5 days left, day 14.5 -> 1 day left, everything still works' ($d10 -eq '5' -and $d14 -eq '1' -and $r.code -eq 0)
LShift 15.2; $f = LTsv
$h0 = StoreHash
$c1 = LRun @('create', 'T:', '--store', 'auto'); $c2 = LRun @('restore', "$tbase", '--store', 'auto', '--target', 'T:', '--yes'); $c3 = LRun @('restore-deleted', "$tbase", '--preview')
$c4 = LRun @('verify', "$tbase", '--store', 'auto'); $c5 = LRun @('list', '--store', 'auto'); $c6 = LRun @('license', 'status')
$h1 = StoreHash
Result 'trial ended (day 15.2): snapshots, restore, restore-deleted and verify refused (80) with "Trial ended - activate"' ($f[0] -eq 'ended' -and $c1.code -eq 80 -and $c2.code -eq 80 -and $c3.code -eq 80 -and $c4.code -eq 80 -and $c2.out -match 'Trial ended - activate to restore or take snapshots')
Result 'trial ended: list + licence status still answer (snapshots shown, safe)' ($c5.code -eq 0 -and $c5.out -match 'test base' -and $c6.code -eq 80 -and $c6.out -match 'TRIAL ENDED')
Result 'trial ended: every file in the snapshot store byte-identical (nothing deleted or changed)' ($h0.Count -gt 0 -and (Compare-Object $h0 $h1).Count -eq 0) "$($h0.Count) files"

# ---- 5. clock set back -> stopped until the clock is right again
LTag 't2'; OnBoard 'board1'
LShift 5; LRun @('license', 'status') | Out-Null
LShift 2; $f = LTsv; $cr = LRun @('create', 'T:', '--store', 'auto')
LShift 5.1; $g = LTsv
Result 'trial: clock rollback detected (81) and SnapKit works again once the date is right' ($f[0] -eq 'clock' -and $cr.code -eq 81 -and $cr.out -match 'clock was set back' -and $g[0] -eq 'trial' -and $g[1] -eq '10')

# ---- 6. uninstall + reinstall never restarts the trial; markers survive in 3 places outside the program folder
LTag 't3'; OnBoard 'board1'
LShift 3; LRun @('license', 'init') | Out-Null; $before3 = (LTsv)[1]
$persist = "$env:ProgramData\SnapKitLicense\trialt3.dat"
$storeMarker = @(Get-ChildItem 'S:\snapkit' -Force -Filter 'sk-trial-*t3.dat' -ErrorAction SilentlyContinue)
$regOk = $null -ne (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Classes\SnapKit.Licenset3' -Name T -ErrorAction SilentlyContinue)
Result 'trial marker kept in ProgramData, a second hidden ProgramData folder, HKLM\SOFTWARE\Classes and the snapshot store' ((Test-Path "$env:ProgramData\SnapKit\trialt3.dat") -and (Test-Path $persist) -and $regOk -and $storeMarker.Count -eq 1)
$hasGuid = Test-Path Env:GUID; if ($hasGuid) { $oldGuid = $env:GUID; Remove-Item Env:GUID }
Run 'cmd.exe' @('/c', (Join-Path $root 'scripts\uninstall.cmd')) | Out-Null
if ($hasGuid) { $env:GUID = $oldGuid }
LRun @('license', 'init') | Out-Null; $after3 = LTsv
Result 'uninstall.cmd + reinstall (license init): trial NOT restarted (still 12 days left)' (-not (Test-Path "$env:ProgramData\SnapKit\trialt3.dat") -and $before3 -eq '12' -and $after3[0] -eq 'trial' -and $after3[1] -eq '12') "before $before3 after $($after3[1])"
Remove-Item "$env:ProgramData\SnapKit\trialt3.dat", $persist -Force -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Classes\SnapKit.Licenset3' -Name T -ErrorAction SilentlyContinue
$f = LTsv
Result 'trial: ProgramData + registry markers deleted by hand -> the store copy keeps the trial (12 days)' ($f[0] -eq 'trial' -and $f[1] -eq '12')
foreach ($m in @(Get-ChildItem 'S:\snapkit' -Force -Filter 'sk-trial-*t3.dat')) { $m.Attributes = 'Normal'; Remove-Item $m.FullName -Force }
Remove-Item "$env:ProgramData\SnapKit\trialt3.dat", $persist -Force -ErrorAction SilentlyContinue
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Classes\SnapKit.Licenset3' -Name T -ErrorAction SilentlyContinue
$f = LTsv
Result 'trial: ALL markers deleted -> start taken from the oldest snapshot (no fresh 15 days)' ($f[0] -eq 'trial' -and [int]$f[1] -le 12)
LShift 16; $f = LTsv
Result 'trial: markers deleted + day 16 -> still ended' ($f[0] -eq 'ended')

# ---- 7. trial snapshot cap switch (default OFF; on = at most 2 trial snapshots in total)
LTag 't4'; OnBoard 'board1'
$f0 = LTsv
$env:SK_LIC_TEST_MAXSNAPS = '2'
$a1 = LRun @('create', 'T:', '--store', 'auto', '--desc', 'trial-1'); $a2 = LRun @('create', 'T:', '--store', 'auto', '--desc', 'trial-2'); $f = LTsv
$a3 = LRun @('create', 'T:', '--store', 'auto', '--desc', 'trial-3')
Result 'cap ON (2): two trial snapshots taken, the 3rd refused (86), status "2 of 2"' ($a1.code -eq 0 -and $a2.code -eq 0 -and $f[3] -eq '2' -and $f[4] -eq '2' -and $a3.code -eq 86 -and $a3.out -match 'Trial limit')
Remove-Item Env:SK_LIC_TEST_MAXSNAPS
$a4 = LRun @('create', 'T:', '--store', 'auto', '--desc', 'trial-3b'); $f = LTsv
Result 'cap OFF (default build setting): unlimited trial snapshots (3rd works)' ($f0[4] -eq '0' -and $a4.code -eq 0 -and $f[4] -eq '0')

# ---- 8. activation keys: valid, wrong signature, rogue pack key, tampered pack, serial out of range, expired, wrong PC
LTag 't6'; OnBoard 'board1'
$req1 = ReqCode
$kA = MakeKey @('--pack', "$ld\packA.pack", '--packkey', "$ld\packA.txt", '--serial', '1001', '--request', $req1)
$kRogue = MakeKey @('--pack', "$ld\packA.pack", '--packkey', "$ld\rogue.txt", '--serial', '1002', '--request', $req1, '--force')
$kRange = MakeKey @('--pack', "$ld\packA.pack", '--packkey', "$ld\packA.txt", '--serial', '2000', '--request', $req1, '--force')
$kOld = MakeKey @('--pack', "$ld\packA.pack", '--packkey', "$ld\packA.txt", '--serial', '1003', '--request', $req1, '--expires', '2026-01-02')
OnBoard 'board2'; $req2 = ReqCode; OnBoard 'board1'
$kOther = MakeKey @('--pack', "$ld\packA.pack", '--packkey', "$ld\packA.txt", '--serial', '1004', '--request', $req2)
Result 'keys: vendor tool made keys (383-character SK1 text) for request codes of two PCs' ($kA.Length -gt 380 -and $kOther -and $req1 -ne $req2) "req1 $req1 req2 $req2"
$v1 = LRun @('license', 'activate', (Flip $kA 300)); $v2 = LRun @('license', 'activate', $kRogue); $v3 = LRun @('license', 'activate', (Flip $kA 10))
$v4 = LRun @('license', 'activate', $kRange); $v5 = LRun @('license', 'activate', $kOld); $v6 = LRun @('license', 'activate', $kOther)
$f = LTsv
Result 'key refused: wrong signature (changed character) -> 82' ($v1.code -eq 82)
Result 'key refused: signed by a pack key the master never certified -> 82' ($v2.code -eq 82)
Result 'key refused: tampered credit pack (master signature) -> 82' ($v3.code -eq 82 -and $v3.out -match 'credit pack')
Result 'key refused: serial outside the credit pack range -> 83' ($v4.code -eq 83)
Result 'key refused: expired key -> 84' ($v5.code -eq 84)
Result 'key refused: key made for another motherboard -> 85 (shows this PC''s request code)' ($v6.code -eq 85 -and $v6.out -match [regex]::Escape($req1) -and $f[0] -eq 'trial')
$ok = LRun @('license', 'activate', $kA); $f = LTsv
Result 'valid key: activated (licensed, serial 1001, distributor 7, Pro, no end date)' ($ok.code -eq 0 -and $f[0] -eq 'licensed' -and $f[6] -eq '1001' -and $f[7] -eq '7' -and $f[5] -eq 'Pro' -and $f[8] -eq 'never')
LShift 40; $f = LTsv; LShift 0
Result 'valid key: still licensed long after the trial would have ended' ($f[0] -eq 'licensed')
OnBoard 'board1' 'DISK-BBB'; $f = LTsv
$llog = Get-Content "$env:ProgramData\SnapKit\license.log" -ErrorAction SilentlyContinue | Out-String
Result 'disk-only change (clone / new disk, same motherboard): licence stays valid, change logged' ($f[0] -eq 'licensed' -and $f[11] -eq '1' -and $llog -match 'Windows disk changed')
OnBoard 'board2'; $f = LTsv; $cr = LRun @('create', 'T:', '--store', 'auto')
Result 'motherboard changed: licence stops (85), new request code shown for re-activation' ($f[0] -eq 'pcchanged' -and $cr.code -eq 85 -and $f[9] -eq $req2)
LTag 't7'; OnBoard 'blank'
$mc = LRun @('license', 'machine'); $reqB = ReqCode
$kB = MakeKey @('--pack', "$ld\packA.pack", '--packkey', "$ld\packA.txt", '--serial', '1005', '--request', $reqB)
$ab = LRun @('license', 'activate', $kB); $f = LTsv
Result 'blank OEM serials ("To be filled by O.E.M.", FF UUID): fallback board model + CPU id, key binds and activates' ($mc.out -match 'fallback: board model \+ CPU id' -and $reqB -ne $req1 -and $ab.code -eq 0 -and $f[0] -eq 'licensed')
Remove-Item Env:SK_LIC_TEST_SMBIOS; $mr = LRun @('license', 'machine'); OnBoard 'board1'
Result 'real SMBIOS of this PC is read (motherboard source shown)' ($mr.code -eq 0 -and $mr.out -match 'Motherboard: [0-9a-f]{16}')

# ---- 9. restore stops after the trial, works again after activation; snapshot of PC1 restores on PC2 with key B
LTag 't8'; OnBoard 'board1'
function Damage() { [IO.File]::WriteAllBytes('T:\lic-junk.bin', [byte[]]::new(3MB)); Get-ChildItem 'T:\files\dll' -File | Select-Object -First 20 | Remove-Item -Force }
$pc0 = LRun @('create', 'T:', '--store', 'auto', '--desc', 'trial-snap'); $n0 = SnapNum (Run $sk @('list', '--store', 'auto')).out 'trial-snap'; $h0t = HashTree 'T:\'
LShift 16
Damage
$rs1 = LRun @('restore', "$n0", '--store', 'auto', '--target', 'T:', '--yes')
$kA2 = MakeKey @('--pack', "$ld\packA.pack", '--packkey', "$ld\packA.txt", '--serial', '1002', '--request', $req1)
$act = LRun @('license', 'activate', $kA2)
$rs2 = LRun @('restore', "$n0", '--store', 'auto', '--target', 'T:', '--yes')
Result 'restore refused after trial expiry (80), works again after activating a key (the trial snapshot is unlocked)' ($pc0.code -eq 0 -and $rs1.code -eq 80 -and $act.code -eq 0 -and $rs2.code -eq 0)
Result 'restored drive identical to the snapshot taken during the trial' ((Compare-Object $h0t (HashTree 'T:\')).Count -eq 0)
$pc1 = LRun @('create', 'T:', '--store', 'auto', '--desc', 'pc1-snap'); $n1 = SnapNum (Run $sk @('list', '--store', 'auto')).out 'pc1-snap'; $hpc1 = HashTree 'T:\'
Damage
OnBoard 'board2'                                         # the store disk now sits in "PC2"
$p1 = LRun @('restore', "$n1", '--store', 'auto', '--target', 'T:', '--yes')
$req2b = ReqCode
$kB2 = MakeKey @('--pack', "$ld\packB.pack", '--packkey', "$ld\packB.txt", '--serial', '5001', '--request', $req2b)
$a2 = LRun @('license', 'activate', $kB2)
$p2 = LRun @('restore', "$n1", '--store', 'auto', '--target', 'T:', '--yes')
Result 'snapshot made under key A on PC1 restores on PC2 after activating key B (refused before: 85), byte-identical' ($pc1.code -eq 0 -and $p1.code -eq 85 -and $a2.code -eq 0 -and $p2.code -eq 0 -and (Compare-Object $hpc1 (HashTree 'T:\')).Count -eq 0)
$env:SK_LIC_TEST_PE = '1'
$pe1 = LTsv; $pe2 = LRun @('restore', "$n1", '--store', 'auto', '--target', 'T:', '--yes')
OnBoard 'board3'; $pe3 = LRun @('restore', "$n1", '--store', 'auto', '--target', 'T:', '--yes')
Remove-Item Env:SK_LIC_TEST_PE
Result 'WinPE boot restore: key of this PC found in the store -> restore allowed; unknown PC with an old trial -> refused (80)' ($pe1[0] -eq 'licensed' -and $pe2.code -eq 0 -and $pe3.code -eq 80)
LShift 0

# ---- 10. GUI: Activate SnapKit screen in English + Arabic, loading the engine's real state
OnBoard 'board2'
$t = GuiSelftest (Join-Path $bin 'SnapKit.exe') 'licensed'
Result 'GUI (64-bit) selftest: Activate screen EN + AR, trial/ended/licensed/PC-changed texts, loads "licensed" from the engine' ($t -match '\b0 failure' -and $t -match "PASS  0.7: Activate screen loads state 'licensed'" -and $t -match 'PASS  0.7: Activate SnapKit screen .* - Arabic')
LTag 't9'; LShift 20
$t = GuiSelftest (Join-Path $bin 'SnapKit-x86.exe') 'ended'
Result 'GUI (32-bit) selftest: shows "Trial ended - activate to restore or take snapshots" state from the engine' ($t -match '\b0 failure' -and $t -match "PASS  0.7: Activate screen loads state 'ended'" -and $t -match 'PASS  0.7: expiry text')

# ---- cleanup: test markers, licences, switches (the bypass marker stays for later sections)
foreach ($tg in ($tags | Select-Object -Unique)) {
    Remove-Item "HKLM:\SOFTWARE\Classes\SnapKit.License$tg" -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "$env:ProgramData\SnapKit\trial$tg.dat", "$env:ProgramData\SnapKitLicense\trial$tg.dat", "$env:ProgramData\SnapKitLicense\license$tg.txt" -Force -ErrorAction SilentlyContinue
    foreach ($m in @(Get-ChildItem 'S:\snapkit' -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^sk-(trial|license)-[0-9a-f]{16}$tg\.(dat|txt)$" })) { $m.Attributes = 'Normal'; Remove-Item $m.FullName -Force }
}
foreach ($v in 'SK_LIC_TEST_TAG', 'SK_LIC_SHIFT_DAYS', 'SK_LIC_TEST_SMBIOS', 'SK_LIC_TEST_DISKSERIAL', 'SK_LIC_TEST_PE', 'SK_LIC_TEST_MAXSNAPS') { Remove-Item "Env:$v" -ErrorAction SilentlyContinue }
$env:SK_LIC_TEST_BYPASS = '1'
