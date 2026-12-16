# sec fix 6 (security audit 2026-12-15, H6: crafted .ski causes overflow / divide-by-zero) - dot-sourced by run-tests.ps1
# after the smoke check (S: = SNAPSTORE store, T: = data drive). A fuzz-like set of crafted snapshot files, each made by
# changing one field of a real snapshot WITHOUT a seal (older format: the seal cannot catch it, so the bounds checks must):
#   zero / odd / huge chunk size, zero / odd cluster size, huge or overflowing counts, chunk map past EOF / overflowing
#   sizes, unterminated text, unknown flags, a huge PBKDF2 count (hang), truncated files, crafted records (index, raw
#   size, stored size, flags, short encryption tag), damaged zstd / LZNT1 chunks and a damaged zstd chunk map
# -> every one is refused with a clean exit code (49 = damaged or crafted; 8 = data check failed) by the 64-bit AND the
#    32-bit engine, also in the restore system (WinPE simulated); --trust-unverified cannot override; nothing crashes.
#    list / list --tsv (window app + boot screen) / info / delete still work with crafted files in the store.
#    A valid snapshot still verifies and restores.
Log "---- sec fix 6: H6 parser bounds (crafted .ski files)"
$s6 = "$vdir\sec6"; $t6 = "$s6\crafted"; New-Item -ItemType Directory -Force $t6 | Out-Null
$sk32b = Join-Path $bin 'snapkit32.exe'
Remove-Item Env:SK_TRUST_UNVERIFIED, Env:SK_TEST_SEAL_PC_KEY, Env:SK_TEST_NO_SEAL, Env:SK_TEST_PE, Env:SK_TEST_PE_KEY -ErrorAction SilentlyContinue
Run $sk @('secure') | Out-Null                                   # S: registered for the (simulated) restore system
function StorePath6($p) { if ($p -match '^\\\\\?\\Volume\{[^}]+\}\\(.*)$') { return 'S:\' + $Matches[1] } return $p }
function Tsv6($label) { $r = Run $sk @('list', '--tsv'); foreach ($l in ($r.out -split "`n")) { $c = $l -split "`t"; if ($c.Count -ge 9 -and $c[4] -eq $label) { return $c } }; return $null }
function Rd6($f, [long]$off, $n) { $fs = [IO.File]::OpenRead($f); $b = [byte[]]::new($n); $fs.Position = $off; [void]$fs.Read($b, 0, $n); $fs.Close(); return $b }
function R32($f, [long]$off) { return [BitConverter]::ToUInt32((Rd6 $f $off 4), 0) }
function R64($f, [long]$off) { return [BitConverter]::ToUInt64((Rd6 $f $off 8), 0) }
function WB6($f, [long]$off, [byte[]]$b) { $fs = [IO.File]::Open($f, 'Open', 'ReadWrite'); $fs.Position = $off; $fs.Write($b, 0, $b.Length); $fs.Close() }
function W32($f, [long]$off, [uint32]$v) { WB6 $f $off ([BitConverter]::GetBytes($v)) }
function W64($f, [long]$off, [uint64]$v) { WB6 $f $off ([BitConverter]::GetBytes($v)) }
function Cut6($f, [long]$len) { $fs = [IO.File]::Open($f, 'Open', 'ReadWrite'); $fs.SetLength($len); $fs.Close() }
function Copy6($src, $name) { $f = "$t6\$name.ski"; Copy-Item $src $f -Force; (Get-Item $f).IsReadOnly = $false; return $f }
# SkHeader offsets: volumeBytes 16, bytesPerSector 24, bytesPerCluster 28, chunkSize 32, totalChunks 40, storedChunks 48,
# description 228 (128 wchar), attrFlags 484, encAlg 488, pwIters 580, mapFlags 764, mapOffset 768, mapStored 776, mapRaw 784
# SkRecord at 4096: index 0, flags 8, storedSize 12, rawSize 16, crc 20, payload 24

# ---- 0. base snapshots: one sealed (valid restore), one older format without a seal (crafted copies come from it), 0.4 LZNT1
'sec6 base' | Set-Content 'T:\files\sec6.txt'
$r = Run $sk @('create', 'T:', '--store', 'S:', '--full', '--keep', '0', '--desc', 'sec6base')
$rowB = Tsv6 'sec6base'; $numB = if ($rowB) { $rowB[0] } else { '0' }; $fileB = if ($rowB) { StorePath6 $rowB[8] } else { '' }
$h6 = HashTree 'T:\'
$env:SK_TEST_NO_SEAL = '1'
$r2 = Run $sk @('create', 'T:', '--store', 'S:', '--full', '--keep', '0', '--desc', 'sec6old')
$r3 = Run $sk @('create', 'T:', '--store', 'S:', '--keep', '0', '--legacy-lznt1', '--desc', 'sec6v1')
Remove-Item Env:SK_TEST_NO_SEAL
$rowO = Tsv6 'sec6old'; $fileO = if ($rowO) { StorePath6 $rowO[8] } else { '' }
$rowV = Tsv6 'sec6v1'; $fileV = if ($rowV) { StorePath6 $rowV[8] } else { '' }
$storeDir = if ($fileO) { Split-Path $fileO -Parent } else { 'S:\snapkit' }
Result 'sec6: base snapshots made (sealed, older format without a seal, 0.4 LZNT1)' ($r.code -eq 0 -and $r2.code -eq 0 -and $r3.code -eq 0 -and $rowB -and $rowO -and $rowO[14] -eq 'old' -and $rowV -and $rowV[14] -eq 'old') "$($r.code) $($r2.code) $($r3.code)"
$len = if ($fileO) { (Get-Item $fileO).Length } else { 0 }
$rf = if ($fileO) { R32 $fileO (4096 + 8) } else { 0 }; $rs = if ($fileO) { R32 $fileO (4096 + 12) } else { 0 }
Log "    older-format file $fileO : $len bytes, mapFlags $(if ($fileO) { R32 $fileO 764 }), record 0 flags $rf stored $rs"

# ---- 1. crafted copies (each one field changed), all must be refused with 49 by both engines
$cases = [ordered]@{}
function Case6($name, [scriptblock]$mk) { $f = Copy6 $fileO $name; & $mk $f; $script:cases[$name] = $f }
Case6 'chunk-zero'      { param($f) W32 $f 32 0 }                                   # divide by zero
Case6 'chunk-odd'       { param($f) W32 $f 32 ((1 -shl 20) + 1) }                   # not a power of two
Case6 'chunk-huge'      { param($f) W32 $f 32 ([uint32]2147483648) }                # 2 GiB chunks
Case6 'cluster-zero'    { param($f) W32 $f 28 0 }
Case6 'cluster-odd'     { param($f) W32 $f 28 3000 }
Case6 'sector-zero'     { param($f) W32 $f 24 0 }
Case6 'total-huge'      { param($f) W64 $f 40 ([uint64]1099511627776) }             # 2^40 chunks (32-bit size_t truncation)
Case6 'total-max'       { param($f) W64 $f 40 ([uint64]::MaxValue) }                # overflows total * 16
Case6 'stored-huge'     { param($f) W64 $f 48 ([uint64]4611686018427387904) }       # 2^62 records
Case6 'volume-max'      { param($f) W64 $f 16 ([uint64]::MaxValue) }                # volume / chunk count overflow
Case6 'map-past-eof'    { param($f) W64 $f 768 ([uint64]((Get-Item $f).Length + 4096)) }
Case6 'map-off-huge'    { param($f) W64 $f 768 ([uint64]9223372036854775808) }      # offset + size overflows
Case6 'map-size-huge'   { param($f) W64 $f 776 ([uint64]18446744073709551360) }     # 2^64 - 256
Case6 'map-raw-wrong'   { param($f) W64 $f 784 16 }
Case6 'map-flags'       { param($f) W32 $f 764 0x81 }                               # unknown map flag
Case6 'attr-flags'      { param($f) W32 $f 484 0x100 }                              # unknown attribute flag
Case6 'text-unterm'     { param($f) $b = [byte[]]::new(256); for ($i = 0; $i -lt 256; $i += 2) { $b[$i] = 0x41 }; WB6 $f 228 $b }   # label with no terminating zero
Case6 'pbkdf2-huge'     { param($f) W32 $f 484 2; W32 $f 488 1; W32 $f 580 ([uint32]::MaxValue) }   # "encrypted", 4 billion PBKDF2 rounds (hang)
Case6 'trunc-header'    { param($f) Cut6 $f 2000 }                                  # shorter than the header
Case6 'trunc-records'   { param($f) Cut6 $f 4200 }                                  # header + part of one record
Case6 'rec-index'       { param($f) W64 $f 4096 ([uint64]1099511627776) }           # record index past the volume
Case6 'rec-raw-huge'    { param($f) W32 $f (4096 + 16) ([uint32]::MaxValue) }       # raw size 4 GB (heap overflow on decode)
Case6 'rec-stored-huge' { param($f) W32 $f (4096 + 12) ([uint32]4294967280) }       # stored size near 4 GB
Case6 'rec-flags'       { param($f) W32 $f (4096 + 8) 0x80 }                        # unknown record flag
Case6 'rec-enc-short'   { param($f) W32 $f (4096 + 8) 4; W32 $f (4096 + 12) 8 }     # "encrypted" record shorter than its GCM tag
Case6 'rec-two-comp'    { param($f) W32 $f (4096 + 8) 9 }                           # LZNT1 + zstd at once
$bad64 = @(); $bad32 = @(); $slow = @()
foreach ($k in $cases.Keys) {
    $sw = [Diagnostics.Stopwatch]::StartNew(); $a = Run $sk @('verify', $cases[$k], '--trust-unverified', '--no-recovery', '--password', 'x') $null 180; $sw.Stop()
    if ($a.code -ne 49) { $bad64 += "$k=$($a.code)" }
    if ($sw.Elapsed.TotalSeconds -gt 60) { $slow += "$k=$([int]$sw.Elapsed.TotalSeconds)s" }
    if (Test-Path $sk32b) { $b = Run $sk32b @('verify', $cases[$k], '--trust-unverified', '--no-recovery', '--password', 'x') $null 180; if ($b.code -ne 49) { $bad32 += "$k=$($b.code)" } }
}
Result "sec6: $($cases.Count) crafted headers / records -> 64-bit engine refuses every one with 49 (damaged or crafted), --trust-unverified cannot override" ($bad64.Count -eq 0) ($bad64 -join ' ')
Result "sec6: the same $($cases.Count) crafted files -> 32-bit engine (WoW64) refuses every one with 49, no crash" ((Test-Path $sk32b) -and $bad32.Count -eq 0) ($bad32 -join ' ')
Result 'sec6: crafted PBKDF2 count / sizes are refused at once (no hang: each under 60 s)' ($slow.Count -eq 0) ($slow -join ' ')
$a = Run $sk @('verify', $cases['chunk-zero'], '--trust-unverified')
Result 'sec6: the refusal says which field ("damaged or crafted (bad header field: chunk size)")' ($a.out -match 'damaged or crafted' -and $a.out -match 'chunk size')
'sec6 marker' | Set-Content 'T:\files\sec6-marker.txt'; $hm6 = HashTree 'T:\'
$a = Run $sk @('restore', $cases['rec-raw-huge'], '--target', 'T:', '--yes', '--trust-unverified'); $b = Run $sk @('restore', $cases['chunk-zero'], '--target', 'T:', '--yes', '--trust-unverified')
Start-Sleep 2
Result 'sec6: restore of crafted files refused (49), nothing written to the drive' ($a.code -eq 49 -and $b.code -eq 49 -and (Compare-Object $hm6 (HashTree 'T:\')).Count -eq 0) "$($a.code) $($b.code)"

# ---- 2. damaged compressed data / chunk map: data check fails cleanly (8 or 49), never a crash
$dz = Copy6 $fileO 'zstd-data'; $n0 = R32 $dz (4096 + 12); WB6 $dz (4096 + 24 + [Math]::Min(9, [Math]::Max(0, $n0 - 1))) ([byte[]](0xFF, 0x00, 0xFF, 0x00))
$dt = Copy6 $fileO 'zstd-short'; W32 $dt (4096 + 12) 5                                # zstd record claims 5 stored bytes
$dm = Copy6 $fileO 'map-damaged'; $mo = R64 $dm 768; WB6 $dm ([long]$mo + 4) ([byte[]](0x13, 0x37, 0x13, 0x37, 0x13, 0x37))
$lz = if ($fileV) { Copy6 $fileV 'lznt1-data' } else { '' }
if ($lz) { $n1 = R32 $lz (4096 + 12); WB6 $lz (4096 + 24 + [Math]::Min(5, [Math]::Max(0, $n1 - 1))) ([byte[]](0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF)) }
$lr = if ($fileV) { Copy6 $fileV 'lznt1-raw' } else { '' }; if ($lr) { W32 $lr (4096 + 16) ([uint32]::MaxValue) }
$dc = @(); foreach ($f in @($dz, $dt, $dm, $lz, $lr)) { if (-not $f) { $dc += 'missing'; continue }
    $a = Run $sk @('verify', $f, '--trust-unverified'); $b = if (Test-Path $sk32b) { Run $sk32b @('verify', $f, '--trust-unverified') } else { @{ code = 8 } }
    if (@(8, 49) -notcontains $a.code -or @(8, 49) -notcontains $b.code) { $dc += "$(Split-Path $f -Leaf)=$($a.code)/$($b.code)" } }
Result 'sec6: damaged zstd chunk / short zstd record / damaged zstd chunk map / damaged LZNT1 chunk / LZNT1 raw size -> clean refusal (8 or 49, 64 + 32-bit)' ($dc.Count -eq 0) ($dc -join ' ')

# ---- 3. crafted files inside the store: list, list --tsv (window app / boot screen), info, delete keep working
$in = @()
foreach ($k in 'text-unterm', 'chunk-zero', 'total-huge', 'trunc-records') { $d = "$storeDir\zz_sec6_$k.ski"; Copy-Item $cases[$k] $d -Force; (Get-Item $d).IsReadOnly = $false; $in += $d }
$l = Run $sk @('list'); $lt = Run $sk @('list', '--tsv'); $l32 = if (Test-Path $sk32b) { Run $sk32b @('list', '--tsv') } else { @{ code = -1; out = '' } }
$rows = @(($lt.out -split "`n") | Where-Object { $_ -match 'zz_sec6_' } | ForEach-Object { , ($_ -split "`t") })
$rowsOk = $rows.Count -eq 4 -and @($rows | Where-Object { $_.Count -ge 15 -and $_[7] -eq '0' -and $_[4].Length -le 127 }).Count -eq 4
Result 'sec6: list + list --tsv (64 + 32-bit) with crafted files in the store -> exit 0, each shown as incomplete with a terminated label' ($l.code -eq 0 -and $lt.code -eq 0 -and $l32.code -eq 0 -and $rowsOk -and $l.out -match 'INCOMPLETE') "rows=$($rows.Count)"
$good = Tsv6 'sec6base'
Result 'sec6: the valid snapshots are still listed normally next to them (complete, sealed)' ($good -and $good[7] -eq '1' -and $good[14] -eq 'ok')
$num = if ($rows.Count) { $rows[0][0] } else { '0' }
$a = Run $sk @('info', $num); $b = Run $sk @('info', $in[1])
Result 'sec6: info of a crafted snapshot (unterminated label / zero chunk size) -> refused 49 (rescue.cmd reads info)' ($a.code -eq 49 -and $b.code -eq 49) "$($a.code) $($b.code)"
# restore system (WinPE simulated): same checks in the engine there
$keyf6 = "$s6\snapkit-pc.key"; Run $sk @('pc-key', 'export', $keyf6) | Out-Null
$inR = "$storeDir\zz_sec6_rec-raw-huge.ski"; Copy-Item $cases['rec-raw-huge'] $inR -Force; (Get-Item $inR).IsReadOnly = $false   # valid header, crafted record
$env:SK_TEST_PE = '1'; $env:SK_TEST_PE_KEY = $keyf6
$pa = Run $sk @('verify', $in[1], '--store', 'S:', '--trust-unverified'); $pb = Run $sk @('verify', $inR, '--store', 'S:', '--trust-unverified')
$pl = Run $sk @('list', '--tsv', '--store', 'S:'); $pv = Run $sk @('verify', $fileB, '--store', 'S:')
Remove-Item Env:SK_TEST_PE, Env:SK_TEST_PE_KEY -ErrorAction SilentlyContinue
Result 'sec6: restore system (WinPE simulated): crafted files refused 49, list works, the sealed snapshot still verifies' ($pa.code -eq 49 -and $pb.code -eq 49 -and $pl.code -eq 0 -and $pv.code -eq 0) "$($pa.code) $($pb.code) $($pl.code) $($pv.code)"
$in += $inR
$dl = @(); foreach ($d in $in) { $x = Run $sk @('delete', $d); if ($x.code -ne 0 -or (Test-Path $d)) { $dl += "$(Split-Path $d -Leaf)=$($x.code)" } }
Result 'sec6: crafted files can still be deleted (no merge out of them)' ($dl.Count -eq 0) ($dl -join ' ')
foreach ($d in $in) { if (Test-Path $d) { (Get-Item $d).IsReadOnly = $false; Remove-Item $d -Force -ErrorAction SilentlyContinue } }

# ---- 4. a valid snapshot still verifies and restores
$rowB = Tsv6 'sec6base'; $numB = if ($rowB) { $rowB[0] } else { '0' }
$v = Run $sk @('verify', $numB)
Remove-Item 'T:\files\sec6-marker.txt' -Force -ErrorAction SilentlyContinue; 'sec6 changed' | Set-Content 'T:\files\sec6.txt'
$r = Run $sk @('restore', $numB, '--target', 'auto', '--yes'); Start-Sleep 3
Result 'sec6: valid sealed snapshot still verifies (Seal: ok) and restores -> drive identical' ($v.code -eq 0 -and $v.out -match 'Seal: ok' -and $r.code -eq 0 -and (Compare-Object $h6 (HashTree 'T:\')).Count -eq 0) "$($v.code) $($r.code)"
$v2 = Run $sk @('verify', $fileO, '--trust-unverified')
$v3 = if (Test-Path $sk32b) { Run $sk32b @('verify', $fileO, '--trust-unverified') } else { @{ code = -1 } }
Result 'sec6: the unchanged older-format snapshot still verifies (64 + 32-bit, after confirming)' ($v2.code -eq 0 -and $v3.code -eq 0) "$($v2.code) $($v3.code)"

# ---- clean up
foreach ($p in @($fileV, $fileO, $fileB)) { if ($p -and (Test-Path $p)) { Run $sk @('delete', $p) | Out-Null } }
Remove-Item $s6 -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'T:\files\sec6.txt', 'T:\files\sec6-marker.txt' -Force -ErrorAction SilentlyContinue
