# sec fix 5 (security audit 2026-12-15, H2: .ski header / index not authenticated) - dot-sourced by run-tests.ps1 after the
# smoke check (S: = SNAPSTORE store, T: = data drive). Every new snapshot carries a SEAL: record table + chunk-map hash +
# HMAC by this PC's seal key (from the PC key that is also inside the restore image) + HMAC by the data key (encrypted).
#   tampered header field / record table / chunk map / record / data -> refused (47), --trust-unverified cannot override
#   valid restore still works; label / lock / password change / password RESET keep the seal
#   old-format snapshot (no seal): refused (46) until confirmed once (--trust-unverified / SK_TRUST_UNVERIFIED) or trusted
#     ("snapkit trust" re-checks every chunk and seals it); never the parent of a new incremental
#   cross-store (copy on another volume) verifies; another PC (SK_TEST_SEAL_PC_KEY): plain = needs trust, then sealed for
#     both PCs; encrypted = checked with its data key automatically
#   restore system (WinPE simulated, SK_TEST_PE + the exported PC key): checks the seal; boot screen + text menu ask before
#     using an unsealed snapshot; delete-merge re-seals the child
Log "---- sec fix 5: H2 sealed snapshot header + index"
$s5 = "$vdir\sec5"; New-Item -ItemType Directory -Force $s5 | Out-Null
$tdir = "$s5\tamper"; New-Item -ItemType Directory -Force $tdir | Out-Null
$bg5 = Join-Path $bin 'skboot64.exe'
$skr5 = Join-Path $bin 'skreset.exe'
$rkey5 = Join-Path $root 'tests\keys\test-reset-private.txt'
$menu5 = Join-Path $root 'winpe\restore-menu.cmd'
Remove-Item Env:SK_TRUST_UNVERIFIED, Env:SK_TEST_SEAL_PC_KEY, Env:SK_TEST_NO_SEAL, Env:SK_TEST_PE, Env:SK_TEST_PE_KEY, Env:SK_AUTO_TRUST -ErrorAction SilentlyContinue
# list --tsv gives \\?\Volume{..}\snapkit\x.ski for the hidden-letter-free store path; PowerShell's file cmdlets need S:\
function StorePath5($p) { if ($p -match '^\\\\\?\\Volume\{[^}]+\}\\(.*)$') { return 'S:\' + $Matches[1] } return $p }
function Tsv5($label) { $r = Run $sk @('list', '--tsv'); foreach ($l in ($r.out -split "`n")) { $c = $l -split "`t"; if ($c.Count -ge 9 -and $c[4] -eq $label) { return $c } }; return $null }
function U64($f, [long]$off) { $fs = [IO.File]::OpenRead($f); $b = [byte[]]::new(8); $fs.Position = $off; [void]$fs.Read($b, 0, 8); $fs.Close(); return [BitConverter]::ToUInt64($b, 0) }
function U32($f, [long]$off) { $fs = [IO.File]::OpenRead($f); $b = [byte[]]::new(4); $fs.Position = $off; [void]$fs.Read($b, 0, 4); $fs.Close(); return [BitConverter]::ToUInt32($b, 0) }
function Ascii($f, [long]$off, $n) { $fs = [IO.File]::OpenRead($f); $b = [byte[]]::new($n); $fs.Position = $off; [void]$fs.Read($b, 0, $n); $fs.Close(); return [Text.Encoding]::ASCII.GetString($b) }
function Flip5($f, [long]$off, [int]$x = 0x5A) { $fs = [IO.File]::Open($f, 'Open', 'ReadWrite'); $fs.Position = $off; $b = $fs.ReadByte(); $fs.Position = $off; $fs.WriteByte(($b -bxor $x) -band 0xFF); $fs.Close() }
function Zero5($f, [long]$off, [int]$n) { $fs = [IO.File]::Open($f, 'Open', 'ReadWrite'); $fs.Position = $off; $fs.Write([byte[]]::new($n), 0, $n); $fs.Close() }
function CopyT($src, $name) { $f = "$tdir\$name.ski"; Copy-Item $src $f -Force; (Get-Item $f).IsReadOnly = $false; return $f }
function Code5($out, $label) { if ($out -match ($label + ':\s*([A-Za-z2-7\-]+)')) { return $Matches[1] } return $null }
function Gui5($a, $name, $timeout = 600) {
    $f = "$logs\skboot-sec5-$name.txt"
    Log "> $bg5 $($a -join ' ')"
    $p = Start-Process $bg5 -ArgumentList (@($a) + @('--log', "`"$f`"")) -PassThru
    if (-not $p.WaitForExit($timeout * 1000)) { try { $p.Kill() } catch {}; Log '    TIMEOUT'; $rc = -999 } else { $p.WaitForExit(); $rc = $p.ExitCode }
    $t = if (Test-Path $f) { Get-Content $f -Raw -Encoding UTF8 } else { '' }
    ($t -split "`r?`n") | Where-Object { $_ } | Select-Object -Last 40 | ForEach-Object { Log "    | $_" }
    Log "    (exit $rc)"
    return @{ code = $rc; log = $t }
}
function Menu5($lines, $timeout = 900) {
    $env:SK_ENGINE = $sk; $env:SK_REBOOT = 'echo REBOOT-CALLED'
    $r = Run 'cmd.exe' @('/c', $menu5) (($lines -join "`r`n") + "`r`n") $timeout
    Remove-Item Env:SK_ENGINE, Env:SK_REBOOT -ErrorAction SilentlyContinue
    return $r
}
Run $sk @('secure') | Out-Null                                   # S: registered for the (simulated) restore system
$keyf5 = "$s5\snapkit-pc.key"; Run $sk @('pc-key', 'export', $keyf5) | Out-Null
$other5 = "$s5\other-pc.key"                                     # "another PC": a different PC key
$kb = [byte[]]::new(40); [Text.Encoding]::ASCII.GetBytes('SKPCKEY1').CopyTo($kb, 0); $rb = [byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Fill($rb); $rb.CopyTo($kb, 8)
[IO.File]::WriteAllBytes($other5, $kb)

# ---- 0. a new snapshot is sealed
'sec5 base' | Set-Content 'T:\files\sec5.txt'
$r = Run $sk @('create', 'T:', '--store', 'S:', '--full', '--keep', '0', '--desc', 'sec5base')
$row = Tsv5 'sec5base'; $num = if ($row) { $row[0] } else { '0' }; $file = if ($row) { StorePath5 $row[8] } else { '' }
$info = Run $sk @('info', $num)
Result 'sec5: new snapshot is sealed (header SKSEAL01, list seal column ok, info SEAL=ok)' ($r.code -eq 0 -and $row -and $row.Count -ge 15 -and $row[14] -eq 'ok' -and (Ascii $file 840 8) -eq 'SKSEAL01' -and $info.out -match 'SEAL=ok') "#$num"
$tabOff = if ($file) { U64 $file 856 } else { 0 }; $tabCnt = if ($file) { U64 $file 864 } else { 0 }; $mapOff = if ($file) { U64 $file 768 } else { 0 }
Result 'sec5: record table after the chunk map, one 48-byte entry per stored record, file ends after it' ($tabOff -gt $mapOff -and $tabCnt -eq (U64 $file 48) -and (Get-Item $file).Length -eq ($tabOff + 48 * $tabCnt)) "table=$tabOff count=$tabCnt"
$r = Run $sk @('verify', $num); Result 'sec5: verify sealed snapshot -> OK, "Seal: ok"' ($r.code -eq 0 -and $r.out -match 'Seal: ok')
$r = Run $sk @('trust-check', $num); Result 'sec5: trust-check sealed snapshot -> 0, SEAL=ok' ($r.code -eq 0 -and $r.out -match 'SEAL=ok')
$h0 = HashTree 'T:\'

# ---- 1. valid restore still works
Remove-Item 'T:\files\rand\r1*.bin' -Force -ErrorAction SilentlyContinue; 'sec5 changed' | Set-Content 'T:\files\sec5.txt'
$r = Run $sk @('restore', $num, '--target', 'auto', '--yes'); Start-Sleep 3
Result 'sec5: restore of a sealed snapshot -> drive identical' ($r.code -eq 0 -and (Compare-Object $h0 (HashTree 'T:\')).Count -eq 0)

# ---- 2. what SnapKit itself changes keeps the seal: label, lock (and password change / reset below)
$r1 = Run $sk @('label', $num, 'sec5 relabeled'); $rowL = Tsv5 'sec5 relabeled'
$r2 = Run $sk @('lock', $num); $rowK = Tsv5 'sec5 relabeled'
$v = Run $sk @('verify', $num)
Run $sk @('unlock', $num) | Out-Null; Run $sk @('label', $num, 'sec5base') | Out-Null
Result 'sec5: label + lock keep the seal (still ok, verify ok)' ($r1.code -eq 0 -and $r2.code -eq 0 -and $rowL -and $rowL[14] -eq 'ok' -and $rowK -and $rowK[5] -eq '1' -and $rowK[14] -eq 'ok' -and $v.code -eq 0 -and $v.out -match 'Seal: ok')

# ---- 3. tampered HEADER refused (47), and a changed snapshot is never restored, not even with --trust-unverified
$f1 = CopyT $file 'hdr-label'; Flip5 $f1 100                      # drive label text (covered)
$f2 = CopyT $file 'hdr-size'; Flip5 $f2 18                        # volumeBytes
$f3 = CopyT $file 'hdr-mapoff'; Flip5 $f3 768 0x10                # chunk map offset
$f4 = CopyT $file 'hdr-flags'; Flip5 $f4 764 0x04                 # map flags: "encrypted map" bit
$a = Run $sk @('verify', $f1); $b = Run $sk @('verify', $f2); $c = Run $sk @('verify', $f3); $d = Run $sk @('verify', $f4)
Result 'sec5: tampered header fields (label text, volume size, map offset, map flags) -> refused 47 "CHANGED"' ($a.code -eq 47 -and $b.code -eq 47 -and $c.code -eq 47 -and $d.code -eq 47 -and $a.out -match 'CHANGED outside SnapKit') "$($a.code) $($b.code) $($c.code) $($d.code)"
$e = Run $sk @('verify', $f1, '--trust-unverified'); $env:SK_TRUST_UNVERIFIED = '1'; $e2 = Run $sk @('verify', $f2); Remove-Item Env:SK_TRUST_UNVERIFIED
Result 'sec5: --trust-unverified / SK_TRUST_UNVERIFIED cannot override a changed snapshot (47)' ($e.code -eq 47 -and $e2.code -eq 47)
'sec5 marker' | Set-Content 'T:\files\sec5-marker.txt'; $hm = HashTree 'T:\'
$r = Run $sk @('restore', $f1, '--target', 'T:', '--yes'); Start-Sleep 2
Result 'sec5: restore of a tampered snapshot refused (47), nothing written to the drive' ($r.code -eq 47 -and $r.out -match 'nothing was written' -and (Compare-Object $hm (HashTree 'T:\')).Count -eq 0)
$f5 = CopyT $file 'hdr-desc'; Flip5 $f5 228                       # the label field itself is user-editable: not part of the seal
$r = Run $sk @('verify', $f5); Result 'sec5: label field (user-editable, like "snapkit label") is outside the seal -> still verifies' ($r.code -eq 0)
$f6 = CopyT $file 'hdr-noseal'; Zero5 $f6 840 256                 # seal stripped = looks like an old snapshot
$f7 = CopyT $file 'hdr-pcid'; Flip5 $f7 936                       # sealed by an unknown PC
$a = Run $sk @('verify', $f6); $b = Run $sk @('verify', $f7)
Result 'sec5: stripped seal -> "no seal" (46), unknown PC id -> "another PC" (46): never silently trusted' ($a.code -eq 46 -and $a.out -match 'no seal' -and $b.code -eq 46 -and $b.out -match 'ANOTHER PC')

# ---- 4. tampered INDEX / map / records refused (47)
$rs = U32 $file (4096 + 12)                                       # stored size of record 0
$t1 = CopyT $file 'idx-table'; Flip5 $t1 ($tabOff + 20)           # a digest in the record table
$t2 = CopyT $file 'idx-entry'; Flip5 $t2 ($tabOff + 48 + 8)       # offset of entry 1
$t3 = CopyT $file 'idx-map'; Flip5 $t3 ($mapOff + 5)              # chunk map
$t4 = CopyT $file 'rec-hdr'; Flip5 $t4 (4096 + 20)                # record 0 header (its CRC)
$t5 = CopyT $file 'rec-data'; Flip5 $t5 (4096 + 24 + [Math]::Min(64, [Math]::Max(0, $rs - 1)))   # record 0 data
$t6 = CopyT $file 'idx-cut'; $fs = [IO.File]::Open($t6, 'Open', 'ReadWrite'); $fs.SetLength($fs.Length - 48); $fs.Close()   # table cut short
$res = @($t1, $t2, $t3, $t4, $t5, $t6) | ForEach-Object { (Run $sk @('verify', $_)) }
Result 'sec5: tampered record table / table entry / chunk map / record header / record data / truncated table -> all 47' (@($res | Where-Object { $_.code -eq 47 }).Count -eq 6) (($res | ForEach-Object { $_.code }) -join ' ')
Result 'sec5: a changed record is caught by the seal before the CRC (says "does not match the seal")' ($res[4].out -match 'does not match the seal' -and $res[3].out -match 'does not match the seal')
$r = Run $sk @('restore', $t5, '--target', 'T:', '--yes'); Start-Sleep 2
Result 'sec5: restore of a snapshot with one changed data byte refused (47), drive untouched' ($r.code -eq 47 -and (Compare-Object $hm (HashTree 'T:\')).Count -eq 0)

# ---- 5. cross-store: the seal belongs to the snapshot, not to the folder (copy on another volume verifies)
$xs = "$s5\xstore"; New-Item -ItemType Directory -Force $xs | Out-Null; $xf = "$xs\$(Split-Path $file -Leaf)"; Copy-Item $file $xf -Force
$r = Run $sk @('verify', $xf); Result 'sec5: cross-store copy (other volume) verifies with its seal' ($r.code -eq 0 -and $r.out -match 'Seal: ok')

# ---- 6. old-format snapshot (made before this fix): refused until confirmed / trusted, never a parent
Remove-Item 'T:\files\sec5-marker.txt' -Force -ErrorAction SilentlyContinue; 'sec5 old' | Set-Content 'T:\files\sec5.txt'
$env:SK_TEST_NO_SEAL = '1'; $r = Run $sk @('create', 'T:', '--store', 'S:', '--full', '--keep', '0', '--desc', 'sec5old'); Remove-Item Env:SK_TEST_NO_SEAL
$hOld = HashTree 'T:\'
$ro = Tsv5 'sec5old'; $nOld = if ($ro) { $ro[0] } else { '0' }; $fOld = if ($ro) { StorePath5 $ro[8] } else { '' }
$l = Run $sk @('list')
Result 'sec5: snapshot without a seal is listed as old ("NOT SEALED: older format")' ($r.code -eq 0 -and $ro -and $ro[14] -eq 'old' -and $l.out -match 'sec5old\s+\[NOT SEALED: older format\]')
$v = Run $sk @('verify', $nOld); $tc = Run $sk @('trust-check', $nOld)
Result 'sec5: old snapshot: verify refused 46 with the trust hint, trust-check 46 SEAL=old' ($v.code -eq 46 -and $v.out -match 'snapkit trust' -and $tc.code -eq 46 -and $tc.out -match 'SEAL=old')
'sec5 newer' | Set-Content 'T:\files\sec5.txt'; $hN = HashTree 'T:\'
$r = Run $sk @('restore', $nOld, '--target', 'auto', '--yes'); Start-Sleep 2
Result 'sec5: old snapshot: restore refused (46), nothing written' ($r.code -eq 46 -and (Compare-Object $hN (HashTree 'T:\')).Count -eq 0)
$r = Run $sk @('restore', $nOld, '--target', 'auto', '--yes', '--trust-unverified'); Start-Sleep 3
Result 'sec5: old snapshot restores after the one-time confirmation (--trust-unverified) -> drive identical' ($r.code -eq 0 -and $r.out -match 'not sealed by this PC' -and (Compare-Object $hOld (HashTree 'T:\')).Count -eq 0)
$env:SK_TRUST_UNVERIFIED = '1'; $v = Run $sk @('verify', $nOld); Remove-Item Env:SK_TRUST_UNVERIFIED
Result 'sec5: SK_TRUST_UNVERIFIED=1 (boot screen / rescue) = the same confirmation, verify says "NOT sealed (older format)"' ($v.code -eq 0 -and $v.out -match 'NOT sealed \(older format\)')
$r = Run $sk @('create', 'T:', '--store', 'S:', '--keep', '0', '--desc', 'sec5afterold')
Result 'sec5: an unsealed newest snapshot is never the parent: next snapshot is a full one' ($r.code -eq 0 -and $r.out -match 'Full snapshot \(the newest snapshot is not sealed')
$ra = Tsv5 'sec5afterold'
$r = Run $sk @('trust', $nOld)
Result 'sec5: trust without --yes (no console) does nothing (46)' ($r.code -eq 46 -and (Tsv5 'sec5old')[14] -eq 'old')
$sz0 = (Get-Item $fOld).Length; $cnt = U64 $fOld 48
$r = Run $sk @('trust', $nOld, '--yes'); $ro2 = Tsv5 'sec5old'; $v = Run $sk @('verify', $nOld)
Result 'sec5: trust --yes re-checks and seals the old snapshot (table appended, list ok, verify "Seal: ok")' ($r.code -eq 0 -and $r.out -match 'sealed' -and $ro2[14] -eq 'ok' -and $v.code -eq 0 -and $v.out -match 'Seal: ok' -and (Get-Item $fOld).Length -eq ($sz0 + 48 * $cnt))
$t7 = CopyT $fOld 'old-trusted-data'; Flip5 $t7 (4096 + 30)
$r = Run $sk @('verify', $t7); Result 'sec5: once trusted, a change to it is caught (47)' ($r.code -eq 47)
$r = Run $sk @('create', 'T:', '--store', 'S:', '--keep', '0', '--legacy-lznt1', '--desc', 'sec5v1'); $r1 = Tsv5 'sec5v1'
$tr = Run $sk @('trust', $r1[0], '--yes'); $v = Run $sk @('verify', $r1[0])
Result 'sec5: oldest format (0.4 LZNT1, no chunk map): old -> trust -> sealed, verify ok' ($r.code -eq 0 -and $r1[14] -eq 'old' -and $tr.code -eq 0 -and $v.code -eq 0 -and $v.out -match 'Seal: ok')
$fV1 = $r1[8]

# ---- 7. delete merges a sealed parent into its child: the child stays sealed
'sec5 m1' | Set-Content 'T:\files\sec5.txt'
$r = Run $sk @('create', 'T:', '--store', 'S:', '--full', '--keep', '0', '--desc', 'sec5m1'); $m1 = Tsv5 'sec5m1'
'sec5 m2' | Set-Content 'T:\files\sec5.txt'; Remove-Item 'T:\files\rand\r2*.bin' -Force -ErrorAction SilentlyContinue
$r2 = Run $sk @('create', 'T:', '--store', 'S:', '--keep', '0', '--desc', 'sec5m2'); $hM2 = HashTree 'T:\'
$d = Run $sk @('delete', $m1[8]); $m2 = Tsv5 'sec5m2'; $v = Run $sk @('verify', $m2[0])
Result 'sec5: incremental on a sealed parent; deleting the parent merges it, the child keeps a valid seal' ($r2.out -match 'Incremental' -and $d.code -eq 0 -and $m2 -and $m2[14] -eq 'ok' -and $v.code -eq 0 -and $v.out -match 'Seal: ok')

# ---- 8. another PC: plain snapshot = needs trust there (restores after confirming), then sealed for both PCs
$env:SK_TEST_SEAL_PC_KEY = $other5
$ro = Tsv5 'sec5base'; $v = Run $sk @('verify', $num)
Result 'sec5: other PC: plain snapshot listed "other", verify refused 46 ("ANOTHER PC")' ($ro[14] -eq 'other' -and $v.code -eq 46 -and $v.out -match 'ANOTHER PC')
'sec5 pc2' | Set-Content 'T:\files\sec5.txt'
$r = Run $sk @('restore', $num, '--target', 'auto', '--yes', '--trust-unverified'); Start-Sleep 3
Result 'sec5: other PC: the snapshot restores after the confirmation -> drive identical (data rule)' ($r.code -eq 0 -and (Compare-Object $h0 (HashTree 'T:\')).Count -eq 0)
$t = Run $sk @('trust', $num, '--yes'); $v = Run $sk @('verify', $num)
Result 'sec5: other PC: trust seals it for that PC (verify "Seal: ok" there)' ($t.code -eq 0 -and $v.code -eq 0 -and $v.out -match 'Seal: ok')
Remove-Item Env:SK_TEST_SEAL_PC_KEY
$v = Run $sk @('verify', $num); $ro = Tsv5 'sec5base'
Result 'sec5: back on the first PC: its own seal was kept (second slot) -> still ok' ($v.code -eq 0 -and $v.out -match 'Seal: ok' -and $ro[14] -eq 'ok')

# ---- 9. encrypted snapshot: checked with its data key on ANY PC that can open it; survives password change + RESET
$pa = 'Sec5-Pass-1'; $pb = 'Sec5-Pass-2'; $pc = 'Sec5-Pass-3'
Run $sk @('password', 'set', '--new', $pa) | Out-Null
$r = Run $sk @('create', 'T:', '--store', 'S:', '--full', '--keep', '0', '--encrypt', '--desc', 'sec5enc', '--password', $pa)
$re = Tsv5 'sec5enc'; $nE = if ($re) { $re[0] } else { '0' }; $fE = if ($re) { StorePath5 $re[8] } else { '' }
Result 'sec5: encrypted snapshot sealed (PC MAC + data-key MAC)' ($r.code -eq 0 -and $re -and $re[6] -eq '1' -and $re[14] -eq 'ok' -and -not ((Ascii $fE 976 32) -eq ([string][char]0 * 32)))
$env:SK_TEST_SEAL_PC_KEY = $other5
$ro = Tsv5 'sec5enc'; $v = Run $sk @('verify', $nE, '--no-recovery', '--password', $pa)
Result 'sec5: other PC + password: encrypted snapshot listed "pw" and verified with its data key ("Seal: ok", no trust step)' ($ro[14] -eq 'pw' -and $v.code -eq 0 -and $v.out -match 'Seal: ok')
Remove-Item Env:SK_TEST_SEAL_PC_KEY
$e1 = CopyT $fE 'enc-noflag'; Flip5 $e1 484 0x02                  # clear "encrypted"
$a = Run $sk @('verify', $e1, '--password', $pa)
$env:SK_TEST_SEAL_PC_KEY = $other5; $b = Run $sk @('verify', $e1, '--no-recovery', '--password', $pa); Remove-Item Env:SK_TEST_SEAL_PC_KEY
Result 'sec5: "encrypted" flag cleared: refused on this PC (47) and not silently trusted on another PC (46)' ($a.code -eq 47 -and $b.code -eq 46)
$r = Run $sk @('password', 'set', '--password', $pa, '--new', $pb)
$v = Run $sk @('verify', $nE, '--no-recovery', '--password', $pb)
Result 'sec5: password change re-writes the key slots, the seal stays valid' ($r.code -eq 0 -and $v.code -eq 0 -and $v.out -match 'Seal: ok')
$q = Run $sk @('reset-request'); $req = Code5 $q.out 'Request code'
$s = if ($req) { Run $skr5 @('sign', $req, '--key', $rkey5) } else { @{ out = '' } }; $resp = Code5 $s.out 'Reset code'
$r = if ($resp) { Run $sk @('reset-apply', $resp, '--new', $pc) } else { @{ code = -1 } }
$v = Run $sk @('verify', $nE, '--no-recovery', '--password', $pc)
$env:SK_TEST_SEAL_PC_KEY = $other5; $v2 = Run $sk @('verify', $nE, '--no-recovery', '--password', $pc); Remove-Item Env:SK_TEST_SEAL_PC_KEY
Result 'sec5: password RESET (vendor code): encrypted snapshot opens with the new password and its seal is valid (this PC + other PC)' ($r.code -eq 0 -and $v.code -eq 0 -and $v.out -match 'Seal: ok' -and $v2.code -eq 0 -and $v2.out -match 'Seal: ok')
Run $sk @('password', 'clear', '--password', $pc) | Out-Null
Run $sk @('delete', $fE) | Out-Null

# ---- 10. restore system (WinPE simulated): checks the seal; screen + text menu ask before an unsealed snapshot
'sec5 old2' | Set-Content 'T:\files\sec5.txt'
$env:SK_TEST_NO_SEAL = '1'; Run $sk @('create', 'T:', '--store', 'S:', '--full', '--keep', '0', '--desc', 'sec5old2') | Out-Null; Remove-Item Env:SK_TEST_NO_SEAL
$hO2 = HashTree 'T:\'
$env:SK_TEST_PE = '1'; $env:SK_TEST_PE_KEY = $keyf5
$pb5 = Tsv5 'sec5base'; $po = Tsv5 'sec5old2'; $nPE = if ($pb5) { $pb5[0] } else { '0' }; $nO2 = if ($po) { $po[0] } else { '0' }
$v = Run $sk @('verify', $nPE); $vt = Run $sk @('verify', $t5)
Result 'sec5: restore system (PC key from the image): sealed snapshot verifies, a changed one is refused (47)' ($pb5 -and $pb5[14] -eq 'ok' -and $v.code -eq 0 -and $v.out -match 'Seal: ok' -and $vt.code -eq 47)
# (another PC's restore system ignores S: - not registered to it - so the store is named explicitly). A THIRD PC key: the
# "other PC" above legitimately trusted + sealed this snapshot in step 8, so for it exit 0 was correct (run 49762021435)
$third5 = "$s5\third-pc.key"; $k3 = [byte[]]::new(40); [Text.Encoding]::ASCII.GetBytes('SKPCKEY1').CopyTo($k3, 0); $r3 = [byte[]]::new(32); [Security.Cryptography.RandomNumberGenerator]::Fill($r3); $r3.CopyTo($k3, 8); [IO.File]::WriteAllBytes($third5, $k3)
$env:SK_TEST_PE_KEY = $third5; $vo = Run $sk @('verify', $(if ($pb5) { StorePath5 $pb5[8] } else { 'x' }), '--store', 'S:'); $env:SK_TEST_PE_KEY = $keyf5
Result 'sec5: restore system of a THIRD PC (never trusted it): plain snapshot refused (46)' ($vo.code -eq 46)
'sec5 pe changed' | Set-Content 'T:\files\sec5.txt'; $hx = HashTree 'T:\'
$g = Gui5 @('--auto', "restore:$nO2") 'unsealed-stop'
Result 'sec5: boot screen: unsealed snapshot -> "not sealed" screen, nothing restored without the click (46)' ($po -and $po[14] -eq 'old' -and $g.code -eq 46 -and $g.log -match 'SCREEN trust' -and (Compare-Object $hx (HashTree 'T:\')).Count -eq 0)
$env:SK_AUTO_TRUST = '1'; $g = Gui5 @('--auto', "restore:$nO2") 'unsealed-go'; Remove-Item Env:SK_AUTO_TRUST; Start-Sleep 2
Result 'sec5: boot screen: "Use it anyway" -> restore runs, drive identical' ($g.code -eq 0 -and $g.log -match 'TRUST confirmed' -and (Compare-Object $hO2 (HashTree 'T:\')).Count -eq 0)
'sec5 menu changed' | Set-Content 'T:\files\sec5.txt'; $hy = HashTree 'T:\'
$r = Menu5 @("$nO2", '', 'NO', '')
Result 'sec5: text menu: unsealed snapshot -> NO SEAL warning, anything but YES cancels, nothing written' ($r.out -match 'NO SEAL' -and $r.out -match 'Cancelled' -and -not ($r.out -match 'WILL BE REPLACED') -and (Compare-Object $hy (HashTree 'T:\')).Count -eq 0)
$r = Menu5 @("$nO2", '', 'YES', 'YES', '', 'N'); Start-Sleep 2
Result 'sec5: text menu: YES to the seal warning, YES to restore -> drive identical' ($r.out -match 'NO SEAL' -and $r.out -match 'WILL BE REPLACED' -and (Compare-Object $hO2 (HashTree 'T:\')).Count -eq 0)
Remove-Item Env:SK_TEST_PE, Env:SK_TEST_PE_KEY -ErrorAction SilentlyContinue

# ---- 11. screens: boot screen (new "not sealed" screen) + window app build in English and Arabic
$bl = "$logs\skboot-sec5-selftest.txt"; $p = Start-Process $bg5 -ArgumentList @('--selftest', "`"$bl`"") -Wait -PassThru
$bt = if (Test-Path $bl) { Get-Content $bl -Raw -Encoding UTF8 } else { '' }
Result 'sec5: boot screen selftest (string table EN + AR complete, every screen incl. "trust" builds)' ($p.ExitCode -eq 0 -and $bt -match 'PASS  string table complete' -and $bt -match 'trust') "exit=$($p.ExitCode)"
$gl = "$logs\gui-selftest-sec5.txt"; $p = Start-Process (Join-Path $bin 'SnapKit.exe') -ArgumentList @('--selftest', "`"$gl`"") -Wait -PassThru
$gt = if (Test-Path $gl) { Get-Content $gl -Raw -Encoding UTF8 } else { '' }
Result 'sec5: window app selftest (string table EN + AR incl. the trust dialog texts)' ($p.ExitCode -eq 0 -and $gt -match 'PASS  string table complete') "exit=$($p.ExitCode)"

# ---- clean up
foreach ($lbl in 'sec5m2', 'sec5afterold', 'sec5old2', 'sec5old', 'sec5base') { $x = Tsv5 $lbl; if ($x) { Run $sk @('delete', $x[8]) | Out-Null } }
if ($fV1) { Run $sk @('delete', $fV1) | Out-Null }
Remove-Item $s5 -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'T:\files\sec5.txt' -Force -ErrorAction SilentlyContinue
