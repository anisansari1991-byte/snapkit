# sec fix 20 (audit M9) - licensing tamper points that can be closed offline:
#  - the licence test switches (trial bypass + its marker file, clock shift, fake SMBIOS / disk serial, caps, tag) are
#    compiled out of RELEASE builds (checked on the dummy-key release from out-release);
#  - a release engine with a changed byte stops itself (self-hash, exit 87) and takes no snapshot.
# Dot-sourced by run-tests.ps1 (TSEC list). Needs out-release (CI build job builds it for sec4_keys / sec19_hooks / sec20_license).
Log "---- sec fix 20: licence test switches only in TEST builds, changed release engine stops"
$rel20 = Join-Path $root 'out-release'; $rsk20 = Join-Path $rel20 'snapkit64.exe'
if (-not (Test-Path $rsk20)) { Result 'sec20: dummy-key release binaries handed over by the build job (out-release)' $false "(missing $rsk20)" }
else {
    function Has20($file, $txt) { $b = [IO.File]::ReadAllBytes($file); return ([Text.Encoding]::Unicode.GetString($b).Contains($txt) -or [Text.Encoding]::ASCII.GetString($b).Contains($txt)) }
    $names20 = @('SK_LIC_TEST_BYPASS', 'SK_LIC_SHIFT_DAYS', 'SK_LIC_TEST_SMBIOS', 'SK_LIC_TEST_DISKSERIAL', 'SK_LIC_TEST_MAXSNAPS', 'SK_LIC_TEST_TAG', 'snapkit-lic-test-bypass')
    $f20 = @(); foreach ($e in 'snapkit64.exe', 'snapkit32.exe') { foreach ($n in $names20) { if (Has20 (Join-Path $rel20 $e) $n) { $f20 += "${e}:$n" } } }
    Result 'sec20 A1: release engines (64 + 32) do not contain the licence test switches or the bypass file name' ($f20.Count -eq 0) ($f20 -join ' ')
    Result 'sec20 A2: the TEST build still has them' ((Has20 $sk 'SK_LIC_TEST_BYPASS') -and (Has20 $sk 'SK_LIC_SHIFT_DAYS'))

    $s1 = Run $rsk20 @('license', 'status', '--tsv')
    $env:SK_LIC_SHIFT_DAYS = '400'; $env:SK_LIC_TEST_BYPASS = '0'
    try { $s2 = Run $rsk20 @('license', 'status', '--tsv') } finally { $env:SK_LIC_SHIFT_DAYS = $null; $env:SK_LIC_TEST_BYPASS = '1' }
    $st1 = (($s1.out | Select-Object -First 1) -split "`t")[0]; $st2 = (($s2.out | Select-Object -First 1) -split "`t")[0]
    Result 'sec20 B1: release ignores the clock-shift switch (400 days later would end the trial): still trial' ($st1 -eq 'trial' -and $st2 -eq 'trial') "before: $st1 / with switch: $st2"

    $d20 = 'C:\sk20'; Remove-Item $d20 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d20 | Out-Null
    $bad = "$d20\snapkit64.exe"; $bytes = [IO.File]::ReadAllBytes($rsk20); $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0x5A; [IO.File]::WriteAllBytes($bad, $bytes)
    $t1 = Run $bad @('license', 'status')
    $t2 = Run $bad @('create', 'T:', '--store', 'S:', '--desc', 'sec20-changed') $null 300
    $l20 = Run $sk @('list', '--store', 'S:')
    Result 'sec20 C1: a release engine with one changed byte says so and stops (87)' ($t1.code -eq 87 -and ($t1.out -join ' ') -match 'changed') ($t1.out | Select-Object -Last 2)
    Result 'sec20 C2: ... and takes no snapshot' ($t2.code -eq 87 -and ($l20.out -join "`n") -notmatch 'sec20-changed') "exit $($t2.code)"
    Remove-Item $d20 -Recurse -Force -ErrorAction SilentlyContinue
}
