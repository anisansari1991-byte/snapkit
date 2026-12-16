# sec fix 4 (security audit 2026-12-15, H4: release builds fell back to the TEST keys) - dot-sourced by run-tests.ps1
# after the smoke check. The Linux build job already proved (tests/build/release-key-check.sh) that a release build without
# real keys fails and that a release build with DUMMY non-test public keys succeeds; it hands those dummy-key release
# binaries over in out-release\. Here, on Windows:
#   - the TEST build says TEST BUILD (engine about / --version / usage, setup banner, GUI + boot screen strings)
#   - the dummy-key RELEASE build shows nothing extra: same about text and credit, no TEST anywhere, and it ignores the
#     test-only licence switches (fake clock, test bypass) that the TEST build honours
#   - no release exe carries a TEST public key or a private key marker
Log "---- sec fix 4: H4 release key check"
$rel = Join-Path $root 'out-release'
function HasUtf16($file, $text) { $b = [IO.File]::ReadAllBytes($file); $u = [Text.Encoding]::Unicode.GetString($b); return $u.Contains($text) -or [Text.Encoding]::Unicode.GetString($b, 1, $b.Length - 1).Contains($text) }
function HasAscii($file, $text) { return [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($file)).Contains($text) }

# ---- 1. the TEST build reports TEST
$r = Run $sk @('about')
Result 'sec4: TEST engine about says "0.7 TEST BUILD" + never ship, credit kept' ($r.code -eq 0 -and $r.out -match 'SnapKit 0\.7 TEST BUILD' -and $r.out -match 'never ship' -and $r.out -match 'Developed by Anis Ansari')
$r = Run $sk @('--version'); Result 'sec4: TEST engine --version says TEST BUILD' ($r.out -match '0\.7 TEST BUILD')
$r = Run (Join-Path $bin 'snapkit32.exe') @('about'); Result 'sec4: TEST 32-bit engine about says TEST BUILD' ($r.out -match '0\.7 TEST BUILD')
$r = Run $sk @(); Result 'sec4: TEST engine usage line says TEST BUILD' ($r.out -match 'SnapKit 0\.7 TEST BUILD')
$r = Run (Join-Path $bin 'SnapKitSetup.exe') @('/help') $null 120
Result 'sec4: TEST setup banner says "Setup 0.7 TEST BUILD"' ($r.out -match 'SnapKit Setup 0\.7 TEST BUILD' -and $r.out -match 'Developed by Anis Ansari')
Result 'sec4: TEST GUI (64 + 32) and boot screens (64 + 32) carry the TEST BUILD marker' ((HasUtf16 (Join-Path $bin 'SnapKit.exe') 'TEST BUILD') -and (HasUtf16 (Join-Path $bin 'SnapKit-x86.exe') 'TEST BUILD') -and
    (HasUtf16 (Join-Path $bin 'skboot64.exe') '0.7 TEST BUILD') -and (HasUtf16 (Join-Path $bin 'skboot32.exe') '0.7 TEST BUILD'))

# ---- 2. the dummy-key RELEASE build
$rsk = Join-Path $rel 'snapkit64.exe'
if (-not (Test-Path $rsk)) {
    Result 'sec4: dummy-key release binaries handed over by the build job (out-release)' $false "(missing $rsk)"
} else {
    $exes = @('snapkit64.exe','snapkit32.exe','SnapKit.exe','SnapKit-x86.exe','skboot64.exe','skboot32.exe','SnapKitSetup.exe') | ForEach-Object { Join-Path $rel $_ }
    Result 'sec4: dummy-key release binaries handed over by the build job (out-release)' (@($exes | Where-Object { Test-Path $_ }).Count -eq 7)
    $r = Run $rsk @('about')
    Result 'sec4: RELEASE engine about = "SnapKit 0.7" + credit + zstd, no TEST' ($r.code -eq 0 -and $r.out -match '(?m)^SnapKit 0\.7\s*$' -and $r.out -match 'Developed by Anis Ansari' -and $r.out -match 'anis.ansari1991@gmail.com' -and $r.out -match 'zstd' -and $r.out -notmatch 'TEST')
    $r = Run (Join-Path $rel 'snapkit32.exe') @('--version'); Result 'sec4: RELEASE 32-bit engine --version has no TEST' ($r.code -eq 0 -and $r.out -match '0\.7' -and $r.out -notmatch 'TEST')
    $r = Run $rsk @(); Result 'sec4: RELEASE engine usage line has no TEST' ($r.out -match 'SnapKit 0\.7 - ' -and $r.out -notmatch 'TEST BUILD')
    $r = Run (Join-Path $rel 'SnapKitSetup.exe') @('/help') $null 120
    Result 'sec4: RELEASE setup banner = "SnapKit Setup 0.7", no TEST' ($r.out -match 'SnapKit Setup 0\.7  -' -and $r.out -notmatch 'TEST' -and $r.out -match 'Developed by Anis Ansari')
    Result 'sec4: RELEASE engine keeps the company name Anis Ansari' ((Get-Item $rsk).VersionInfo.CompanyName -eq 'Anis Ansari')
    $noMark = @($exes | Where-Object { (HasUtf16 $_ 'TEST BUILD') -or (HasAscii $_ 'TEST BUILD') }).Count -eq 0
    Result 'sec4: no RELEASE exe (engine, GUI, boot screen, setup) carries the TEST BUILD marker' $noMark
    # TEST public keys (hex) from src/sk_build.h + private key file markers must not be in any release exe
    $hdr = Get-Content (Join-Path $root 'src\sk_build.h') -Raw
    $tk = @([regex]::Matches($hdr, 'define SK_TEST_\w+_PUBKEY_HEX +"([0-9a-f]{128})"') | ForEach-Object { $_.Groups[1].Value })
    $leak = @()
    foreach ($e in $exes) { foreach ($k in ($tk + @('SKLIC-P256-PRIVATE','SKRESET-P256-PRIVATE'))) { if ((HasAscii $e $k) -or (HasUtf16 $e $k)) { $leak += "$(Split-Path $e -Leaf):$($k.Substring(0,8))" } } }
    Result 'sec4: no RELEASE exe carries a TEST public key (reset, licence, online, update) or a private key marker' ($tk.Count -eq 4 -and $leak.Count -eq 0) ($leak -join ' ')
    Result 'sec4: the TEST engine does carry the TEST keys (sanity for the check above)' (@($tk | Where-Object { HasAscii $sk $_ }).Count -eq 4)

    # ---- 3. test-only licence switches: honoured by TEST, ignored by RELEASE
    # first status starts a trial now, the second asks for it 30 days later (SK_LIC_SHIFT_DAYS) with the CI bypass off
    $env:SK_LIC_TEST_BYPASS = '0'; $env:SK_LIC_TEST_TAG = 'sec4test'
    Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue
    $t1 = Run $sk @('license','status','--tsv'); $env:SK_LIC_SHIFT_DAYS = '30'; $t2 = Run $sk @('license','status','--tsv')
    Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue; $env:SK_LIC_TEST_TAG = 'sec4rel'
    $r1 = Run $rsk @('license','status','--tsv'); $env:SK_LIC_SHIFT_DAYS = '30'; $r2 = Run $rsk @('license','status','--tsv')
    Remove-Item Env:SK_LIC_SHIFT_DAYS, Env:SK_LIC_TEST_TAG -ErrorAction SilentlyContinue; $env:SK_LIC_TEST_BYPASS = '1'
    Result 'sec4: TEST engine honours the fake clock (trial now -> ended 30 days later)' ($t1.out -match '^trial\t' -and $t2.out -match '^ended\t')
    Result 'sec4: RELEASE engine ignores the fake clock + test tag (still trial)' ($r1.out -match '^trial\t' -and $r2.out -match '^trial\t')
    # with the CI bypass marker file present and SK_LIC_TEST_BYPASS=1, a release engine still applies the real gate:
    # its licence status reads the real state (trial days counted), not the bypass default
    $r3 = Run $rsk @('license','status')
    Result 'sec4: RELEASE engine ignores the CI bypass (license status shows the real trial, no TEST note)' ($r3.out -match 'SnapKit 0\.7 - ' -and $r3.out -notmatch 'TEST')
}
