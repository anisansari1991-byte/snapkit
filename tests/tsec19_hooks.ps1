# sec fix 19 (audit M8) - test / override hooks only in TEST builds:
#  - a RELEASE build (dummy keys, out-release, built by the CI build job for sec4_keys / sec19_hooks) ignores SK_LAN_DIR,
#    SK_LAN_VIA, SK_LAN_NAME, SK_LAN_PORTS, SK_WINGET, SK_CLOUD_CHUNK_KB / NOBROWSER / TIMEOUT / STOP_AFTER, SK_TEST_NOW,
#    SK_NO_USN, SK_TEST_NO_SEAL, SK_TEST_PE(_KEY), SK_TEST_VSS_FAIL (engine), SK_ENGINE, SK_GUI_TRACE, SK_SELFTEST_* (GUI),
#    SK_WINRE_SRC / NOLOCAL, SK_SETUP_TEST_* (setup) - the names are not even in the release programs;
#  - a RELEASE build talks only to https://api.telegram.org and Google: "telegram api" / "cloud api" are refused.
# Dot-sourced by run-tests.ps1 (TSEC list).
Log "---- sec fix 19: test hooks only in TEST builds, fixed Telegram / Google servers in release"
$rel19 = Join-Path $root 'out-release'; $rsk19 = Join-Path $rel19 'snapkit64.exe'
if (-not (Test-Path $rsk19)) { Result 'sec19: dummy-key release binaries handed over by the build job (out-release)' $false "(missing $rsk19)" }
else {
    function Has16($file, $txt) { $b = [IO.File]::ReadAllBytes($file); $s = [Text.Encoding]::Unicode.GetString($b); $a = [Text.Encoding]::ASCII.GetString($b); return ($s.Contains($txt) -or $a.Contains($txt)) }
    $hooks = @{ 'snapkit64.exe' = @('SK_LAN_DIR','SK_LAN_VIA','SK_LAN_NAME','SK_LAN_PORTS','SK_WINGET','SK_CLOUD_TIMEOUT','SK_CLOUD_STOP_AFTER','SK_TEST_NOW','SK_NO_USN','SK_TEST_PE_KEY');
                'snapkit32.exe' = @('SK_LAN_DIR','SK_LAN_VIA','SK_WINGET','SK_CLOUD_TIMEOUT','SK_TEST_NOW','SK_TEST_PE_KEY');
                'SnapKit.exe' = @('SK_ENGINE','SK_GUI_TRACE','SK_SELFTEST_CLOUD'); 'SnapKit-x86.exe' = @('SK_ENGINE','SK_GUI_TRACE');
                'SnapKitSetup.exe' = @('SK_WINRE_SRC','SK_WINRE_NOLOCAL','SK_SETUP_TEST_IMGFAIL') }
    $found = @(); foreach ($k in $hooks.Keys) { foreach ($n in $hooks[$k]) { if (Has16 (Join-Path $rel19 $k) $n) { $found += "${k}:$n" } } }
    Result 'sec19 A1: release programs do not contain the test hook names (engine 64 + 32, GUI 64 + 32, setup)' ($found.Count -eq 0) ($found -join ' ')
    $tfound = @(); foreach ($n in 'SK_LAN_DIR','SK_WINGET','SK_TEST_NOW') { if (Has16 $sk $n) { $tfound += $n } }
    $gfound = (Has16 (Join-Path $bin 'SnapKit.exe') 'SK_ENGINE')
    Result 'sec19 A2: the TEST build still has them (the CI tests keep working)' ($tfound.Count -eq 3 -and $gfound) ($tfound -join ' ')

    $r1 = Run $rsk19 @('telegram', 'api', 'http://127.0.0.1:9/')
    $r2 = Run $rsk19 @('cloud', 'api', 'http://127.0.0.1:9/')
    $ini = Join-Path $env:ProgramData 'SnapKit\settings.ini'; $iniTxt = if (Test-Path $ini) { Get-Content $ini -Raw } else { '' }
    Result 'sec19 B1: release: "telegram api <other server>" refused, nothing saved' ($r1.code -ne 0 -and $r1.out -match 'api\.telegram\.org' -and $iniTxt -notmatch 'telegramapi=http://127') ($r1.out)
    Result 'sec19 B2: release: "cloud api <other server>" refused, nothing saved' ($r2.code -ne 0 -and $r2.out -match 'Google' -and $iniTxt -notmatch 'cloudapi=http://127') ($r2.out)
    $r3 = Run $sk @('telegram', 'api', 'http://127.0.0.1:9/'); Run $sk @('telegram', 'api') | Out-Null
    Result 'sec19 B3: TEST build: the mock server setting still works (for the CI mock tests)' ($r3.code -eq 0 -and $r3.out -match '127\.0\.0\.1') ($r3.out)
}
