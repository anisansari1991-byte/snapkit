# SnapKit automated tests on a GitHub Actions Windows runner (runs as Administrator).
# Uses throw-away VHDX disks; never touches the runner's real data except a BCD entry in test 9.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
# binaries are compiled from source by the CI build job (build.sh) into out/ - never the committed bin/ files
$bin  = if ($env:SK_BIN) { $env:SK_BIN } else { Join-Path $root 'out' }
$logs = Join-Path $root 'logs'; New-Item -ItemType Directory -Force $logs | Out-Null
$sk   = Join-Path $bin 'snapkit64.exe'
$results = [System.Collections.Generic.List[string]]::new()
# 0.5b features are switched on one at a time; each one adds its test file here once it is built (tests/t05b_<name>.ps1)
$T05B = @('zstd','exclude','incremental','gfs','skip','verify','background','storemap','move','nas','health','gui')
# 0.5c features, same rule (tests/t05c_<name>.ps1, run right after the 0.5b feature tests)
$T05C = @('audit','delta','diff','restdel','watch','bootkey','rescue','shield','telegram','report')
$T05B_AFTER_SETUP = @('setup')
$T05B_END = @('uninstall')
# 0.6 features, same one-by-one rule (tests/t06_<name>.ps1, run at the very end)
$T06 = @('deploy','clone','hwfix','datashift','cloud','console','bootgui')
$TSEC = @('sec1_acl','sec2_setup','sec3_boot','sec4_keys','vss_abort','sec5_hdrauth','sec6_bounds','sec7_cert','sec8_ntfs','sec9_update_image','fix_storereg_gui','sec11_winre','sec12_shield','sec13_lan','sec14_pair','sec15_console','sec16_pwstrength','sec17_reset','sec18_paths','sec19_hooks','sec20_license','sec21_info','sec22_telegram','sec23_setupfiles','sec24_eventlog','sec25_watch','sec26_tls','sec27_arabic','sec28_msi','gui_pass','fix_timing','fix_vsswriters','fix_reinstall','fix_selfcheck','fix_selfrepair')   # tfix_selfrepair.ps1 = self-repair (2026-12-24): program files changed by another program (virus-like byte changes like the real sample) are put back from sealed copies (engine at start, window app repairs the engine, engine repairs the rest, file in use, SYSTEM task, WinPE copy), sealed copy changed / missing -> 87 + /update, locked program folder (owner SYSTEM) with setup / update / uninstall, two stores -> find names the one with snapshots; tfix_selfcheck.ps1 = self-check fix (2026-12-24): a genuine install / reinstall over an older build never reports 'program file changed' (file in use = not tampering, parallel starts, real modification still 87, clock behind = trial / clock with the real reason); tfix_reinstall.ps1 = reinstall fix (2026-12-23): a reinstall REUSES the hidden store partition an earlier install left (no shrink, no new partition, old snapshots still verify), uninstall keeps or (asked, EN + AR) deletes it and gives the space back, MBR with 3 primary partitions -> extended + logical, 4 primary -> plain EN + AR stop before shrinking;   # tfix_vsswriters.ps1 = vss writers fix (2026-12-23): VSS writers not answering (0x80042318) -> retries + snapshot without writers; real reason of a failed snapshot (snapshot-why), setup exit 5 finishes every step; trial starts at install, licence reasons with dates;   # tfix_timing.ps1 = feature timing: Time line + timing.log for snapshots / restores, timing-log command, GUI Timing log button; tgui_pass.ps1 = GUI completeness pass ("gui pass N: " commits: new buttons / setup wizard, EN + AR, RTL; build + smoke + GUI selftest only); tsec28_msi.ps1 = sec fix 28: MSI installs paused again (msiexec.exe / wusa.exe from System32 paused at most 3 minutes, other Windows programs still never paused); tsec27_arabic.ps1 = sec fix 27: Arabic text for the new security messages (GUI chat id rule, refused reset code, schedule refusal; setup deploy ini); tsec26_tls.ps1 = sec fix 26: TLS 1.2 / 1.3 only on Windows 8.1+ (Windows 7 / 8 keep the TLS 1.0 / 1.1 fallback), GitHub actions pinned to commits; tsec25_watch.ps1 = sec fix 25: install watcher never pauses Windows programs, 3-minute limit, leftover pause undone; tsec24_eventlog.ps1 = sec fix 24: every audit entry also in the Windows Event Log; tsec23_setupfiles.ps1 = sec fix 23: automatic snapkit-deploy.ini only when an administrator owns it, boot.wim/sdi SHA-256 shown; tsec22_telegram.ps1 = sec fix 22: Telegram commands only from the owner's private chat, PIN message deleted, growing lockout; tsec21_info.ps1 = sec fix 21: info output safe for cmd, rescue.cmd takes only FILE/LETTER/SIZE_MB/DATE; tsec20_license.ps1 = sec fix 20: licence test switches compiled out of release, changed release engine stops (87); tsec19_hooks.ps1 = sec fix 19: test hooks only in TEST builds (release programs checked from out-release), Telegram / Google servers fixed in release; tsec18_paths.ps1 = sec fix 18: SYSTEM tasks only from an admin-only folder (or Program Files), DLLs from System32, winget never from PATH; tsec17_reset.ps1 = sec fix 17: vendor reset codes bound to the password state, 7-day expiry, used list; tsec16_pwstrength.ps1 = sec fix 16: restore password 8+ characters (hint for easy ones), PBKDF2 600k, Telegram PIN 6+ digits; tsec15_console.ps1 = sec fix 15: console snapshot only to a store of that PC, remote restore password lockout (5 wrong -> 15 minutes); tsec14_pair.ps1 = sec fix 14: LAN pairing + every connection with ephemeral ECDH (no offline code guessing, forward secrecy), 12-character code; tsec13_lan.ps1 = sec fix 13: LAN agent off until allowed, private networks only, no blocking by silent connections, discovery without names; tsec12_shield.ps1 = sec fix 12: ransomware shield pauses the program that touched the most changed files (not the most bytes), Microsoft-signed programs only with strong evidence; tsec11_winre.ps1 = sec fix 11: WinRE fallback chain (hidden copy, Windows ISO or USB, clear message when nothing is found); tfix_storereg_gui.ps1 = sec fix 10: GUI "Trust this backup drive" button runs store-register; tsec9_update_image.ps1 = sec fix 9: SnapKitSetup /update refreshes the restore image (new engine + menus at boot; old image kept on failure); tsec8_ntfs.ps1 = sec fix 8: H7 + M4 NTFS reader bounds, unsafe snapshot names refused, no writes through junctions / links; tsec7_cert.ps1 = sec fix 7: H5 SnapKit certificate never trusted, removed on setup / update / uninstall; tsec6_bounds.ps1 = sec fix 6: H6 crafted .ski files refused cleanly (bounds checks); tsec5_hdrauth.ps1 = sec fix 5: H2 sealed snapshot header + index; security fixes after the 2026-12-15 audit: tests/t<name>.ps1, tsec1_acl.ps1 = sec fix 1: C1 + C2 permissions, tsec2_setup.ps1 = sec fix 2: H1 setup work folder, tsec3_boot.ps1 = sec fix 3: H3 boot screen gate, tsec4_keys.ps1 = sec fix 4: H4 release key check (TEST marker; release build with dummy keys from out-release), tvss_abort.ps1 = vss fix: a failed VSS snapshot set is always aborted
$T07 = @('license','online','apk')   # 0.7 features: tests/t07_<name>.ps1, run last - F1 licence + trial, F2 online activation + update, F3 Android apps (needs out-android\skcore-cli.jar from the CI android job)
$T06_NEED_SETUP = @('deploy')   # 0.6 tests that reuse the restore image built by section 7 (the others build their own disks)
# CI test selection (saves Actions minutes; tests/ci-select.sh sets these from the commit message / changed files):
#   SK_FULL=1          -> everything below (workflow_dispatch full=true, or [full] in the commit message)
#   SK_ONLY=a,b        -> smoke check + only those feature test files + the sections they need
#   neither            -> smoke check only (exe starts, credit, test disks, create/list/verify, GUI start/close)
# Running the script by hand with neither variable set and no CI (GITHUB_ACTIONS unset) runs everything, as before.
$FULL = ($env:SK_FULL -eq '1') -or (-not $env:GITHUB_ACTIONS -and -not $env:SK_ONLY)
$ONLY = @(($env:SK_ONLY -split '[,; ]+') | Where-Object { $_ })
if (-not $FULL) {
    $T05B = @($T05B | Where-Object { $ONLY -contains $_ }); $T05C = @($T05C | Where-Object { $ONLY -contains $_ })
    $T06 = @($T06 | Where-Object { $ONLY -contains $_ }); $T07 = @($T07 | Where-Object { $ONLY -contains $_ }); $TSEC = @($TSEC | Where-Object { $ONLY -contains $_ }); $T05B_AFTER_SETUP = @($T05B_AFTER_SETUP | Where-Object { $ONLY -contains $_ })
}
# core sections 4-6d (restore, rotation, 0.4 disks + rescue, 0.5a) build the disks/store state the 0.5b/0.5c tests use
$NEED_CORE  = $FULL -or ($T05B.Count + $T05C.Count + $T05B_AFTER_SETUP.Count) -gt 0
# section 7 (full setup) builds the restore image the 0.6 tests reuse; the uninstall test then leaves the PC clean for them
$NEED_SETUP = $FULL -or $T05B_AFTER_SETUP.Count -gt 0 -or @($T06 | Where-Object { $T06_NEED_SETUP -contains $_ }).Count -gt 0 -or $ONLY -contains 'uninstall'
if (-not $FULL) { $T05B_END = if ($NEED_SETUP) { @('uninstall') } else { @() } }
$NEED_USB   = $FULL -or $ONLY -contains 'rescueusb'
$mode = if ($FULL) { 'FULL suite' } else { "selective: only=[$($ONLY -join ',')] core=$NEED_CORE setup=$NEED_SETUP rescueusb=$NEED_USB (whole suite: [full] in the commit message or workflow_dispatch full=true)" }
if (-not (Test-Path (Join-Path $bin 'snapkit64.exe'))) { Write-Host "==> FAIL : no build in $bin (run build.sh)"; Write-Host "Failures: 1 of 1"; exit 1 }
# sec fix 18 (M7): SnapKit refuses SYSTEM tasks from a folder normal users can change, so the build folder is made
# admin-only like C:\Program Files (owner Administrators; Administrators + SYSTEM full, Users read + run).
icacls $bin /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
icacls $bin /setowner '*S-1-5-32-544' /T /C | Out-Null
icacls "$bin\*" /reset /T /C | Out-Null

# 0.7: CI builds use the TEST licence key; the bypass marker lets every other test run without trial limits.
# t07_license.ps1 switches it off (SK_LIC_TEST_BYPASS=0) to test the real gate. Release builds ignore both.
Set-Content "$env:SystemDrive\snapkit-lic-test-bypass.txt" 'SnapKit CI test bypass (test builds only)'
$env:SK_LIC_TEST_BYPASS = '1'
function Log($m) { $line = '[' + (Get-Date).ToString('HH:mm:ss') + '] ' + $m; Write-Host $line; Add-Content "$logs\all.log" $line }
function Result($name, $ok, $info='') { $s = if ($ok) {'PASS'} else {'FAIL'}; $results.Add("$s  $name  $info"); Log "==> $s : $name $info" }
function Run($exe, $argList, $stdin=$null, $timeoutSec=600) {
    # every command gets a time limit (a hang becomes one FAIL instead of a stuck CI run) and a closed stdin
    Log "> $exe $argList"
    $psi = [Diagnostics.ProcessStartInfo]::new($exe)
    foreach ($a in @($argList)) { if ($a -ne $null) { $psi.ArgumentList.Add([string]$a) } }
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.RedirectStandardInput = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8; $psi.CreateNoWindow = $true
    $p = [Diagnostics.Process]::Start($psi)
    $so = $p.StandardOutput.ReadToEndAsync(); $se = $p.StandardError.ReadToEndAsync()
    if ($stdin -ne $null) { try { $p.StandardInput.Write([string]$stdin) } catch {} }
    try { $p.StandardInput.Close() } catch {}
    if (-not $p.WaitForExit($timeoutSec * 1000)) { try { $p.Kill($true) } catch {}; Log "    TIMEOUT after $timeoutSec s - killed"; $code = -999 } else { $p.WaitForExit(); $code = $p.ExitCode }
    $text = ''; try { $text = $so.Result + $se.Result } catch {}
    $out = @($text -split "`r?`n" | Where-Object { $_ -ne '' })
    $out | ForEach-Object { Log "    $_" }
    Log "    (exit $code)"
    return @{ code = $code; out = ($out -join "`n") }
}
function DiskPart([string[]]$lines) {
    $f = "$env:TEMP\dp_$([guid]::NewGuid()).txt"; $lines | Set-Content $f -Encoding ascii
    $r = Run 'diskpart.exe' @('/s', $f); Remove-Item $f; return $r
}
function NewVhd($path, $mb, $label, $letter) {
    DiskPart @("create vdisk file=`"$path`" maximum=$mb type=expandable", "attach vdisk", "convert gpt",
               "create partition primary", "format fs=ntfs label=$label quick", "assign letter=$letter") | Out-Null
    return (Test-Path "${letter}:\")
}
function HashTree($dir) {
    Get-ChildItem $dir -Recurse -File -Force -ErrorAction SilentlyContinue |
      Where-Object { $_.FullName -notmatch 'System Volume Information|\$RECYCLE' } |
      ForEach-Object { "{0}|{1}" -f $_.FullName.Substring(3), (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object
}

# ---------------------------------------------------------------- 1. environment
Log "OS: $((Get-CimInstance Win32_OperatingSystem).Caption) $([Environment]::OSVersion.Version)"
Run 'reagentc.exe' @('/info') | Out-Null
Run 'bcdedit.exe' @('/enum','{current}') | Out-Null
$winre = Test-Path "$env:WINDIR\System32\Recovery\Winre.wim"
Log "Winre.wim in System32\Recovery: $winre"
Get-PSDrive -PSProvider FileSystem | ForEach-Object { Log "Drive $($_.Name): free $([math]::Round($_.Free/1GB,1)) GB" }
$vdir = if (Test-Path 'D:\') { 'D:\sktest' } else { 'C:\sktest' }
New-Item -ItemType Directory -Force $vdir | Out-Null
Log "Test mode: $mode"
Result 'exe starts (usage)' ((Run $sk @()).out -match 'snapkit')
$r = Run $sk @('about'); Result 'credit shown (about)' ($r.out -match 'Developed by Anis Ansari' -and $r.out -match 'anis.ansari1991@gmail.com')
Result 'exe properties: company Anis Ansari' ((Get-Item $sk).VersionInfo.CompanyName -eq 'Anis Ansari')

# ---------------------------------------------------------------- 2. test disks
$okT = NewVhd "$vdir\data.vhdx" 6144 'DATA' 'T'
$okS = NewVhd "$vdir\store.vhdx" 4096 'SNAPSTORE' 'S'
Result 'create test VHDs' ($okT -and $okS)
New-Item -ItemType Directory -Force 'T:\files\dll','T:\files\rand' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.dll" | Select-Object -First 600 | Copy-Item -Destination 'T:\files\dll' -ErrorAction SilentlyContinue
$rng = [System.Random]::new(42)
for ($i=0; $i -lt 40; $i++) { $b = New-Object byte[] (1MB + $rng.Next(0,4MB)); $rng.NextBytes($b); [IO.File]::WriteAllBytes("T:\files\rand\r$i.bin", $b) }
"hello snapkit" | Set-Content 'T:\files\note.txt'
$before = HashTree 'T:\'
Log "T: files hashed: $($before.Count)"

# ---------------------------------------------------------------- 3. create / list / verify
Run $sk @('volumes') | Out-Null
$t0 = Get-Date
$r = Run $sk @('create','T:','--store','auto','--keep','5','--desc','test base')
Result 'create T: snapshot' ($r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$r = Run $sk @('list','--store','auto');      Result 'list shows snapshot' ($r.code -eq 0 -and $r.out -match 'test base')
$r = Run $sk @('verify','1','--store','auto'); Result 'verify #1' ($r.code -eq 0)
Get-ChildItem 'S:\' -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { Log "store: $($_.FullName) $([math]::Round($_.Length/1MB,1)) MB" }

# helpers used by several sections and feature test files
function SnapNum($out, $pattern) { $n = $null; foreach ($l in ($out -split "`n")) { if ($l -match $pattern -and $l -match '^\s*(\d+)\s') { $n = $Matches[1] } }; return $n }
function NewBlankVhd($path, $mb) {
    DiskPart @("create vdisk file=`"$path`" maximum=$mb type=expandable", "attach vdisk") | Out-Null
    Start-Sleep 2
    return (Get-Disk | Where-Object { $_.Location -eq $path } | Select-Object -First 1).Number
}
function ReattachVhd($path, $letter) {
    DiskPart @("select vdisk file=`"$path`"", "attach vdisk") | Out-Null
    Start-Sleep 2
    if (-not (Test-Path "${letter}:\")) {
        $dn = (Get-Disk | Where-Object { $_.Location -eq $path } | Select-Object -First 1).Number
        $pp = Get-Partition -DiskNumber $dn -ErrorAction SilentlyContinue | Where-Object { $_.Type -ne 'Reserved' -and $_.Size -gt 100MB } | Select-Object -First 1
        if ($pp) { $pp | Set-Partition -NewDriveLetter $letter -ErrorAction SilentlyContinue }
        Start-Sleep 1
    }
    return (Test-Path "${letter}:\")
}
# Full suite (or a selective run that also ran core / setup / 0.6 sections): the 0.7 and security test files were written and checked in selective runs, where they start right
# after the smoke check (fresh runner, T: data drive, S: SNAPSTORE store, snapshot 'test base'). In a full run the core
# sections, setup (detaches store.vhdx) and the 0.6 tests change that state first (final full run 50048867904: 88
# failures, almost all "drive S does not exist" / 'test base' gone). This puts the PC back into the smoke state.
function ResetSmokeState($why) {
    Log "---- full suite: back to the smoke state before $why (fresh T: + S:, fresh SnapKit state) ----"
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and ($_.Path -like "$bin\*" -or $_.Path -like "$env:ProgramFiles\SnapKit\*" -or $_.Path -like "$env:TEMP\setup_*") } |
        ForEach-Object { try { $_.Kill($true) } catch {} }
    if (Test-Path "$env:ProgramFiles\SnapKit\uninstall.cmd") { Run 'cmd.exe' @('/c', "$env:ProgramFiles\SnapKit\uninstall.cmd") | Out-Null }
    Get-ScheduledTask -TaskName 'SnapKit*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    foreach ($d in @(Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.Location -like "$vdir\*" })) { DiskPart @("select vdisk file=`"$($d.Location)`"", 'detach vdisk') | Out-Null }
    Remove-Item "$vdir\data.vhdx", "$vdir\store.vhdx" -Force -ErrorAction SilentlyContinue
    foreach ($f in "$env:ProgramData\SnapKit", "$env:ProgramData\SnapKitLicense") { if (Test-Path $f) { takeown /f $f /r /d y 2>&1 | Out-Null; icacls $f /reset /t /c 2>&1 | Out-Null; Remove-Item $f -Recurse -Force -ErrorAction SilentlyContinue } }
    Remove-Item 'HKLM:\SOFTWARE\SnapKit', 'HKLM:\SOFTWARE\Classes\SnapKit' -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($v in @(Get-ChildItem Env: | Where-Object { $_.Name -like 'SK_*' -and @('SK_FULL','SK_ONLY','SK_GUI_TRACE') -notcontains $_.Name })) { Remove-Item "Env:$($v.Name)" -ErrorAction SilentlyContinue }
    $env:SK_LIC_TEST_BYPASS = '1'
    $okT = NewVhd "$vdir\data.vhdx" 6144 'DATA' 'T'
    $okS = NewVhd "$vdir\store.vhdx" 4096 'SNAPSTORE' 'S'
    New-Item -ItemType Directory -Force 'T:\files\dll','T:\files\rand' | Out-Null
    Get-ChildItem "$env:WINDIR\System32\*.dll" | Select-Object -First 600 | Copy-Item -Destination 'T:\files\dll' -ErrorAction SilentlyContinue
    $rg = [System.Random]::new(42)
    for ($i=0; $i -lt 40; $i++) { $b = New-Object byte[] (1MB + $rg.Next(0,4MB)); $rg.NextBytes($b); [IO.File]::WriteAllBytes("T:\files\rand\r$i.bin", $b) }
    "hello snapkit" | Set-Content 'T:\files\note.txt'
    $script:before = HashTree 'T:\'
    $r = Run $sk @('create','T:','--store','auto','--keep','5','--desc','test base')
    $l = Run $sk @('list','--store','auto')
    Result "full suite: fresh smoke state before $why (T: + S:, snapshot 'test base')" ($okT -and $okS -and $r.code -eq 0 -and $l.out -match 'test base' -and -not (Test-Path "$env:ProgramFiles\SnapKit\snapkit64.exe"))
}
if ($NEED_CORE) {   # ---- core sections 4-6d (skipped in a selective run that needs none of their state)
# ---------------------------------------------------------------- 4. damage, then restore
Get-ChildItem 'T:\files\dll' | Select-Object -First 300 | Remove-Item -Force
Remove-Item 'T:\files\rand\r1*.bin' -Force
"changed" | Set-Content 'T:\files\note.txt'
$b = New-Object byte[] 50MB; $rng.NextBytes($b); [IO.File]::WriteAllBytes('T:\junk.bin', $b)
$mid = HashTree 'T:\'
Result 'damage applied (sanity)' ((Compare-Object $before $mid).Count -gt 0)
$t0 = Get-Date
$r = Run $sk @('restore','1','--target','auto','--yes','--store','auto')
Result 'restore #1 to T:' ($r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Start-Sleep 3
$after = HashTree 'T:\'
$diff = Compare-Object $before $after
Result 'files identical after restore' ($diff.Count -eq 0 -and $after.Count -eq $before.Count) "before=$($before.Count) after=$($after.Count) diff=$($diff.Count)"
$diff | Select-Object -First 20 | ForEach-Object { Log "  diff: $($_.SideIndicator) $($_.InputObject)" }
$r = Run 'chkdsk.exe' @('T:'); Result 'chkdsk T: clean after restore' ($r.code -eq 0)

# ---------------------------------------------------------------- 5. restore by letter + rotation
$r = Run $sk @('restore','1','--target','T:','--yes','--store','auto'); Result 'restore with --target T:' ($r.code -eq 0)
Run $sk @('create','T:','--store','auto','--keep','2','--desc','second') | Out-Null
Run $sk @('create','T:','--store','auto','--keep','2','--desc','third') | Out-Null
$r = Run $sk @('list','--store','auto')
Result 'keep=2 rotation' (($r.out -notmatch 'test base') -and ($r.out -match 'third')) 
$r = Run $sk @('delete','1','--store','auto'); Result 'delete #1' ($r.code -eq 0)

# ---------------------------------------------------------------- 6. 32-bit build
$r = Run (Join-Path $bin 'snapkit32.exe') @('list','--store','auto')
Result 'snapkit32 list (WoW64)' ($r.code -eq 0)
$r = Run (Join-Path $bin 'snapkit32.exe') @('create','T:','--store','auto','--keep','3','--desc','x86')
Log "INFO: snapkit32 create on 64-bit Windows exit=$($r.code) (VSS from WoW64 is expected to be unsupported; setup uses snapkit64 there)"


# ---------------------------------------------------------------- 6b. 0.4: multi-drive, other-drive store, new-disk rescue
$okV = NewVhd "$vdir\data2.vhdx" 2048 'DATA2' 'V'
New-Item -ItemType Directory -Force 'V:\f' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 150 | Copy-Item -Destination 'V:\f' -ErrorAction SilentlyContinue
$beforeV = HashTree 'V:\'
$r = Run $sk @('create','T:','V:','--store','auto','--keep','5','--desc','multi')
Result 'create T: + V: in one command' ($okV -and $r.code -eq 0 -and $r.out -match '2 drive\(s\): 2 ok')
$r = Run $sk @('list')
$nV = SnapNum $r.out 'V:.*multi'
Result 'list shows the V: snapshot' ($nV -ne $null)
Get-ChildItem 'V:\f' | Select-Object -First 80 | Remove-Item -Force
$r = Run $sk @('restore',"$nV",'--target','auto','--yes')
Start-Sleep 2
$afterV = HashTree 'V:\'
Result 'second drive V: restored identical' ($r.code -eq 0 -and (Compare-Object $beforeV $afterV).Count -eq 0) "files=$($afterV.Count)"

DiskPart @("create vdisk file=`"$vdir\fat.vhdx`" maximum=1024 type=expandable", "attach vdisk", "convert mbr",
           "create partition primary", "format fs=fat32 label=FATUSB quick", "assign letter=K") | Out-Null
$r = Run $sk @('store-init','K:'); Result 'FAT32 drive refused as store' ((Test-Path 'K:\') -and $r.code -ne 0 -and $r.out -match 'NTFS')

$okE = NewVhd "$vdir\ext.vhdx" 10240 'USBHDD' 'E'
$r = Run $sk @('store-init','E:'); Result 'store-init E: (second disk)' ($okE -and $r.code -eq 0 -and (Test-Path 'E:\snapkit\snapkit.store'))
$r = Run $sk @('stores'); Result 'stores lists SNAPSTORE and E:' ((($r.out -split "`n") | Where-Object { $_ -match 'snapkit' }).Count -ge 2)
$r = Run $sk @('create','T:','--store','T:\x'); Result 'store on the protected drive itself refused' ($r.code -ne 0)
$beforeBM = HashTree 'T:\'
$r = Run $sk @('create','T:','--store','E:','--keep','3','--desc','baremetal')
Result 'snapshot T: to the other disk E:' ($r.code -eq 0 -and (Get-ChildItem 'E:\snapkit\T_*.ski').Count -ge 1)
$r = Run $sk @('list'); Result 'list merges all stores' ($r.out -match 'baremetal' -and $r.out -match 'multi')
$nBM = SnapNum $r.out 'baremetal'
$dE = (Get-Partition -DriveLetter E).DiskNumber
$r = Run $sk @('checkdisk',"$dE"); Result 'checkdisk refuses the disk holding snapshots' ($r.code -eq 11)
$dN = NewBlankVhd "$vdir\newdisk.vhdx" 8192
Log "blank disk number: $dN"
$r = Run $sk @('disks') | Out-Null
$env:SK_EXE = $sk; $env:SK_FW = 'UEFI'
$t0 = Get-Date
$r = Run 'cmd.exe' @('/c', (Join-Path $root 'winpe\rescue.cmd'), '/auto', "$nBM", "$dN") $null 1500
Result 'rescue.cmd: restore onto a blank new disk' ($dN -ne $null -and $r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
Remove-Item Env:SK_EXE, Env:SK_FW -ErrorAction SilentlyContinue
Start-Sleep 3
$np = Get-Partition -DiskNumber $dN -ErrorAction SilentlyContinue
$np | ForEach-Object { Log "  new disk part: $($_.PartitionNumber) $($_.Type) $([math]::Round($_.Size/1MB)) MB letter=$($_.DriveLetter)" }
$wl = ($np | Where-Object { $_.Type -eq 'Basic' -and $_.DriveLetter } | Select-Object -First 1).DriveLetter
if ($wl) {
    $afterBM = HashTree "${wl}:\"
    $d = Compare-Object $beforeBM $afterBM
    Result 'new disk: files identical to snapshot' ($d.Count -eq 0 -and $afterBM.Count -eq $beforeBM.Count) "files=$($afterBM.Count) diff=$($d.Count)"
    Result 'new disk: GPT + EFI partition' ((Get-Disk -Number $dN).PartitionStyle -eq 'GPT' -and ($np | Where-Object Type -eq 'System'))
    $vs = (Get-Volume -DriveLetter $wl).Size
    Result 'new disk: drive grown to full disk' ($vs -gt 7GB) ("{0:N1} GB" -f ($vs/1GB))
    $r = Run 'chkdsk.exe' @("${wl}:"); Result 'new disk: chkdsk clean' ($r.code -eq 0)
} else { Result 'new disk has a data partition' $false }
foreach ($f in 'newdisk','ext','fat','data2') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }

# ---------------------------------------------------------------- 6c. 0.5a: crypto, label/lock, single-file restore, password, reset, encryption, 32-bit, GUI
Log "---- 0.5a tests ----"
$sk32 = Join-Path $bin 'snapkit32.exe'
$skr  = Join-Path $bin 'skreset.exe'
$key  = Join-Path $root 'tests\keys\test-reset-private.txt'
$ex   = "$vdir\extract"; Remove-Item $ex -Recurse -Force -ErrorAction SilentlyContinue
function HexOf($s) { ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($s)) -replace '-','').ToLower() }
function FolderHashes($dir) { Get-ChildItem $dir -File -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { "{0}|{1}" -f $_.FullName.Substring($dir.Length), (Get-FileHash $_.FullName -Algorithm SHA1).Hash } | Sort-Object }
function SameFile($a, $b) { (Test-Path $a) -and (Test-Path $b) -and ((Get-FileHash $a).Hash -eq (Get-FileHash $b).Hash) }
function CodeOf($out, $label) { if ($out -match ($label + ':\s*([A-Za-z2-7\-]+)')) { return $Matches[1] } return $null }

$r = Run $sk @('selftest');   Result 'engine selftest 64-bit (SHA-256, PBKDF2 CNG + own, AES-GCM NIST, ECDSA P-256)' ($r.code -eq 0)
$r = Run $sk32 @('selftest'); Result 'engine selftest 32-bit (WoW64)' ($r.code -eq 0)
$r = Run $sk @('about');      Result 'engine version 0.7' ($r.out -match '0\.7')

# --- label / lock / rotation
New-Item -ItemType Directory -Force 'T:\cmp' | Out-Null
("compressible text line " * 4000) | Set-Content 'T:\cmp\packed.txt'
Run 'compact.exe' @('/c', 'T:\cmp\packed.txt') | Out-Null
$r = Run $sk @('create','T:','--store','S:','--keep','0','--desc','lockme')
$r = Run $sk @('list'); $nL = SnapNum $r.out 'lockme'
$r = Run $sk @('label',"$nL",'Important base')
$r2 = Run $sk @('list'); Result 'label: shown in list' ($r.code -eq 0 -and $r2.out -match 'Important base')
$nL = SnapNum $r2.out 'Important base'
$r = Run $sk @('lock',"$nL"); $r2 = Run $sk @('list')
Result 'lock: shown in list' ($r.code -eq 0 -and $r2.out -match 'Important base.*\[LOCKED\]')
$r = Run $sk @('delete',"$nL"); Result 'delete refuses a locked snapshot' ($r.code -eq 21)
Run $sk @('create','T:','--store','S:','--keep','1','--desc','rot1') | Out-Null
Run $sk @('create','T:','--store','S:','--keep','1','--desc','rot2') | Out-Null
$r = Run $sk @('list')
Result 'rotation (--keep 1) skips the locked snapshot' (($r.out -match 'Important base') -and ($r.out -notmatch 'rot1') -and ($r.out -match 'rot2'))

# --- single file / folder restore (T: has not changed since rot2)
$nR = SnapNum $r.out 'rot2'
$r = Run $sk @('files',"$nR",'files'); Result 'files: lists a folder inside the snapshot' ($r.code -eq 0 -and $r.out -match 'note\.txt' -and $r.out -match 'rand' -and $r.out -match 'dll')
$r = Run $sk @('extract',"$nR",'files\note.txt',"$ex\one")
Result 'extract one file (resident): hash identical' ($r.code -eq 0 -and (SameFile "$ex\one\note.txt" 'T:\files\note.txt'))
$r = Run $sk @('extract',"$nR",'files\rand\r5.bin',"$ex\one")
Result 'extract one big file: hash identical' ($r.code -eq 0 -and (SameFile "$ex\one\r5.bin" 'T:\files\rand\r5.bin'))
$r = Run $sk @('extract',"$nR",'\files\rand',"$ex\dir")
$a = FolderHashes 'T:\files\rand'; $b = FolderHashes "$ex\dir\rand"
Result 'extract a folder (rand): all hashes identical' ($r.code -eq 0 -and $a.Count -gt 0 -and $b.Count -eq $a.Count -and (Compare-Object $a $b).Count -eq 0) "files=$($b.Count)"
$r = Run $sk @('extract',"$nR",'files\dll',"$ex\dll")
$a = FolderHashes 'T:\files\dll'; $b = FolderHashes "$ex\dll\dll"
Result 'extract a folder (dll): all hashes identical' ($r.code -eq 0 -and $a.Count -gt 0 -and $b.Count -eq $a.Count -and (Compare-Object $a $b).Count -eq 0) "files=$($b.Count)"
$r = Run $sk @('extract',"$nR",'cmp\packed.txt',"$ex\cmp")
Result 'extract reports an NTFS-compressed file as unsupported' ($r.code -eq 24 -and $r.out -match 'unsupported: NTFS-compressed')
$r = Run $sk @('files',"$nR",'no\such\folder'); Result 'files: unknown path reported' ($r.code -eq 24)

# --- restore password
$r = Run $sk @('password','status'); Result 'password status: not set' ($r.code -eq 1)
$r = Run $sk @('password','set','--new','Secret-1!'); Result 'password set' ($r.code -eq 0)
$r = Run $sk @('password','status'); Result 'password status: set' ($r.code -eq 0)
Result 'password copy in the store for WinPE (auth.dat)' (Test-Path 'S:\snapkit\auth.dat')
$r = Run $sk @('password','check','--password','wrong') "`r`n"; Result 'password check: wrong refused' ($r.code -eq 20)
$r = Run $sk @('password','check','--password','Secret-1!'); Result 'password check: correct accepted' ($r.code -eq 0)
$env:SK_PASSWORD = 'hex:' + (HexOf 'Secret-1!')
$r = Run $sk @('password','check'); Result 'password check via SK_PASSWORD=hex: (WinPE menu path)' ($r.code -eq 0)
Remove-Item Env:SK_PASSWORD
$r = Run $sk @('password','prompt') "`r`n"; Result 'password prompt (WinPE) without a console refuses' ($r.code -eq 20 -and $r.out -notmatch 'hex:')
$r = Run $sk @('restore',"$nR",'--target','auto','--yes') "`r`n"; Result 'restore refused without the password' ($r.code -eq 20)
$r = Run $sk @('restore',"$nR",'--target','auto','--yes','--password','nope') "`r`n"; Result 'restore refused with a wrong password' ($r.code -eq 20)
$r = Run $sk @('delete',"$nR") "`r`n"; Result 'delete refused without the password' ($r.code -eq 20)
$env:SK_EXE = $sk
$r = Run 'cmd.exe' @('/c', (Join-Path $root 'winpe\rescue.cmd'), '/auto', "$nR", '99') "`r`n"
Remove-Item Env:SK_EXE
Result 'rescue.cmd refuses without the password' ($r.code -eq 20)

# --- encrypted snapshot
$hT = HashTree 'T:\'
$r = Run $sk @('create','T:','--store','S:','--keep','0','--encrypt','--desc','encsnap')
Result 'encrypted snapshot created' ($r.code -eq 0 -and $r.out -match 'encrypted AES-256-GCM')
$r = Run $sk @('list'); $nE = SnapNum $r.out 'encsnap'
Result 'list marks it [ENCRYPTED]' ($r.out -match 'encsnap.*\[ENCRYPTED\]')
$encFile = ((Run $sk @('list','--tsv')).out -split "`n" | Where-Object { $_ -match "`tencsnap`t" } | ForEach-Object { ($_ -split "`t")[8].Trim() })
if ($encFile) { $hb = [byte[]]::new(16); $fs = [IO.File]::OpenRead($encFile); [void]$fs.Read($hb, 0, 16); $fs.Close(); Result 'encrypted image header version 3 (0.5b: zstd + AES-GCM; v2 still read)' ($hb[8] -eq 3) } else { Result 'encrypted image found' $false }
$r = Run $sk @('verify',"$nE"); Result 'verify encrypted (recovery key of this PC)' ($r.code -eq 0)
$r = Run $sk @('verify',"$nE",'--no-recovery','--password','Secret-1!'); Result 'verify encrypted with the password only' ($r.code -eq 0)
$r = Run $sk @('verify',"$nE",'--no-recovery','--password','bad-pass') "`r`n"; Result 'wrong password cannot decrypt' ($r.code -eq 20)
$r = Run $sk @('extract',"$nE",'files\note.txt',"$ex\enc",'--no-recovery','--password','Secret-1!')
Result 'extract from an encrypted snapshot: hash identical' ($r.code -eq 0 -and (SameFile "$ex\enc\note.txt" 'T:\files\note.txt'))
Get-ChildItem 'T:\files\dll' | Select-Object -First 150 | Remove-Item -Force
"changed again" | Set-Content 'T:\files\note.txt'
$r = Run $sk @('restore',"$nE",'--target','auto','--yes','--no-recovery','--password','Secret-1!')
Start-Sleep 3
$d = Compare-Object $hT (HashTree 'T:\')
Result 'encrypted restore to the test VHD: files identical' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"

# --- password reset (challenge-response, ECDSA P-256)
$r = Run $sk @('reset-request'); $req = CodeOf $r.out 'Request code'
Result 'reset-request prints a request code' ($r.code -eq 0 -and $req) "$req"
$s = Run $skr @('sign', "$req", '--key', $key); $resp = CodeOf $s.out 'Reset code'
Result 'tools/skreset signs it with the TEST key' ($s.code -eq 0 -and $resp)
$c = $resp.ToCharArray(); $i = 12; while ($c[$i] -eq '-') { $i++ }; $c[$i] = if ($c[$i] -eq 'A') { 'B' } else { 'A' }; $bad = -join $c
$r = Run $sk @('reset-apply', $bad, '--new', 'NewPass-2') "`r`n"; Result 'tampered reset code refused' ($r.code -eq 22)
$r = Run $sk @('reset-apply', "$resp", '--new', 'NewPass-2'); Result 'reset-apply with the signed code' ($r.code -eq 0)
$r = Run $sk @('password','check','--password','NewPass-2'); $r2 = Run $sk @('password','check','--password','Secret-1!') "`r`n"
Result 'after reset: new password works, old one refused' ($r.code -eq 0 -and $r2.code -eq 20)
$r = Run $sk @('reset-apply', "$resp", '--new', 'Other-333') "`r`n"; Result 'reset code is single-use' ($r.code -eq 22)
$r = Run $sk @('verify',"$nE",'--no-recovery','--password','NewPass-2'); Result 'after reset: encrypted snapshot opens with the new password' ($r.code -eq 0)
$r = Run $sk @('reset-request'); $req2 = CodeOf $r.out 'Request code'
$s = Run $skr @('sign', "$req2", '--key', $key); $resp2 = CodeOf $s.out 'Reset code'
$r = Run $sk @('reset-apply', "$resp2") "`r`n"; $r2 = Run $sk @('password','status')
Result 'reset-apply without --new removes the password' ($r.code -eq 0 -and $r2.code -eq 1)
Get-ChildItem 'T:\files\rand' | Select-Object -First 5 | Remove-Item -Force
$r = Run $sk @('restore',"$nE",'--target','auto','--yes')
Start-Sleep 3
$d = Compare-Object $hT (HashTree 'T:\')
Result 'after reset: encrypted snapshot restorable via the recovery key' ($r.code -eq 0 -and $d.Count -eq 0) "diff=$($d.Count)"

# --- 32-bit engine on WoW64 (VSS is 64-bit only there, so the volume is locked instead)
$r = Run $sk32 @('create','T:','--novss','--store','S:','--keep','0','--desc','x86novss')
Result 'snapkit32: snapshot (no VSS, locked volume)' ($r.code -eq 0)
$r = Run $sk32 @('list'); $n32 = SnapNum $r.out 'x86novss'
$r = Run $sk32 @('verify',"$n32"); Result 'snapkit32: verify' ($n32 -ne $null -and $r.code -eq 0)
$r = Run $sk32 @('extract',"$n32",'files\rand\r3.bin',"$ex\x86")
Result 'snapkit32: extract a file, hash identical' ($r.code -eq 0 -and (SameFile "$ex\x86\r3.bin" 'T:\files\rand\r3.bin'))
$r = Run $sk @('verify',"$n32"); Result 'snapkit64 reads the snapkit32 snapshot' ($r.code -eq 0)

# --- cleanup: unlock + delete
$r = Run $sk @('list'); $nL = SnapNum $r.out 'Important base'
Run $sk @('unlock',"$nL") | Out-Null
$r = Run $sk @('delete',"$nL"); Result 'unlock, then delete works' ($r.code -eq 0)
foreach ($lbl in 'encsnap','x86novss','rot2') { $r = Run $sk @('list'); $n = SnapNum $r.out $lbl; if ($n) { Run $sk @('delete',"$n") | Out-Null } }

# ---------------------------------------------------------------- 6d. 0.5b features (one file per feature)
# the 0.4 test disks were detached after section 6b; the store / move / NAS tests need them again (V: data2, E: ext, K: fat)
$re1 = ReattachVhd "$vdir\data2.vhdx" 'V'; $re2 = ReattachVhd "$vdir\ext.vhdx" 'E'; $re3 = ReattachVhd "$vdir\fat.vhdx" 'K'
$okRe = $re1 -and $re2 -and $re3
Result '0.5b: test disks V: E: K: attached again' $okRe
foreach ($t in $T05B) { $f = Join-Path $PSScriptRoot "t05b_$t.ps1"; if (Test-Path $f) { . $f } else { Result "0.5b test file t05b_$t.ps1" $false } }
foreach ($t in $T05C) { $f = Join-Path $PSScriptRoot "t05c_$t.ps1"; if (Test-Path $f) { . $f } else { Result "0.5c test file t05c_$t.ps1" $false } }
foreach ($f in 'ext','fat','data2') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
}   # ---- end of core sections 4-6d

# --- GUI
$gui = Join-Path $bin 'SnapKit.exe'
Result 'GUI exe properties: company Anis Ansari' ((Get-Item $gui).VersionInfo.CompanyName -eq 'Anis Ansari')
$env:SK_GUI_TRACE = "$logs\gui-trace.txt"
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$g.txt"
    $p = Start-Process (Join-Path $bin $g) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    if (Test-Path $glog) { Get-Content $glog | ForEach-Object { Log "  gui: $_" } } else { Log "  (no selftest log; exit code $($p.ExitCode) = 0x$('{0:X8}' -f $p.ExitCode))" }
    $ok = ($p.ExitCode -eq 0 -and (Test-Path $glog) -and ((Get-Content $glog -Raw) -match '\b0 failure'))
    if (-not $ok) {   # diagnostics: file still there? direct start, Defender, event log
        Log "  exe present: $(Test-Path (Join-Path $bin $g))  size: $((Get-Item (Join-Path $bin $g) -ErrorAction SilentlyContinue).Length)"
        & (Join-Path $bin $g) --selftest "$glog" | Out-Null
        Log "  direct start exit: $LASTEXITCODE  log: $(Test-Path $glog)"
        if (Test-Path $glog) { Get-Content $glog | ForEach-Object { Log "  gui(direct): $_" } }
        try { Get-MpThreatDetection | ForEach-Object { Log "  defender: $($_.ThreatID) $($_.Resources) $($_.ActionSuccess) $($_.InitialDetectionTime)" } } catch { Log "  defender query: $_" }
        try { Get-MpThreat | ForEach-Object { Log "  threat: $($_.ThreatName) $($_.Resources)" } } catch {}
        Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction SilentlyContinue |
          Where-Object { $_.Message -match 'SnapKit' -or $_.ProviderName -match 'SideBySide|Application Error' } |
          Select-Object -First 8 | ForEach-Object { Log "  event: $($_.ProviderName) $($_.Id) $(($_.Message -split "`n")[0..3] -join ' | ')" }
    }
    Result "GUI $g --selftest (English -> Arabic RTL -> English)" $ok "exit=$($p.ExitCode)"
}
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices; using System.Text;
public static class SkW32 {
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
  public delegate bool EnumProc(IntPtr h, IntPtr p);
  [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr p);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  public static IntPtr FindByClass(string cls) {
    IntPtr found = IntPtr.Zero;
    EnumWindows((h, p) => { var sb = new StringBuilder(256); GetClassName(h, sb, 256); if (sb.ToString() == cls) { found = h; return false; } return true; }, IntPtr.Zero);
    return found;
  }
}
"@
$p = Start-Process $gui -PassThru
$h = [IntPtr]::Zero
for ($i = 0; $i -lt 40 -and $h -eq [IntPtr]::Zero; $i++) { Start-Sleep -Milliseconds 500; $h = [SkW32]::FindByClass('SnapKitMain') }
Log "  GUI process exited: $($p.HasExited)"
$sb = New-Object System.Text.StringBuilder 256
if ($h -ne [IntPtr]::Zero) { [void][SkW32]::GetWindowText($h, $sb, 256) }
Result 'GUI starts (window found by class)' ($h -ne [IntPtr]::Zero) $sb.ToString()
Result 'GUI title shows Developed by Anis Ansari' ($sb.ToString() -match 'Developed by Anis Ansari')
Start-Sleep 3
if ($h -ne [IntPtr]::Zero) { [void][SkW32]::PostMessage($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) }
$exited = $p.WaitForExit(20000)
Result 'GUI closes on WM_CLOSE' $exited
if (-not $exited) { try { $p.Kill() } catch {} }
Remove-Item Env:SK_GUI_TRACE -ErrorAction SilentlyContinue
if (Test-Path "$logs\gui-trace.txt") { Get-Content "$logs\gui-trace.txt" | ForEach-Object { Log "  trace: $_" } }

# ---------------------------------------------------------------- 7. full setup on a fresh disk
if ($NEED_SETUP) {
DiskPart @("select vdisk file=`"$vdir\store.vhdx`"", "detach vdisk") | Out-Null   # avoid two SNAPSTORE volumes
$okU = NewVhd "$vdir\sys.vhdx" 8192 'SYSDATA' 'Y'
New-Item -ItemType Directory -Force 'Y:\data' | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 200 | Copy-Item -Destination 'Y:\data' -ErrorAction SilentlyContinue
$dSizeBefore = (Get-Partition -DriveLetter D -ErrorAction SilentlyContinue).Size
Run $sk @('volumes') | Out-Null
$t0 = Get-Date
# answers: protect Y, keep snapshots on hidden partition (1), store size = suggested default, daily time: 25:99 (refused) then 03:07, YES
$r = Run (Join-Path $bin 'SnapKitSetup.exe') @() "Y`r`n`r`n`r`n25:99`r`n03:07`r`nYES`r`n`r`n" 1800
$setupOut = $r.out
Result 'setup banner shows credit' ($r.out -match 'Developed by Anis Ansari' -and $r.out -match 'anis.ansari1991@gmail.com')
Result 'SnapKitSetup.exe end-to-end on Y:' ($okU -and $r.code -eq 0) ("exit=$($r.code) {0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$bcd = Run 'bcdedit.exe' @('/enum','osloader')
Result 'boot entry "SnapKit Restore" exists' ($bcd.out -match 'SnapKit Restore')
Result 'boot entry shows "by Anis Ansari"' ($bcd.out -match 'SnapKit Restore - by Anis Ansari')
$arp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit' -ErrorAction SilentlyContinue
Result 'Apps list: publisher Anis Ansari + email' ($arp -and $arp.Publisher -eq 'Anis Ansari' -and $arp.Contact -eq 'anis.ansari1991@gmail.com') "$($arp.DisplayName) $($arp.DisplayVersion)"
Result 'drives.txt = Y:' ((Get-Content "$env:ProgramFiles\SnapKit\drives.txt" -ErrorAction SilentlyContinue) -match 'Y:')
Result 'Program Files\SnapKit installed' (Test-Path "$env:ProgramFiles\SnapKit\snapkit64.exe")
Result 'GUI SnapKit.exe installed' (Test-Path "$env:ProgramFiles\SnapKit\SnapKit.exe")
$glog = "$logs\gui-selftest-installed.txt"
$p = Start-Process "$env:ProgramFiles\SnapKit\SnapKit.exe" -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
Result 'installed GUI (32-bit, from setup) passes --selftest' ($p.ExitCode -eq 0 -and (Test-Path $glog) -and ((Get-Content $glog -Raw) -match '32-bit build') -and ((Get-Content $glog -Raw) -match '\b0 failure'))
$r = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('restore-at-boot')
$bm = Run 'bcdedit.exe' @('/enum','{bootmgr}')
Result 'restore-at-boot sets a one-time boot into SnapKit Restore' ($r.code -eq 0 -and $bm.out -match 'bootsequence')
Run 'bcdedit.exe' @('/deletevalue','{bootmgr}','bootsequence') | Out-Null
$r = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('list')
Result 'hidden SNAPSTORE found + first snapshot listed' ($r.code -eq 0 -and $r.out -match 'First snapshot')
Result 'first snapshot is of Y: (the chosen drive)' ($r.out -match 'Y:')
Result 'other drives untouched (D: same size)' ((Get-Partition -DriveLetter D -ErrorAction SilentlyContinue).Size -eq $dSizeBefore)
$v = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('volumes')
Result 'SNAPSTORE has no drive letter (hidden)' (-not ($v.out -match '(?m)^\s*[A-Z]:\s+SNAPSTORE'))
$r = Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('verify','1'); Result 'verify first snapshot from hidden store' ($r.code -eq 0)
Run "$env:ProgramFiles\SnapKit\snapkit64.exe" @('volumes') | Out-Null
# inspect the restore image that setup built
$vol = (Get-Volume | Where-Object FileSystemLabel -eq 'SNAPSTORE' | Select-Object -First 1)
if ($vol) {
    $p = $vol.Path
    Log "SNAPSTORE path: $p"
    $wim = Join-Path $p 'sources\boot.wim'
    Result 'boot.wim + boot.sdi on SNAPSTORE' ((Test-Path -LiteralPath $wim) -and (Test-Path -LiteralPath (Join-Path $p 'boot\boot.sdi')))
    if (Test-Path -LiteralPath $wim) {
        Copy-Item -LiteralPath $wim "$vdir\check.wim"
        Copy-Item -LiteralPath (Join-Path $p 'boot\boot.sdi') "$vdir\check.sdi" -ErrorAction SilentlyContinue   # 0.6 deploy test reuses the restore image
        New-Item -ItemType Directory -Force "$vdir\mnt" | Out-Null
        Run 'dism.exe' @('/Mount-Wim',"/WimFile:$vdir\check.wim",'/Index:1',"/MountDir:$vdir\mnt",'/ReadOnly') | Out-Null
        $ok = (Test-Path "$vdir\mnt\Windows\System32\snapkit.exe") -and (Test-Path "$vdir\mnt\Windows\System32\restore-menu.cmd") -and (Test-Path "$vdir\mnt\Windows\System32\rescue.cmd")
        Result 'restore menu shows credit' ((Get-Content "$vdir\mnt\Windows\System32\restore-menu.cmd" -Raw) -match 'Developed by Anis Ansari')
        if (Test-Path "$vdir\mnt\Windows\System32\winpeshl.ini") { Get-Content "$vdir\mnt\Windows\System32\winpeshl.ini" | ForEach-Object { Log "  winpeshl.ini: $_" } }
        Result 'restore image contains snapkit.exe + menu + rescue' $ok
        Run 'dism.exe' @('/Unmount-Wim',"/MountDir:$vdir\mnt",'/Discard') | Out-Null
    }
} else { Result 'SNAPSTORE volume after setup' $false }
Run 'reagentc.exe' @('/info') | Out-Null

foreach ($t in $T05B_AFTER_SETUP) { . (Join-Path $PSScriptRoot "t05b_$t.ps1") }
}   # ---- end of section 7

# ---------------------------------------------------------------- 8. Rescue USB (on a 20 GB virtual disk standing in for a USB HDD)
if ($NEED_USB) {
$skp = "$env:ProgramFiles\SnapKit\snapkit64.exe"
$dC = (Get-Partition -DriveLetter C).DiskNumber
$r = Run $skp @('checkdisk',"$dC",'--usb'); Result 'make-rescue safety: Windows disk refused' ($r.code -eq 14)
$dU = NewBlankVhd "$vdir\usb.vhdx" 20480
$r = Run $skp @('checkdisk',"$dU",'--usb'); Result 'make-rescue safety: non-USB disk refused without --fixed-ok' ($r.code -eq 15)
$t0 = Get-Date
$r = Run 'cmd.exe' @('/c', "$env:ProgramFiles\SnapKit\make-rescue-usb.cmd", "$dU", '--fixed-ok', '--yes', '--default-store') $null 1800
Result 'make-rescue-usb.cmd' ($dU -ne $null -and $r.code -eq 0) ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
$rv = Get-Volume | Where-Object FileSystemLabel -eq 'SKRESCUE' | Select-Object -First 1
if ($rv -and $rv.DriveLetter) {
    $L = "$($rv.DriveLetter):"
    Get-ChildItem "$L\" -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 40 | ForEach-Object { Log "  usb: $($_.FullName) $($_.Length)" }
    Result 'rescue USB: boot.wim + boot.sdi' ((Test-Path "$L\sources\boot.wim") -and (Test-Path "$L\boot\boot.sdi"))
    Result 'rescue USB: UEFI boot file' (Test-Path "$L\EFI\Boot\bootx64.efi")
    foreach ($st in "$L\EFI\Microsoft\Boot\BCD", "$L\Boot\BCD") {
        if (Test-Path $st) {
            $b = Run 'bcdedit.exe' @('/store', $st, '/enum', 'all')
            $ok = ($b.out -match 'SnapKit Rescue - by Anis Ansari') -and ($b.out -match 'ramdisk=\[boot\]\\sources\\boot\.wim')
            $def = Run 'bcdedit.exe' @('/store', $st, '/enum', '{bootmgr}')
            Result "rescue USB BCD ($(Split-Path (Split-Path $st -Parent) -Leaf)): SnapKit Rescue ramdisk entry" $ok
        } else { Log "  (no $st)" }
    }
    $sv = Get-Volume | Where-Object FileSystemLabel -eq 'SNAPDATA' | Select-Object -First 1
    Result 'rescue USB: SNAPDATA store part' ($sv -and $sv.DriveLetter -and (Test-Path "$($sv.DriveLetter):\snapkit\snapkit.store"))
    $r = Run $skp @('stores'); Result 'SNAPDATA is the default store' ($r.out -match 'default')
} else { Result 'rescue USB volume SKRESCUE' $false }
}   # ---- end of section 8

foreach ($t in $T05B_END) { . (Join-Path $PSScriptRoot "t05b_$t.ps1") }
foreach ($t in $T06) { $f = Join-Path $PSScriptRoot "t06_$t.ps1"; if (Test-Path $f) { . $f } else { Result "0.6 test file t06_$t.ps1" $false } }
$NEED_RESET = $NEED_CORE -or $NEED_SETUP -or $NEED_USB -or $T06.Count -gt 0   # something before them changed the smoke state
if ($NEED_RESET -and $T07.Count) { ResetSmokeState '0.7 tests' }
foreach ($t in $T07) { $f = Join-Path $PSScriptRoot "t07_$t.ps1"; if (Test-Path $f) { . $f } else { Result "0.7 test file t07_$t.ps1" $false } }
# sec fix 20: a test file that does not parse is a FAIL (before, PowerShell printed the error and the run still looked green)
if ($NEED_RESET -and $TSEC.Count) { ResetSmokeState 'security tests' }
foreach ($t in $TSEC) { $f = Join-Path $PSScriptRoot "t$t.ps1"; if (Test-Path $f) { $pe = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$pe); if ($pe -and $pe.Count) { Result "security test file t$t.ps1 parses" $false ($pe[0].ToString()) } else { . $f } } else { Result "security test file t$t.ps1" $false } }

# ---------------------------------------------------------------- summary
Log ""; Log "================ SUMMARY ================"
$results | ForEach-Object { Log $_ }
$results | Set-Content "$logs\summary.txt"
$fails = ($results | Where-Object { $_ -like 'FAIL*' }).Count
Log "Failures: $fails of $($results.Count)"
if ($fails -gt 0) { Write-Host "::error::$fails test(s) failed"; exit 1 }
exit 0
