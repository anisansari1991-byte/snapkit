# ---------------------------------------------------------------- vss writers fix (2026-12-23)
# Real Win10 32-bit 1809 VM, TEST build 31d439c: setup's first snapshot failed with "GatherWriterMetadata (HRESULT 0x80042318)"
# (VSS_E_WRITER_INFRASTRUCTURE, the VSS writers did not answer), setup said "most likely the store is too small" and stopped
# (no daily task, no shortcuts), and the app then asked for a key without saying why.
# Standalone (needs only the smoke section: T: data drive, S: store).
#  A. writers fail on every try -> 3 tries, then a snapshot WITHOUT writers: exit 0, EN + AR note, snapshot.log, verify ok,
#     no shadow copy left; writers fail once -> second try with writers; pre-install + scheduled snapshots too;
#     writers fail AND the set without writers fails -> kind vss-writers
#  B. the real reason of a failure: VSS error -> "vss" (never "store too small"); disk full while writing -> "store-full"
#  C. licence: trial starts at "license init" (install), stays after a failed first snapshot, reinstall does not restart it;
#     reasons with dates for clock / ended / damaged trial data; license.log lines
#  D. SnapKitSetup: a setup that stops with exit 3 (nothing installed) leaves no trial marker; a setup whose first snapshot
#     fails ends with exit 5 AFTER all steps (daily task, shortcut), names the real reason in EN + AR, and the trial runs.
# Hooks (TEST builds only): SK_TEST_VSS_WRITERS=<n|all>, SK_TEST_VSS_WAIT_MS, SK_TEST_VSS_FAIL, SK_LIC_TEST_*.
Log "---- vss writers fix: writer failures, real reasons, trial at install ----"
$pdS = "$env:ProgramData\SnapKit"
function VwIds() { @(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue | ForEach-Object { $_.ID }) }
function VwHook($name, $v) { if ($v) { Set-Item "Env:$name" $v } else { Remove-Item "Env:$name" -ErrorAction SilentlyContinue } }
function VwWhy() { $r = Run $sk @('snapshot-why', '--tsv'); return ,(($r.out -split "`r?`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1) -split "`t") }
function VwNum($desc) { $r = Run $sk @('list', '--tsv', '--store', 'auto'); $row = $r.out -split "`r?`n" | Where-Object { ($_ -split "`t").Count -ge 5 -and ($_ -split "`t")[4] -eq $desc } | Select-Object -First 1; if ($row) { return ($row -split "`t")[0] }; return '' }
$env:SK_TEST_VSS_WAIT_MS = '500'
$base = VwIds
$logBefore = if (Test-Path "$pdS\snapshot.log") { (Get-Content "$pdS\snapshot.log").Count } else { 0 }

# ---- A1. writers never answer -> 3 tries, then without writers
VwHook 'SK_TEST_VSS_WRITERS' 'all'
$r = Run $sk @('create', 'T:', '--store', 'auto', '--desc', 'vw-nowriters') $null 900
VwHook 'SK_TEST_VSS_WRITERS' $null
$tries = ([regex]::Matches($r.out, 'simulated 0x80042318')).Count
Result 'vw A1: writers fail 3 times -> snapshot WITHOUT writers, exit 0' ($r.code -eq 0 -and $tries -eq 3 -and $r.out -match 'try 3 of 3' -and $r.out -match 'WITHOUT the VSS writers' -and $r.out -match 'crash-consistent') "exit $($r.code) tries=$tries"
Result 'vw A1: Arabic note about the writers' ($r.out -match 'VSS writers' -and $r.out -match 'ملاحظة')
$n1 = VwNum 'vw-nowriters'
$v = if ($n1) { Run $sk @('verify', $n1, '--store', 'auto') $null 900 } else { $null }
Result 'vw A1: the writer-less snapshot is listed and verifies' ($n1 -and $v.code -eq 0) "#$n1"
$slog = if (Test-Path "$pdS\snapshot.log") { (Get-Content "$pdS\snapshot.log" | Select-Object -Skip $logBefore) -join "`n" } else { '' }
Result 'vw A1: snapshot.log says writers did not answer + made WITHOUT writers' ($slog -match 'VSS writers did not answer' -and $slog -match 'set made WITHOUT writers')
$w = VwWhy
Result 'vw A1: snapshot-why = ok / ok-nowriters' ($w[0] -eq 'ok' -and $w[1] -eq 'ok-nowriters') ($w -join '|')
$new = @(VwIds | Where-Object { $base -notcontains $_ })
Result 'vw A1: no shadow copy left' ($new.Count -eq 0) ($new -join ',')

# ---- A2. writers fail once -> second try with writers works (no fallback)
VwHook 'SK_TEST_VSS_WRITERS' '1'
$r = Run $sk @('create', 'T:', '--store', 'auto', '--desc', 'vw-retry') $null 900
VwHook 'SK_TEST_VSS_WRITERS' $null
$w = VwWhy
Result 'vw A2: writers fail once -> try 2 with writers succeeds, no writer-less snapshot' ($r.code -eq 0 -and $r.out -match 'try 2 of 3' -and $r.out -notmatch 'WITHOUT the VSS writers' -and (VwNum 'vw-retry') -and $w[1] -eq 'ok') "exit $($r.code) $($w -join '|')"

# ---- A3. the other snapshot paths use the same code: pre-install and scheduled snapshots
VwHook 'SK_TEST_VSS_WRITERS' 'all'
$r1 = Run $sk @('create', 'T:', '--store', 'auto', '--tag', 'pre-install', '--desc', 'vw-preinstall') $null 900
$r2 = Run $sk @('create', 'T:', '--store', 'auto', '--scheduled', '--desc', 'vw-scheduled') $null 900
VwHook 'SK_TEST_VSS_WRITERS' $null
Result 'vw A3: pre-install + scheduled snapshots also fall back to no writers' ($r1.code -eq 0 -and $r2.code -eq 0 -and $r1.out -match 'WITHOUT the VSS writers' -and ($r2.out -match 'WITHOUT the VSS writers' -or $r2.out -match 'no changes, skipped')) "exit $($r1.code)/$($r2.code)"

# ---- A4. writers fail AND the set without writers fails (4th set) -> exit 3, kind vss-writers, nothing left
VwHook 'SK_TEST_VSS_WRITERS' 'all'; VwHook 'SK_TEST_VSS_FAIL' 'start:4'
$r = Run $sk @('create', 'T:', '--store', 'auto', '--desc', 'vw-allfail') $null 900
VwHook 'SK_TEST_VSS_WRITERS' $null; VwHook 'SK_TEST_VSS_FAIL' $null
$w = VwWhy
Result 'vw A4: writers + writer-less set fail -> exit 3, reason vss-writers with 0x80042318' ($r.code -eq 3 -and $w[0] -eq 'fail' -and $w[1] -eq 'vss-writers' -and $w[5] -match '0x80042318') "exit $($r.code) $($w -join '|')"
$new = @(VwIds | Where-Object { $base -notcontains $_ })
Result 'vw A4: no shadow copy left' ($new.Count -eq 0) ($new -join ',')

# ---- B. real reasons
VwHook 'SK_TEST_VSS_FAIL' 'start'
$r = Run $sk @('create', 'T:', '--store', 'auto', '--desc', 'vw-vssfail') $null 900
VwHook 'SK_TEST_VSS_FAIL' $null
$w = VwWhy
$t = Run $sk @('snapshot-why', '--ar')
Result 'vw B1: VSS failure -> kind vss, text names VSS, never "store too small"' ($r.code -eq 3 -and $w[1] -eq 'vss' -and $t.out -match 'shadow copy \(VSS\) failed' -and $t.out -notmatch 'too small|store is full') "$($w -join '|')"
Result 'vw B1: Arabic reason line' ($t.out -match 'فشلت النسخ الظلية')
VwHook 'SK_TEST_VSS_FAIL' 'image'
$r = Run $sk @('create', 'T:', '--store', 'auto', '--desc', 'vw-full') $null 900
VwHook 'SK_TEST_VSS_FAIL' $null
$w = VwWhy
$t = Run $sk @('snapshot-why')
Result 'vw B2: disk full while writing -> kind store-full ("store is full")' ($r.code -eq 2 -and $w[1] -eq 'store-full' -and $t.out -match 'store is full') "exit $($r.code) $($w -join '|')"

# ---- C. licence (real gate, own marker names)
$env:SK_LIC_TEST_BYPASS = '0'
function VwTag($tg) { $env:SK_LIC_TEST_TAG = $tg; Remove-Item Env:SK_LIC_SHIFT_DAYS -ErrorAction SilentlyContinue }
function VwLic() { $r = Run $sk @('license', 'status', '--tsv'); return ,(($r.out -split "`r?`n" | Where-Object { $_ -match "`t" } | Select-Object -First 1) -split "`t") }
$today = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
VwTag 'vw1'
$r = Run $sk @('license', 'init')
$l = VwLic
Result 'vw C1: license init starts the 15-day trial and says so (with the end date)' ($r.code -eq 0 -and ($r.out -match 'trial started on' -or $r.out -match "trial already running on this PC since $today") -and $l[0] -eq 'trial' -and $l[1] -eq '15' -and $l.Count -ge 19 -and $l[14] -eq 'trial' -and $l[15] -eq $today -and $l[16] -ne '') ($l -join '|')
VwHook 'SK_TEST_VSS_FAIL' 'start'
$r = Run $sk @('create', 'T:', '--store', 'auto', '--desc', 'vw-lic-fail') $null 900
VwHook 'SK_TEST_VSS_FAIL' $null
$l = VwLic
Result 'vw C1: a failed first snapshot keeps the trial running (15 days)' ($r.code -eq 3 -and $l[0] -eq 'trial' -and $l[1] -eq '15') ($l -join '|')
$r = Run $sk @('license', 'init')
Result 'vw C1: second init (reinstall) does not restart it' ($r.out -match 'already running on this PC since') ''
$ll = if (Test-Path "$pdS\license.log") { Get-Content "$pdS\license.log" -Raw } else { '' }
Result 'vw C1: license.log: trial started at install' ($ll -match 'install: trial started') ''
$env:SK_LIC_SHIFT_DAYS = '-30'
$l = VwLic; $s = Run $sk @('license', 'status')
Result 'vw C2: clock set back -> reason clock with the date SnapKit saw' ($l[0] -eq 'clock' -and $l[14] -eq 'clock' -and $l[17] -eq $today -and $s.out -match 'Reason: the PC clock says') ($l -join '|')
Remove-Item Env:SK_LIC_SHIFT_DAYS
VwTag 'vw2'
Run $sk @('license', 'init') | Out-Null
$env:SK_LIC_SHIFT_DAYS = '16'
$l = VwLic
$r = Run $sk @('create', 'T:', '--store', 'auto', '--desc', 'vw-ended') $null 900
$w = VwWhy
Result 'vw C3: trial ended -> reason with start + end date; create refused (80) with the reason; snapshot-why = licence' ($l[0] -eq 'ended' -and $l[18] -match "trial started $today and ended" -and $r.code -eq 80 -and $r.out -match 'Reason: trial started' -and $w[1] -eq 'licence') "$($l -join '|') exit $($r.code)"
$ll = Get-Content "$pdS\license.log" -Raw
Result 'vw C3: license.log names the ended trial with dates' ($ll -match 'ended \(ended\): trial started') ''
VwTag 'vw3'
$bad = [byte[]]::new(96); [Text.Encoding]::ASCII.GetBytes('SKT1').CopyTo($bad, 0); (New-Object Random 5).NextBytes(($tmp = [byte[]]::new(92))); [Array]::Copy($tmp, 0, $bad, 4, 92)
New-Item -ItemType Directory -Force $pdS | Out-Null
[IO.File]::WriteAllBytes("$pdS\trialvw3.dat", $bad)
$l = VwLic
Result 'vw C4: damaged trial data -> reason trial-data-damaged (not a silent key request)' ($l[0] -eq 'pcchanged' -and $l[14] -eq 'trial-data-damaged' -and $l[18] -match 'cannot be read') ($l -join '|')
Remove-Item "$pdS\trialvw3.dat" -Force -ErrorAction SilentlyContinue
VwTag $null; Remove-Item Env:SK_LIC_TEST_TAG -ErrorAction SilentlyContinue
$env:SK_LIC_TEST_BYPASS = '1'

# ---- D. SnapKitSetup: exit 3 leaves no trial marker; exit 5 after all steps, real reason, trial running
$vw = "$vdir\vw"; Remove-Item $vw -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$vw\s3", "$vw\s5" | Out-Null
$ip = "$env:ProgramFiles\SnapKit"
$reS = Test-Path 'S:\'
foreach ($f in 'store','sys','usb','deploy','sec2','sec7','sec9','vw') { DiskPart @("select vdisk file=`"$vdir\$f.vhdx`"", "detach vdisk") | Out-Null }
Remove-Item "$vdir\vw.vhdx" -Force -ErrorAction SilentlyContinue
$G = [char[]]'GHIKLMNOP' | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1
$okG = NewVhd "$vdir\vw.vhdx" 8192 'VWDATA' $G
New-Item -ItemType Directory -Force "${G}:\data" | Out-Null
Get-ChildItem "$env:WINDIR\System32\*.exe" | Select-Object -First 20 | Copy-Item -Destination "${G}:\data" -ErrorAction SilentlyContinue
Result "vw D: test disk ${G}:" $okG
"[SnapKit]`r`nProtect=$G`r`nStore=hidden`r`nStoreGB=auto`r`nDailyTime=20:00`r`n" | Set-Content "$vw\vw.ini" -Encoding ascii
$env:SK_LIC_TEST_BYPASS = '0'
# D1. nothing installed (no recovery image anywhere) -> exit 3, no trial marker of this tag anywhere
Copy-Item (Join-Path $bin 'SnapKitSetup.exe') "$vw\s3\SnapKitSetup.exe" -Force
$env:SK_LIC_TEST_TAG = 'vw5'; $env:SK_WINRE_NOLOCAL = '1'
$r = Run "$vw\s3\SnapKitSetup.exe" @('/silent', '/config', "$vw\vw.ini", '/log', "$logs\vw-setup3.log") $null 900
Remove-Item Env:SK_WINRE_NOLOCAL -ErrorAction SilentlyContinue
$marks = @("$pdS\trialvw5.dat", "$env:ProgramData\SnapKitLicense\trialvw5.dat") | Where-Object { Test-Path $_ }
$regT = Test-Path 'HKLM:\SOFTWARE\Classes\SnapKit.Licensevw5'
Result 'vw D1: setup that installs nothing (exit 3) leaves no trial marker (files, registry)' ($r.code -eq 3 -and $marks.Count -eq 0 -and -not $regT) "exit $($r.code) files=$($marks -join ',') reg=$regT"
# D2. ready-made (dummy) restore image next to the setup -> quick install; the first snapshot fails (VSS error)
Copy-Item (Join-Path $bin 'SnapKitSetup.exe') "$vw\s5\SnapKitSetup.exe" -Force
[IO.File]::WriteAllBytes("$vw\s5\boot.wim", [byte[]](1..64)); [IO.File]::WriteAllBytes("$vw\s5\boot.sdi", [byte[]](1..64))
$env:SK_LIC_TEST_TAG = 'vw4'; $env:SK_TEST_VSS_FAIL = 'start'
$r = Run "$vw\s5\SnapKitSetup.exe" @('/silent', '/config', "$vw\vw.ini", '/log', "$logs\vw-setup5.log") $null 1500
Remove-Item Env:SK_TEST_VSS_FAIL -ErrorAction SilentlyContinue
Result 'vw D2: first snapshot fails -> setup exit 5, program installed' ($r.code -eq 5 -and (Test-Path "$ip\snapkit64.exe")) "exit $($r.code)"
Result 'vw D2: real reason (VSS) in EN + AR, no "store too small"' ($r.out -match 'first snapshot was not taken' -and $r.out -match "shadow copy \(VSS\) failed" -and $r.out -match 'السبب' -and $r.out -notmatch 'most likely the store is too small|store too small\?') ''
Result 'vw D2: licence line at install: trial started' ($r.out -match 'Licence: 15-day trial started on') ''
$task = (Run 'schtasks.exe' @('/query', '/tn', 'SnapKit Daily Snapshot')).code -eq 0
$lnk = (Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\SnapKit.lnk") -or (Test-Path "$env:PUBLIC\Desktop\SnapKit.lnk") -or ($r.out -match 'Shortcut "SnapKit" added')
Result 'vw D2: setup still finished every step: daily snapshot task + shortcut + "Take snapshot now" hint' ($task -and $lnk -and $r.out -match 'Take snapshot now' -and $r.out -match 'SnapKit is installed') "task=$task lnk=$lnk"
$l = VwLic
Result 'vw D2: trial is running after the failed first snapshot (15 days)' ($l[0] -eq 'trial' -and $l[1] -eq '15') ($l -join '|')
$w = VwWhy
Result 'vw D2: snapshot-why after setup = fail / vss (window app offers "Take snapshot now")' ($w[0] -eq 'fail' -and $w[1] -eq 'vss') ($w -join '|')
Remove-Item Env:SK_LIC_TEST_TAG -ErrorAction SilentlyContinue
$env:SK_LIC_TEST_BYPASS = '1'
# clean up: uninstall (boot entry + task), test disk, smoke store back
$r = Run 'cmd.exe' @('/c', "$ip\uninstall.cmd") $null 600
Result 'vw D: uninstall after the test install' (-not (Test-Path "$ip\snapkit64.exe"))
DiskPart @("select vdisk file=`"$vdir\vw.vhdx`"", "detach vdisk") | Out-Null
Remove-Item "$vdir\vw.vhdx" -Force -ErrorAction SilentlyContinue
if ($reS) { ReattachVhd "$vdir\store.vhdx" 'S' | Out-Null }
Remove-Item $vw -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item Env:SK_TEST_VSS_WAIT_MS -ErrorAction SilentlyContinue
