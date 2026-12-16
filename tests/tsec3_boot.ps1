# sec fix 3 (security audit 2026-12-15, H3: boot screen bypass) - dot-sourced by run-tests.ps1 after the smoke check
# (S: = SNAPSTORE store, T: = data drive). CI cannot boot WinPE, so the restore system is simulated on the runner:
# SK_TEST_PE=1 makes the engine act as in WinPE (no ProgramData copy of the password file; only stores registered to this
# PC count) and SK_TEST_PE_KEY gives it the PC key that setup puts into the restore image. The picture screen (skboot) and
# the text menu (restore-menu.cmd) run for real against that engine.
#   (a) the command prompt is not reachable without the restore password or a technician unlock code (screen + text menu)
#   (b) a fake store on another drive (unsigned auth.dat without a password, or an older genuine copy) is ignored
#   (c) cmd syntax typed into the text menu is refused, never run
#   and a normal restore still works through both, with and without a password; the image setup builds carries the key.
Log "---- sec fix 3: H3 boot screen gate"
$s3 = "$vdir\sec3"; New-Item -ItemType Directory -Force $s3 | Out-Null
$bg = Join-Path $bin 'skboot64.exe'
$skr = Join-Path $bin 'skreset.exe'
$rkey = Join-Path $root 'tests\keys\test-reset-private.txt'
$menu = Join-Path $root 'winpe\restore-menu.cmd'
$keyf = "$s3\snapkit-pc.key"
function Hex3($t) { ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($t)) -replace '-','').ToLower() }
function CodeOf3($out, $label) { if ($out -match ($label + ':\s*([A-Za-z2-7\-]+)')) { return $Matches[1] } return $null }
function PeOn { $env:SK_TEST_PE = '1'; $env:SK_TEST_PE_KEY = $keyf }
function PeOff { Remove-Item Env:SK_TEST_PE, Env:SK_TEST_PE_KEY -ErrorAction SilentlyContinue }
function Gui($a, $name, $timeout = 300) {
    $f = "$logs\skboot-sec3-$name.txt"
    Log "> $bg $($a -join ' ')"
    $p = Start-Process $bg -ArgumentList (@($a) + @('--log', "`"$f`"")) -PassThru
    if (-not $p.WaitForExit($timeout * 1000)) { try { $p.Kill() } catch {}; Log '    TIMEOUT'; $rc = -999 } else { $p.WaitForExit(); $rc = $p.ExitCode }
    $t = if (Test-Path $f) { Get-Content $f -Raw -Encoding UTF8 } else { '' }
    ($t -split "`r?`n") | Where-Object { $_ } | Select-Object -Last 60 | ForEach-Object { Log "    | $_" }
    Log "    (exit $rc)"
    return @{ code = $rc; log = $t }
}
function Menu($lines, $timeout = 600) {
    $env:SK_ENGINE = $sk; $env:SK_REBOOT = 'echo REBOOT-CALLED'
    $r = Run 'cmd.exe' @('/c', $menu) (($lines -join "`r`n") + "`r`n") $timeout
    Remove-Item Env:SK_ENGINE, Env:SK_REBOOT -ErrorAction SilentlyContinue
    return $r
}
function UnlockCode {
    $q = Run $sk @('boot-unlock', 'request'); $req = CodeOf3 $q.out 'Request code'
    if (-not $req) { return $null }
    $s = Run $skr @('unlock', $req, '--key', $rkey); return @{ req = $req; code = (CodeOf3 $s.out 'Unlock code') }
}
PeOff

# ---- 0. stores registered for the restore system, PC key for the image
$r = Run $sk @('secure')
Result 'sec3: snapkit secure registers the SNAPSTORE store (store.sig, 96 bytes)' ((Test-Path 'S:\snapkit\store.sig') -and (Get-Item 'S:\snapkit\store.sig' -Force).Length -eq 96 -and $r.out -match 'registered for the restore system')
$r = Run $sk @('pc-key', 'export', $keyf)
Result 'sec3: pc-key export (key file for the restore image, 40 bytes)' ($r.code -eq 0 -and (Test-Path $keyf) -and (Get-Item $keyf).Length -eq 40)
$r = Run $sk @('pc-key', 'status'); Result 'sec3: pc-key status: key present, S: registered' ($r.code -eq 0 -and $r.out -match 'PC key: present' -and $r.out -match 'registered \(generation')
$pw0 = Run $sk @('password', 'status')
if ($pw0.code -eq 0) { Log 'NOTE: a restore password was already set - sec3 needs none at the start'; }
$r = Run $sk @('create', 'T:', '--store', 'S:', '--desc', 'sec3base')
PeOn
$l = Run $sk @('list'); $num = SnapNum $l.out 'sec3base'
Result 'sec3: snapshot of T: listed by the simulated restore system (registered store)' ($r.code -eq 0 -and $num) "#$num"
$h0 = HashTree 'T:\'

# ---- 1. (a) no restore password: the screen's command prompt needs a technician unlock code
$g = Gui @('--auto', 'cmd') 'cmd-locked'
$req1 = if ($g.log -match 'UNLOCK request ([A-Z2-7\-]+)') { $Matches[1] } else { $null }
Result 'sec3 (a): screen "For technicians" without a password -> unlock screen, no command prompt (30)' ($g.code -eq 30 -and $g.log -match 'SCREEN unlock' -and $req1) "$req1"
$g = Gui @('--auto', 'cmd:-:AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-AAAA-BBBB-CCCC') 'cmd-badcode'
Result 'sec3 (a): screen: a made-up unlock code is refused (31), no command prompt' ($g.code -eq 31 -and $g.log -match 'UNLOCK refused')
$g = Gui @('--auto', '"cmd:-:1 & cmd & rem"') 'cmd-inject'
Result 'sec3 (a): screen: cmd syntax as unlock code refused (31)' ($g.code -eq 31)
$u = UnlockCode
Result 'sec3 (a): the request code stays the same until it is answered (screen and engine agree)' ($u -and $u.req -eq $req1 -and $u.code) "$($u.req)"
$g = Gui @('--auto', "cmd:-:$($u.code)") 'cmd-unlocked'
Result 'sec3 (a): screen: the vendor-signed unlock code opens the command prompt (12)' ($g.code -eq 12 -and $g.log -match 'UNLOCK accepted')
$g = Gui @('--auto', "cmd:-:$($u.code)") 'cmd-reuse'
Result 'sec3 (a): screen: an unlock code works once only (new request, old code refused)' ($g.code -eq 31)
$s = Run $skr @('sign', $u.req, '--key', $rkey)
Result 'sec3 (a): skreset will not turn an unlock request into a password reset code' ($s.code -eq 3)

# text menu (fallback): C without a password -> gate; a wrong code keeps it locked; the next lines never reach a shell
$m1 = "$s3\menu-shell1.txt"; Remove-Item $m1 -ErrorAction SilentlyContinue
$r = Menu @('C', 'NOT-A-CODE', '', '', "echo SHELL-OPENED> `"$m1`"", '')
Result 'sec3 (a): text menu C without a password asks a technician unlock code and stays locked' ($r.out -match 'only for technicians' -and $r.out -match 'Request code|request code' -and $r.out -match 'stays locked' -and -not (Test-Path $m1))
$u = UnlockCode
$m2 = "$s3\menu-shell2.txt"; Remove-Item $m2 -ErrorAction SilentlyContinue
$r = Menu @('C', $u.code, "echo SHELL-OPENED> `"$m2`"", 'exit')
Result 'sec3 (a): text menu C with the signed unlock code opens the command prompt' ((Test-Path $m2) -and $r.out -match 'Command prompt \(technician\)')

# ---- 2. (c) injection strings in the text menu are refused, never run
$m3 = "$s3\menu-pwned.txt"; Remove-Item $m3 -ErrorAction SilentlyContinue
$inj = @("1 & echo PWNED> `"$m3`" & rem", "1`" & echo PWNED> `"$m3`" & rem `"", "1|echo PWNED> `"$m3`"", "1 ^& echo PWNED> `"$m3`"", "%COMSPEC% /c echo PWNED> `"$m3`"", "1) & (echo PWNED> `"$m3`"", "!x! & echo PWNED> `"$m3`"")
$lines = @(); foreach ($i in $inj) { $lines += $i; $lines += '' }
$r = Menu $lines
$bad = ([regex]::Matches($r.out, 'Not a valid choice')).Count
Result 'sec3 (c): text menu: 7 injection strings as the choice -> all refused, nothing run' ($bad -eq $inj.Count -and -not (Test-Path $m3) -and -not ($r.out -match 'PWNED')) "refused=$bad"
$r = Menu @("$num", "F & echo PWNED> `"$m3`"", '')
Result 'sec3 (c): text menu: injection as the restore mode -> refused, no restore' (-not (Test-Path $m3) -and $r.out -match 'Not a valid choice' -and -not ($r.out -match 'WILL BE REPLACED'))
$r = Menu @('H', 'auto', "E:\drv`" & echo PWNED> `"$m3`" & rem `"", '')
Result 'sec3 (c): text menu: injection as the hwfix driver folder -> refused before hwfix runs' (-not (Test-Path $m3) -and $r.out -match 'Not a plain folder path')
$r = Menu @('H', 'E: & echo PWNED', '')
Result 'sec3 (c): text menu: injection as the hwfix drive -> refused' (-not (Test-Path $m3) -and $r.out -match 'Not a drive letter')
$r = Run $sk @('menu-ask', 'choice') "  7  `r`n"; $r2 = Run $sk @('menu-ask', 'choice') "R`r`n"; $r3 = Run $sk @('menu-ask', 'folder') "E:\drivers\x64`r`n"; $r4 = Run $sk @('menu-ask', 'number') "0`r`n"
Result 'sec3 (c): menu-ask passes plain answers (number, letter, folder, disk 0)' ($r.out -match '(?m)^7$' -and $r2.out -match '(?m)^R$' -and $r3.out -match '(?m)^E:\\drivers\\x64$' -and $r4.out -match '(?m)^0$')

# ---- 3. normal restore still works through the text menu (no password): number, Enter = FAST, YES
Remove-Item 'T:\files\rand\r2*.bin' -Force -ErrorAction SilentlyContinue; 'sec3 changed' | Set-Content 'T:\files\note.txt'
$hd = HashTree 'T:\'
$r = Menu @("$num", '', 'YES', '', 'N') 900
Start-Sleep 2
$h1 = HashTree 'T:\'
Result 'sec3: text menu restore (simulated restore system, no password) -> drive identical to the snapshot' ((Compare-Object $h0 $hd).Count -gt 0 -and (Compare-Object $h0 $h1).Count -eq 0 -and $r.out -match 'WILL BE REPLACED') "files=$($h1.Count)"
$r = Menu @("$num", '', 'no', '')
Result 'sec3: text menu restore needs the word YES (anything else cancels)' ($r.out -match 'Cancelled')

# ---- 4. (b) fake stores on other drives: unsigned auth.dat without a password, and an older genuine copy (replay)
PeOff
$P1 = 'Sec3-First-1'; $P2 = 'Sec3-Second-2'
$r1 = Run $sk @('password', 'set', '--new', $P1)
$r2 = Run $sk @('password', 'clear', '--password', $P1)
# replay: the genuine "no password" state of S: (older generation), copied away now and put on a stick after the change
New-Item -ItemType Directory -Force "$s3\replay" | Out-Null
Copy-Item 'S:\snapkit\auth.dat' "$s3\replay\auth.dat" -Force; Copy-Item 'S:\snapkit\store.sig' "$s3\replay\store.sig" -Force
$r3 = Run $sk @('password', 'set', '--new', $P2)
$free = @([char[]](71..90) | Where-Object { -not (Test-Path "$($_):\") -and $_ -ne 'S' -and $_ -ne 'T' })
$FA = $free[0]; $FB = $free[1]
$okA = NewVhd "$s3\fakeA.vhdx" 64 'SNAPSTORE' $FA
$okB = NewVhd "$s3\fakeB.vhdx" 64 'USBSTICK' $FB
New-Item -ItemType Directory -Force "${FA}:\snapkit", "${FB}:\snapkit" | Out-Null
foreach ($d in "${FA}:\snapkit", "${FB}:\snapkit") { 'SnapKit snapshot store. Do not delete this folder.' | Set-Content "$d\snapkit.store" }
Copy-Item "$s3\replay\auth.dat" "${FB}:\snapkit\auth.dat" -Force; Copy-Item "$s3\replay\store.sig" "${FB}:\snapkit\store.sig" -Force
# forged: the same no-password auth.dat, store.sig with a huge generation but no valid MAC (label SNAPSTORE too)
Copy-Item "$s3\replay\auth.dat" "${FA}:\snapkit\auth.dat" -Force
$sig = [IO.File]::ReadAllBytes("$s3\replay\store.sig"); [BitConverter]::GetBytes([UInt64]999999).CopyTo($sig, 24); [IO.File]::WriteAllBytes("${FA}:\snapkit\store.sig", $sig)
Result 'sec3 (b): fake stores ready (forged SNAPSTORE + replayed older genuine copy), real password set' ($okA -and $okB -and $r1.code -eq 0 -and $r2.code -eq 0 -and $r3.code -eq 0)
PeOn
$st = Run $sk @('password', 'status')
Result 'sec3 (b): restore system: password still SET (fake auth.dat without password ignored)' ($st.code -eq 0 -and $st.out -match 'SET' -and -not ($st.out -match 'NOT SET'))
$env:SK_PASSWORD = 'hex:' + (Hex3 $P1); $c1 = Run $sk @('password', 'check') "`r`n"
$env:SK_PASSWORD = 'hex:' + (Hex3 $P2); $c2 = Run $sk @('password', 'check'); Remove-Item Env:SK_PASSWORD
Result 'sec3 (b): only the current password works (the older one from the replayed copy is refused)' ($c1.code -eq 20 -and $c2.code -eq 0)
$ps = Run $sk @('pc-key', 'status'); $ls = Run $sk @('list')
$regd = @(($ps.out -split "`n") | Where-Object { $_ -match '^\s+\S.*\s+registered\s*$' })
Result 'sec3 (b): restore system lists only the registered store; the two fakes are ignored' ($ps.out -match 'PC key: present' -and $regd.Count -eq 1 -and $ls.out -match '2 store\(s\) ignored') "registered=$($regd.Count)"
$r = Run $sk @('restore', "$num", '--target', 'auto', '--yes') "`r`n"
Result 'sec3 (b): restore without the password refused by the restore system (20)' ($r.code -eq 20)
# the real store's auth.dat swapped for the no-password copy: changed after registration -> never "no password"
Copy-Item 'S:\snapkit\auth.dat' "$s3\auth.real" -Force; Copy-Item "${FB}:\snapkit\auth.dat" 'S:\snapkit\auth.dat' -Force
$st = Run $sk @('password', 'status')
Result 'sec3 (b): auth.dat of the registered store swapped for a no-password one -> still locked, never the older copy (fail closed)' ($st.code -eq 0)
Copy-Item "$s3\auth.real" 'S:\snapkit\auth.dat' -Force
# no PC key in the image (built by hand): a copy WITH a password wins
$env:SK_TEST_PE_KEY = "$s3\missing.key"; $st = Run $sk @('password', 'status'); $env:SK_TEST_PE_KEY = $keyf
Result 'sec3 (b): image without PC key: the copy with a password wins over the fake ones' ($st.code -eq 0)

# ---- 5. password set: screen + text menu command prompt need it; restore with it still works
$g = Gui @('--auto', 'cmd:-:wrong-pass') 'cmd-pw-wrong'
Result 'sec3 (a): screen with password: wrong password -> no command prompt (20)' ($g.code -eq 20 -and $g.log -match 'SCREEN password')
$g = Gui @('--auto', "cmd:-:$P2") 'cmd-pw-right'
Result 'sec3 (a): screen with password: right password -> command prompt allowed (12)' ($g.code -eq 12)
$m4 = "$s3\menu-shell4.txt"; Remove-Item $m4 -ErrorAction SilentlyContinue
$r = Menu @('C', 'wrong1', 'wrong2', 'wrong3', '', "echo SHELL-OPENED> `"$m4`"", '')
Result 'sec3 (a): text menu C with password: 3 wrong passwords -> locked, next lines never reach a shell' ($r.out -match 'stays locked' -and -not (Test-Path $m4))
$r = Menu @('C', $P2, "echo SHELL-OPENED> `"$m4`"", 'exit')
Result 'sec3 (a): text menu C with the right password -> command prompt' (Test-Path $m4)
Remove-Item 'T:\files\rand\r3*.bin' -Force -ErrorAction SilentlyContinue
$g = Gui @('--auto', "restore:${num}:$P2") 'restore-pw' 600
Start-Sleep 2
Result 'sec3: screen restore with the password (simulated restore system) -> drive identical' ($g.code -eq 0 -and $g.log -match 'RESULT 0' -and (Compare-Object $h0 (HashTree 'T:\')).Count -eq 0)
Remove-Item 'T:\files\rand\r4*.bin' -Force -ErrorAction SilentlyContinue
$r = Menu @("$num", 'F', $P2, 'YES', '', 'N') 900
Start-Sleep 2
Result 'sec3: text menu restore with the password -> drive identical' ((Compare-Object $h0 (HashTree 'T:\')).Count -eq 0 -and $r.out -match 'WILL BE REPLACED')

# ---- clean up (password off, fakes gone)
PeOff
$env:SK_PASSWORD = 'hex:' + (Hex3 $P2); $r = Run $sk @('password', 'clear'); Remove-Item Env:SK_PASSWORD
Result 'sec3: test password cleared' ($r.code -eq 0)
Run $sk @('delete', "$num", '--store', 'S:') | Out-Null
foreach ($v in 'fakeA', 'fakeB') { DiskPart @("select vdisk file=`"$s3\$v.vhdx`"", 'detach vdisk') | Out-Null }
Remove-Item "$s3\fake*.vhdx", "$s3\auth.real", "$s3\menu-*.txt", "$s3\replay" -Recurse -Force -ErrorAction SilentlyContinue

# ---- 6. the restore image setup builds carries this PC's key; its own engine (WinPE mode) finds the registered store
$img = "$s3\img"
$t0 = Get-Date
$r = Run (Join-Path $bin 'SnapKitSetup.exe') @('/silent', '/buildimage', $img) $null 1500
Result 'sec3: setup /buildimage puts the PC key into the restore image' ($r.code -eq 0 -and $r.out -match 'PC key put into the restore image') ("{0:N0}s" -f ((Get-Date)-$t0).TotalSeconds)
if (Test-Path "$img\boot.wim") {
    $mnt = "$s3\mnt"; New-Item -ItemType Directory -Force $mnt | Out-Null
    Run 'dism.exe' @('/Mount-Wim', "/WimFile:$img\boot.wim", '/Index:1', "/MountDir:$mnt", '/ReadOnly') | Out-Null
    $s32 = "$mnt\Windows\System32"
    $same = (Test-Path "$s32\snapkit-pc.key") -and ((Get-FileHash "$s32\snapkit-pc.key").Hash -eq (Get-FileHash $keyf).Hash)
    Result 'sec3: image key = this PC key (System32\snapkit-pc.key)' $same
    $env:SK_TEST_PE = '1'
    $r = Run "$s32\snapkit.exe" @('pc-key', 'status')
    Remove-Item Env:SK_TEST_PE
    Result 'sec3: the engine inside the image reads its key and accepts the registered store' ($r.code -eq 0 -and $r.out -match 'PC key: present' -and $r.out -match 'registered')
    $ini = Get-Content "$s32\winpeshl.ini" -Raw -ErrorAction SilentlyContinue
    Result 'sec3: image starts restore-start.cmd with cmd /c (Ctrl+C restarts, no open prompt)' ($ini -match 'cmd\.exe, /c .*restore-start\.cmd')
    $mt = Get-Content "$s32\restore-menu.cmd" -Raw -ErrorAction SilentlyContinue
    Result 'sec3: image text menu has no set /p and uses the gate' ($mt -and -not ($mt -match 'set /p') -and $mt -match 'boot-unlock gate' -and $mt -match 'Developed by Anis Ansari')
    Run 'dism.exe' @('/Unmount-Wim', "/MountDir:$mnt", '/Discard') | Out-Null
}
Remove-Item $img -Recurse -Force -ErrorAction SilentlyContinue
PeOff
