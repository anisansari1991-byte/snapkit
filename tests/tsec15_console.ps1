# sec fix 15 (audit M3) - fewer SYSTEM powers for a paired office console:
#  - "snapshot --store" accepts only a store of that PC (number / drive / same folder / configured NAS), never a free path
#    or a foreign \\server\share (refused before anything touches it, exit 78, audit line);
#  - remote restore password: 5 wrong in a row -> remote restores blocked for 15 minutes (77), alert + audit, survives an
#    agent restart; a right password resets the count.
# Dot-sourced by run-tests.ps1 (TSEC list). Needs the smoke disks T: + S: (S: = SNAPSTORE store). Ports 47910-47921.
Log "---- sec fix 15: console powers - stores of that PC only, remote restore password lockout"
$s15 = "$env:TEMP\sk-sec15"; Remove-Item $s15 -Recurse -Force -ErrorAction SilentlyContinue
foreach ($d in 'a', 'b', 'c') { New-Item -ItemType Directory -Force "$s15\$d" | Out-Null }
foreach ($e in 'SK_LAN_DIR', 'SK_LAN_NAME', 'SK_LAN_VIA', 'SK_LAN_PORTS', 'SK_LAN_TEST_CATEGORY', 'SK_PASSWORD') { Remove-Item "Env:$e" -ErrorAction SilentlyContinue }
function In15($dir, [scriptblock]$b) { $env:SK_LAN_DIR = $dir; try { & $b } finally { Remove-Item Env:SK_LAN_DIR -ErrorAction SilentlyContinue } }
function Agent15($tcp, $udp, $dir, $name) {
    $env:SK_LAN_DIR = $dir; $env:SK_LAN_NAME = $name
    $p = Start-Process $sk -ArgumentList @('agent', 'run', '--port', "$tcp", '--udp', "$udp", '400') -PassThru -WindowStyle Hidden -RedirectStandardOutput "$s15\agent-$tcp.out" -RedirectStandardError "$s15\agent-$tcp.err"
    Remove-Item Env:SK_LAN_DIR, Env:SK_LAN_NAME -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 80 -and -not (Get-NetTCPConnection -LocalPort $tcp -State Listen -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }
    return $p
}
function Pair15($agentDir, $port) {
    $r = In15 $agentDir { Run $sk @('agent', 'pair', '--tsv') }; $code = (($r.out -split "`n")[0] -split "`t")[0]
    return (In15 "$s15\c" { Run $sk @('console', 'pair', "127.0.0.1:$port", $code) })
}
function Job15($name) { $r = In15 "$s15\c" { Run $sk @('console', 'status', $name, '--tsv') }; $f = @(($r.out -split "`n") | Where-Object { $_ -match "^\d+`t$name`t" } | Select-Object -First 1); if ($f.Count) { ($f[0] -split "`t")[14] } else { '' } }
$pA = Agent15 47911 47910 "$s15\a" 'SEC15-PC'
$r = Pair15 "$s15\a" 47911
Result 'sec15 A0: test agent paired' ($r.code -eq 0 -and $r.out -match 'Paired with SEC15-PC') ($r.out)

# ---- A. snapshot --store: only a store of that PC
Remove-Item 'C:\sk15', "$env:WINDIR\Temp\sk15" -Recurse -Force -ErrorAction SilentlyContinue
$r1 = In15 "$s15\c" { Run $sk @('console', 'snapshot', 'SEC15-PC', 'T:', '--store', '\\127.0.0.1\c$\sk15') }
Result 'sec15 A1: a free \\server\share as store is refused (78) and nothing is written there' ($r1.code -eq 78 -and $r1.out -match 'not a snapshot store' -and -not (Test-Path 'C:\sk15')) ($r1.out)
$r2 = In15 "$s15\c" { Run $sk @('console', 'snapshot', 'SEC15-PC', 'T:', '--store', "$env:WINDIR\Temp\sk15") }
$r3 = In15 "$s15\c" { Run $sk @('console', 'snapshot', 'SEC15-PC', 'T:', '--store', 'S:\snapkit\..\..\Windows') }
$r4 = In15 "$s15\c" { Run $sk @('console', 'snapshot', 'SEC15-PC', 'T:', '--store', '9') }
Result 'sec15 A2: a free local folder, a ".." path and a store number that does not exist are refused (78)' ($r2.code -eq 78 -and $r3.code -eq 78 -and $r4.code -eq 78 -and -not (Test-Path "$env:WINDIR\Temp\sk15")) "codes $($r2.code) $($r3.code) $($r4.code)"
$a = Run $sk @('audit', '30', '--tsv')
Result 'sec15 A3: the refusal is in the audit log (fail(78))' ($a.out -match "`tconsole`tfail\(78\)`tsnapshot refused")
$before = @(((In15 "$s15\c" { Run $sk @('console', 'snapshots', 'SEC15-PC', '--tsv') }).out -split "`n") | Where-Object { $_ -match "^\d+`t" }).Count
$r5 = In15 "$s15\c" { Run $sk @('console', 'snapshot', 'SEC15-PC', 'T:', '--store', 'S:') }
$job = 'timeout'; for ($i = 0; $i -lt 60; $i++) { $j = Job15 'SEC15-PC'; if ($j -and $j -notmatch '^running') { $job = $j; break }; Start-Sleep 3 }
$after = @(((In15 "$s15\c" { Run $sk @('console', 'snapshots', 'SEC15-PC', '--tsv') }).out -split "`n") | Where-Object { $_ -match "^\d+`t" }).Count
Result 'sec15 A4: a real store of that PC (S:) still works: snapshot taken' ($r5.code -eq 0 -and $job -match '^done: snapshot' -and $after -eq $before + 1) "job: $job, snapshots $before -> $after"
$st = Run $sk @('stores', '--tsv'); $n1 = @(($st.out -split "`n") | Where-Object { $_ -match "`t" }).Count
Log "  this PC has $n1 store(s)"

# ---- B. remote restore password lockout
$num = ((((In15 "$s15\c" { Run $sk @('console', 'snapshots', 'SEC15-PC', '--tsv') }).out -split "`n") | Where-Object { $_ -match "^\d+`t" } | Select-Object -First 1) -split "`t")[0]
$okPw = (Run $sk @('password', 'set', '--new', 'Sec15-Restore-9')).code -eq 0
$codes = @(); $last = $null
for ($k = 1; $k -le 4; $k++) { $last = In15 "$s15\c" { Run $sk @('console', 'restore', 'SEC15-PC', $num, '--yes', '--target', 'Q:', '--password', "Wrong-$k$k$k$k") }; $codes += $last.code }
Result 'sec15 B1: wrong restore passwords 1-4: refused (20), the answer counts down the tries' ($okPw -and (($codes | Where-Object { $_ -eq 20 }).Count -eq 4) -and $last.out -match '1 more try') "codes $($codes -join ',') / $($last.out)"
$r = In15 "$s15\c" { Run $sk @('console', 'restore', 'SEC15-PC', $num, '--yes', '--target', 'Q:', '--password', 'Wrong-5555') }
Result 'sec15 B2: 5th wrong password: remote restore blocked for 15 minutes (77)' ($r.code -eq 77 -and $r.out -match '15 minutes') ($r.out)
$env:SK_PASSWORD = 'Sec15-Restore-9'; $r = In15 "$s15\c" { Run $sk @('console', 'restore', 'SEC15-PC', $num, '--yes', '--target', 'Q:') }; Remove-Item Env:SK_PASSWORD
$j = Job15 'SEC15-PC'
Result 'sec15 B3: while blocked even the RIGHT password is refused (77) and nothing starts' ($r.code -eq 77 -and $r.out -match 'blocked' -and $j -notmatch 'restore') "job: $j"
$al = In15 "$s15\c" { Run $sk @('console', 'alerts', 'SEC15-PC', '5') }; $a = Run $sk @('audit', '40', '--tsv')
Result 'sec15 B4: alert on that PC + audit (fail(77)), the password never in the log' ($al.out -match 'wrong restore passwords in a row' -and $a.out -match "`tconsole`tfail\(77\)`t" -and $a.out -notmatch 'Sec15-Restore' -and $a.out -notmatch 'Wrong-5555')
Stop-Process -Id $pA.Id -Force -ErrorAction SilentlyContinue; Start-Sleep 2
$pA = Agent15 47911 47910 "$s15\a" 'SEC15-PC'
$env:SK_PASSWORD = 'Sec15-Restore-9'; $r = In15 "$s15\c" { Run $sk @('console', 'restore', 'SEC15-PC', $num, '--yes', '--target', 'Q:') }; Remove-Item Env:SK_PASSWORD
Result 'sec15 B5: the block survives an agent restart' ($r.code -eq 77) ($r.out)
# a right password resets the count (second agent, own state): 2 wrong, right (restore to a missing drive Q: - harmless), 4 wrong -> still 20
$pB = Agent15 47921 47920 "$s15\b" 'SEC15-B'
$rp = Pair15 "$s15\b" 47921
$c2 = @(); for ($k = 1; $k -le 2; $k++) { $c2 += (In15 "$s15\c" { Run $sk @('console', 'restore', 'SEC15-B', $num, '--yes', '--target', 'Q:', '--password', 'Wrong-0000') }).code }
$env:SK_PASSWORD = 'Sec15-Restore-9'; $ok = In15 "$s15\c" { Run $sk @('console', 'restore', 'SEC15-B', $num, '--yes', '--target', 'Q:') }; Remove-Item Env:SK_PASSWORD
Start-Sleep 3
$c3 = @(); for ($k = 1; $k -le 4; $k++) { $c3 += (In15 "$s15\c" { Run $sk @('console', 'restore', 'SEC15-B', $num, '--yes', '--target', 'Q:', '--password', 'Wrong-0000') }).code }
Result 'sec15 B6: a right password resets the count (2 wrong + right + 4 wrong = no block)' ($rp.code -eq 0 -and ($c2 -join ',') -eq '20,20' -and $ok.code -eq 0 -and ($c3 -join ',') -eq '20,20,20,20') "before $($c2 -join ','), right $($ok.code), after $($c3 -join ',')"
Run $sk @('password', 'clear', '--password', 'Sec15-Restore-9') | Out-Null

# ---- C. GUI messages
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$gx.txt"
    $t = if (Test-Path $glog) { Get-Content $glog -Raw -Encoding UTF8 } else { '' }
    $sec = @(($t -split "`r?`n") | Where-Object { $_ -match 'sec15:' })
    Result "sec15 C: $gx - wrong-password and 15-minute block messages (English + Arabic)" ($sec.Count -eq 2 -and @($sec | Where-Object { $_ -match '^PASS' }).Count -eq 2) ($sec -join ' | ')
}
foreach ($p in $pA, $pB) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
Remove-Item $s15 -Recurse -Force -ErrorAction SilentlyContinue
