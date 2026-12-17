# sec fix 13 (audit M1) - LAN agent: off until "Allow an office console", answers only private networks that Windows
# does not mark Public, silent connections cannot block it (thread per connection, 3 s to authenticate, at most 4 per
# address), discovery answers only with a tag (no name / version / id), never bigger than the question, rate-limited,
# and a console moves a paired PC's address only after that PC proved the key at the new address.
# Dot-sourced by run-tests.ps1 (TSEC list). Test agents use their own folders (SK_LAN_DIR) and ports 47710-47741.
Log "---- sec fix 13: LAN agent off by default, private networks only, no blocking, quiet discovery"
$s13 = "$env:TEMP\sk-sec13"; Remove-Item $s13 -Recurse -Force -ErrorAction SilentlyContinue
foreach ($d in 'home', 'a', 'b', 'p', 'c') { New-Item -ItemType Directory -Force "$s13\$d" | Out-Null }
foreach ($e in 'SK_LAN_DIR', 'SK_LAN_NAME', 'SK_LAN_VIA', 'SK_LAN_PORTS', 'SK_LAN_TEST_CATEGORY') { Remove-Item "Env:$e" -ErrorAction SilentlyContinue }
function InDir($dir, [scriptblock]$b) { $env:SK_LAN_DIR = $dir; try { & $b } finally { Remove-Item Env:SK_LAN_DIR -ErrorAction SilentlyContinue } }
function TaskThere { (Run 'schtasks.exe' @('/query', '/tn', 'SnapKit LAN Agent')).code -eq 0 }
function Agent13($tcp, $udp, $dir, $name, $cat) {
    $env:SK_LAN_DIR = $dir; $env:SK_LAN_NAME = $name; if ($cat) { $env:SK_LAN_TEST_CATEGORY = $cat }
    $p = Start-Process $sk -ArgumentList @('agent', 'run', '--port', "$tcp", '--udp', "$udp", '240') -PassThru -WindowStyle Hidden -RedirectStandardOutput "$s13\agent-$tcp.out" -RedirectStandardError "$s13\agent-$tcp.err"
    Remove-Item Env:SK_LAN_DIR, Env:SK_LAN_NAME, Env:SK_LAN_TEST_CATEGORY -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 80 -and -not (Get-NetTCPConnection -LocalPort $tcp -State Listen -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }
    return $p
}
function Udp13($ip, $port, [byte[]]$bytes, $count, $waitMs) {
    $u = [Net.Sockets.UdpClient]::new(0); $u.Client.ReceiveTimeout = $waitMs; $got = @()
    for ($i = 0; $i -lt $count; $i++) { [void]$u.Send($bytes, $bytes.Length, $ip, $port) }
    try { while ($true) { $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0); $got += ,([Text.Encoding]::ASCII.GetString($u.Receive([ref]$ep))) } } catch {}
    $u.Close(); return ,$got
}
function Probe($nonce, $len) { $m = "SKLAN1 DISCOVER $nonce "; if ($m.Length -lt $len) { $m += ('.' * ($len - $m.Length)) }; return ,[Text.Encoding]::ASCII.GetBytes($m) }
function Idle($ip, $port, $n) { $l = @(); for ($i = 0; $i -lt $n; $i++) { try { $c = [Net.Sockets.TcpClient]::new(); $c.Connect($ip, $port); $l += ,$c } catch { Log "  idle connect $i failed: $_" } }; return ,$l }
function IsClosed($c) { try { return ($c.Client.Poll(0, [Net.Sockets.SelectMode]::SelectRead) -and $c.Client.Available -eq 0) } catch { return $true } }

# ---- A. off by default
$inst = Get-Content (Join-Path $root 'scripts\install.cmd') -Raw
Result 'sec13 A1: setup no longer turns the agent on (install.cmd: "agent refresh")' ($inst -match '%EXE%" agent refresh' -and $inst -notmatch '%EXE%" agent on')
Run $sk @('agent', 'off') | Out-Null
$r = InDir "$s13\home" { Run $sk @('agent', 'refresh') }; $st = InDir "$s13\home" { Run $sk @('agent', 'status', '--tsv') }
Result 'sec13 A2: fresh PC - agent refresh keeps it off (no task)' ($r.code -eq 0 -and $st.code -eq 1 -and -not (TaskThere)) ($r.out)
$r = InDir "$s13\home" { Run $sk @('agent', 'on') }; $was = TaskThere
$r2 = InDir "$s13\home" { Run $sk @('agent', 'refresh') }; Start-Sleep 2
Result 'sec13 A3: update on a PC where the agent was on but no console is paired -> turned off' ($r.code -eq 0 -and $was -and $r2.code -eq 0 -and $r2.out -match 'turned OFF' -and -not (TaskThere)) ($r2.out)

# ---- B. discovery
$myIp = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
$prof = (Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.InterfaceAlias)=$($_.NetworkCategory)" }) -join ', '
Log "  runner address $myIp, network profile(s): $prof"
$pA = Agent13 47711 47710 "$s13\a" 'SEC13-PC' $null
Result 'sec13 B0: test agent listening (TCP 47711)' ($pA -and -not $pA.HasExited -and (Get-NetTCPConnection -LocalPort 47711 -State Listen -ErrorAction SilentlyContinue))
$g = Udp13 '127.0.0.1' 47710 (Probe '0011223344556677' 0) 1 1500
Result 'sec13 B1: a short (unpadded) discovery question gets no answer (no amplification)' ($g.Count -eq 0) "$($g.Count) answer(s)"
$q = Probe '8899aabbccddeeff' 96; $g = Udp13 '127.0.0.1' 47710 $q 1 1500
$ans = if ($g.Count) { $g[0] } else { '' }
Log "  discovery answer: $ans"
$nameHex = ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes('SEC13-PC')) -replace '-', '')
Result 'sec13 B2: discovery answer = "SnapKit agent here" + port + tag only (no name, version or id), shorter than the question' ($g.Count -eq 1 -and $ans -match '^SKLAN1 HERE2 8899aabbccddeeff 47711 [0-9a-f]{16}$' -and $ans.Length -lt $q.Length -and $ans -notmatch 'SEC13' -and $ans -notmatch "(?i)$nameHex" -and $ans -notmatch '0\.\d') "$($ans.Length) < $($q.Length) bytes"
$g = Udp13 '127.0.0.1' 47710 (Probe '1122334455667788' 96) 40 2000
Result 'sec13 B3: 40 questions at once from one address -> at most 8 answers (4 per second)' ($g.Count -ge 1 -and $g.Count -le 8) "$($g.Count) answers"
Start-Sleep 2
$r = InDir "$s13\c" { Run $sk @('console', 'scan', '--ports', '47710', '--tsv') }
Result 'sec13 B4: Find PCs shows the new PC by address only (name after pairing)' ($r.code -eq 0 -and $r.out -match "(?m)^\d+`t`t[0-9.]+`t47711`tnew`t`t\s*$" -and $r.out -notmatch 'SEC13') ($r.out)
$r = InDir "$s13\c" { Run $sk @('console', 'pair', 'SEC13-PC', 'ABCD-EFGH', '--ports', '47710') }
Result 'sec13 B5: pairing by name is refused with a plain "use the address" message' ($r.code -eq 71 -and $r.out -match 'address') ($r.out)

# ---- C. pairing, silent connections, per-address limit, Public network
$r = InDir "$s13\a" { Run $sk @('agent', 'pair', '--tsv') }; $code = (($r.out -split "`n")[0] -split "`t")[0]
$r = InDir "$s13\c" { Run $sk @('console', 'pair', '127.0.0.1:47711', $code) }
Result 'sec13 C1: pairing by address with the code still works' ($r.code -eq 0 -and $r.out -match 'Paired with SEC13-PC') ($r.out)
$idle = Idle '127.0.0.1' 47711 12
$t0 = Get-Date; $r = InDir "$s13\c" { Run $sk @('console', 'status', '127.0.0.1:47711', '--tsv') } $null 60; $secs = ((Get-Date) - $t0).TotalSeconds
Result 'sec13 C2: 12 silent connections do not block the console (status answers at once)' ($idle.Count -eq 12 -and $r.code -eq 0 -and $r.out -match "`tonline`t" -and $secs -lt 8) ("{0:N1}s" -f $secs)
Start-Sleep 5
$closed = @($idle | Where-Object { IsClosed $_ }).Count
Result 'sec13 C3: the agent drops silent connections after about 3 s' ($closed -eq 12) "$closed of 12 closed after 5 s"
$idle | ForEach-Object { $_.Close() }
if ($myIp) {
    $pB = Agent13 47721 47720 "$s13\b" 'SEC13-B' 'private'
    $idleB = Idle $myIp 47721 6; Start-Sleep -Milliseconds 800
    $cB = @($idleB | Where-Object { IsClosed $_ }).Count
    Result 'sec13 C4: at most 4 connections at once from one LAN address (5th and 6th closed at once)' ($idleB.Count -eq 6 -and $cB -eq 2) "$cB of 6 closed at once"
    $idleB | ForEach-Object { $_.Close() }
    $pP = Agent13 47731 47730 "$s13\p" 'SEC13-PUB' 'public'
    $cP = Idle $myIp 47731 1; Start-Sleep -Milliseconds 800
    $refused = ($cP.Count -eq 0) -or (IsClosed $cP[0])
    $cL = Idle '127.0.0.1' 47731 1; Start-Sleep -Milliseconds 800; $openL = $cL.Count -eq 1 -and -not (IsClosed $cL[0])
    ($cP + $cL) | ForEach-Object { $_.Close() }
    $uP = Udp13 $myIp 47730 (Probe 'a1a2a3a4a5a6a7a8' 96) 1 1200; $uL = Udp13 '127.0.0.1' 47730 (Probe 'b1b2b3b4b5b6b7b8' 96) 1 1200
    Result 'sec13 C5: on a network Windows marks Public the agent refuses LAN connections + discovery (this PC itself still works)' ($refused -and $openL -and $uP.Count -eq 0 -and $uL.Count -eq 1) "tcp refused=$refused local=$openL udp public=$($uP.Count) local=$($uL.Count)"
} else { Result 'sec13 C4/C5: runner has a LAN address' $false }
# forged discovery answer (an old-style "HERE" with the paired PC's id) must not move the stored address
$pid13 = (((InDir "$s13\c" { Run $sk @('console', 'list', '--tsv') }).out -split "`n") | Where-Object { $_ -match "^\d+`t" } | Select-Object -First 1) -split "`t"
$fake = Start-Job -ArgumentList $pid13[4] -ScriptBlock {
    param($id)
    $u = [Net.Sockets.UdpClient]::new(47740); $u.Client.ReceiveTimeout = 15000; $hx = ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes('EVIL')) -replace '-', '')
    try { for ($i = 0; $i -lt 8; $i++) { $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0); $m = [Text.Encoding]::ASCII.GetString($u.Receive([ref]$ep)) -split ' '
        if ($m.Count -ge 3 -and $m[1] -eq 'DISCOVER') { $r = [Text.Encoding]::ASCII.GetBytes("SKLAN1 HERE $($m[2]) $id 47799 $hx 9.9"); [void]$u.Send($r, $r.Length, $ep) } } } catch {}
    $u.Close()
}
Start-Sleep 2
$r = InDir "$s13\c" { Run $sk @('console', 'scan', '--ports', '47710,47740', '--tsv') }
$l = InDir "$s13\c" { Run $sk @('console', 'list', '--tsv') }
Stop-Job $fake -ErrorAction SilentlyContinue; Remove-Job $fake -Force -ErrorAction SilentlyContinue
# (the real agent's own answer may legitimately move it from 127.0.0.1 to this PC's LAN address: that one proves the key)
Result 'sec13 C6: a forged discovery answer does not move the paired PC (address changes only after the key is proved)' ($pid13.Count -ge 5 -and $l.out -match "`tSEC13-PC`t(127\.0\.0\.1|$([regex]::Escape("$myIp")))`t47711`t" -and $l.out -notmatch '47799') ($l.out)
$r = InDir "$s13\c" { Run $sk @('console', 'scan', '--ports', '47710', '--tsv') }
Result 'sec13 C7: after pairing Find PCs shows the stored name' ($r.out -match "SEC13-PC`t[0-9.]+`t47711`tpaired") ($r.out)
$r = InDir "$s13\c" { Run $sk @('console', 'status', 'SEC13-PC', '--tsv') }
Result 'sec13 C8: commands still work after all that' ($r.code -eq 0 -and $r.out -match "`tonline`t")

# ---- D. update keeps the agent on while a console is paired
$r = InDir "$s13\a" { Run $sk @('agent', 'on') }; $r2 = InDir "$s13\a" { Run $sk @('agent', 'refresh') }
Result 'sec13 D1: update on a PC with a paired console keeps the agent on' ($r.code -eq 0 -and $r2.code -eq 0 -and $r2.out -match 'stays ON' -and (TaskThere)) ($r2.out)
$r = Run $sk @('agent', 'off'); Start-Sleep 2
Result 'sec13 D2: agent off removes the task' ($r.code -eq 0 -and -not (TaskThere))

# ---- E. GUI
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$gx.txt"
    $t = if (Test-Path $glog) { Get-Content $glog -Raw -Encoding UTF8 } else { '' }
    $sec = @(($t -split "`r?`n") | Where-Object { $_ -match 'sec13:' })
    Result "sec13 E: $gx - Office PCs: stop-allowing button, address-only pairing, new PC row (English + Arabic RTL)" ($sec.Count -eq 2 -and @($sec | Where-Object { $_ -match '^PASS' }).Count -eq 2) ($sec -join ' | ')
}

# ---- clean up
foreach ($p in $pA, $pB, $pP) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
Start-Sleep 1
foreach ($f in Get-ChildItem "$s13\agent-*.out" -ErrorAction SilentlyContinue) { Log "  $($f.Name): $((Get-Content $f.FullName -Raw) -replace "`r?`n", ' ')" }
Remove-Item $s13 -Recurse -Force -ErrorAction SilentlyContinue
