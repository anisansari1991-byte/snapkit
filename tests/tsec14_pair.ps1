# sec fix 14 (audit M2) - LAN pairing and every command connection use ephemeral ECDH P-256 (protocol SKLAN2):
# a recorded pairing gives nothing to guess the code against (the ECDH secret is mixed into the proof), the code is
# 12 characters (60 bits), every connection has its own one-time key (forward secrecy), old SKLAN1 peers are told to
# update, invalid ECDH points are refused. Dot-sourced by run-tests.ps1 (TSEC list). Ports 47810-47841.
Log "---- sec fix 14: LAN pairing with ECDH (no offline code guessing), forward-secret sessions"
$s14 = "$env:TEMP\sk-sec14"; Remove-Item $s14 -Recurse -Force -ErrorAction SilentlyContinue
foreach ($d in 'a', 'c') { New-Item -ItemType Directory -Force "$s14\$d" | Out-Null }
foreach ($e in 'SK_LAN_DIR', 'SK_LAN_NAME', 'SK_LAN_VIA', 'SK_LAN_PORTS', 'SK_LAN_TEST_CATEGORY') { Remove-Item "Env:$e" -ErrorAction SilentlyContinue }
function In14($dir, [scriptblock]$b) { $env:SK_LAN_DIR = $dir; try { & $b } finally { Remove-Item Env:SK_LAN_DIR -ErrorAction SilentlyContinue } }
function Frame14($port, [string[]]$frames) {   # raw framed exchange: send each frame, read one answer frame after each
    $out = @()
    try {
        $c = [Net.Sockets.TcpClient]::new('127.0.0.1', $port); $st = $c.GetStream(); $st.ReadTimeout = 5000
        foreach ($f in $frames) {
            $b = [Text.Encoding]::ASCII.GetBytes($f); $st.Write([BitConverter]::GetBytes([uint32]$b.Length), 0, 4); $st.Write($b, 0, $b.Length)
            $h = New-Object byte[] 4; $n = 0; while ($n -lt 4) { $k = $st.Read($h, $n, 4 - $n); if ($k -le 0) { break }; $n += $k }
            if ($n -lt 4) { $out += '(closed)'; break }
            $len = [BitConverter]::ToUInt32($h, 0); $p = New-Object byte[] $len; $n = 0; while ($n -lt $len) { $k = $st.Read($p, $n, $len - $n); if ($k -le 0) { break }; $n += $k }
            $out += [Text.Encoding]::ASCII.GetString($p, 0, $n)
        }
        $c.Close()
    } catch { $out += "(error $($_.Exception.Message))" }
    return ,$out
}
# copy relay with capture (connection by connection)
$relay14 = {
    param($listen, $to, $count, $capFile)
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $listen); $l.Start()
    $cap = New-Object IO.MemoryStream; $buf = New-Object byte[] 65536
    for ($i = 0; $i -lt $count; $i++) {
        $c = $l.AcceptTcpClient(); $s = [Net.Sockets.TcpClient]::new('127.0.0.1', $to); $a = $c.Client; $b = $s.Client; $end = (Get-Date).AddSeconds(60)
        $mark = [Text.Encoding]::ASCII.GetBytes("`n#CONN$i#`n"); $cap.Write($mark, 0, $mark.Length)
        while ((Get-Date) -lt $end) {
            if ($a.Poll(20000, [Net.Sockets.SelectMode]::SelectRead)) { $n = $a.Receive($buf); if ($n -le 0) { break }; $cap.Write($buf, 0, $n); [void]$b.Send($buf, 0, $n, [Net.Sockets.SocketFlags]::None) }
            if ($b.Poll(20000, [Net.Sockets.SelectMode]::SelectRead)) { $n = $b.Receive($buf); if ($n -le 0) { break }; $cap.Write($buf, 0, $n); [void]$a.Send($buf, 0, $n, [Net.Sockets.SocketFlags]::None) }
        }
        $a.Close(); $b.Close()
    }
    $l.Stop(); [IO.File]::WriteAllBytes($capFile, $cap.ToArray())
}

$env:SK_LAN_DIR = "$s14\a"; $env:SK_LAN_NAME = 'SEC14-PC'
$pA = Start-Process $sk -ArgumentList @('agent', 'run', '--port', '47811', '--udp', '47810', '240') -PassThru -WindowStyle Hidden -RedirectStandardOutput "$s14\agent.out" -RedirectStandardError "$s14\agent.err"
Remove-Item Env:SK_LAN_DIR, Env:SK_LAN_NAME -ErrorAction SilentlyContinue
for ($i = 0; $i -lt 80 -and -not (Get-NetTCPConnection -LocalPort 47811 -State Listen -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }

# ---- A. code, old peers, bad points
$r = In14 "$s14\a" { Run $sk @('agent', 'pair', '--tsv') }; $code = (($r.out -split "`n")[0] -split "`t")[0]
Result 'sec14 A1: pairing code has 12 characters (60 bits): XXXX-XXXX-XXXX' ($r.code -eq 0 -and $code -match '^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$') $code
$r = In14 "$s14\c" { Run $sk @('console', 'pair', '127.0.0.1:47811', 'ABCD-EFGH') }
Result 'sec14 A2: an old-style 8-character code is refused before connecting (73)' ($r.code -eq 73 -and $r.out -match '12') ($r.out)
$a3 = Frame14 47811 @('SKLAN1 HELLO 00112233445566778899aabbccddeeff 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff')
Result 'sec14 A3: a console with an older SnapKit (SKLAN1) is told to update' ($a3[0] -eq 'SKLAN1 ERR update') ($a3 -join ' | ')
$badPt = '11' * 64
$a4 = Frame14 47811 @("SKLAN2 PAIR 00112233445566778899aabbccddeeff 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff $badPt 41")
Result 'sec14 A4: an ECDH point that is not on the curve is refused (no pairing challenge)' ($a4[0] -eq 'SKLAN2 ERR key') ($a4 -join ' | ')

# ---- B. pairing + two commands through a capturing relay
$job = Start-Job -ScriptBlock $relay14 -ArgumentList 47831, 47811, 3, "$s14\cap.bin"
for ($i = 0; $i -lt 160 -and -not (Get-NetTCPConnection -LocalPort 47831 -State Listen -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 250 }
$r = In14 "$s14\c" { Run $sk @('console', 'pair', '127.0.0.1:47831', $code) }
Result 'sec14 B1: pairing with the 12-character code works (the bad tries above did not use it up)' ($r.code -eq 0 -and $r.out -match 'Paired with SEC14-PC' -and $r.out -match 'ECDH') ($r.out)
$s1 = In14 "$s14\c" { Run $sk @('console', 'status', 'SEC14-PC', '--tsv') }; $s2 = In14 "$s14\c" { Run $sk @('console', 'status', 'SEC14-PC', '--tsv') }
Result 'sec14 B2: commands work over the new protocol (two status calls)' ($s1.code -eq 0 -and $s2.code -eq 0 -and $s1.out -match "`tonline`t" -and $s2.out -match "`tonline`t")
Wait-Job $job -Timeout 90 | Out-Null; Remove-Job $job -Force -ErrorAction SilentlyContinue
$cap = if (Test-Path "$s14\cap.bin") { [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$s14\cap.bin")) } else { '' }
Log "  captured $($cap.Length) bytes"
$mP = [regex]::Match($cap, 'SKLAN2 PAIR ([0-9a-f]{32}) ([0-9a-f]{64}) ([0-9a-f]{128}) ')
$mC = [regex]::Match($cap, 'SKLAN2 PCHAL ([0-9a-f]{32}) ([0-9a-f]{64}) ([0-9a-f]{32}) ([0-9a-f]{128}) ')
$mF = [regex]::Match($cap, 'SKLAN2 PPROOF ([0-9a-f]{64})')
$hel = @([regex]::Matches($cap, 'SKLAN2 HELLO [0-9a-f]{32} [0-9a-f]{64} ([0-9a-f]{128})') | ForEach-Object { $_.Groups[1].Value })
$cha = @([regex]::Matches($cap, 'SKLAN2 CHAL [0-9a-f]{32} [0-9a-f]{64} ([0-9a-f]{128})') | ForEach-Object { $_.Groups[1].Value })
Result 'sec14 B3: on the wire: ECDH points in the pairing (both sides), the code never sent' ($mP.Success -and $mC.Success -and $mF.Success -and $cap -notmatch $code.Replace('-', '') -and $cap -notmatch [regex]::Escape($code))
Result 'sec14 B4: every command connection uses NEW one-time ECDH points on both sides (forward secrecy)' ($hel.Count -eq 2 -and $cha.Count -eq 2 -and $hel[0] -ne $hel[1] -and $cha[0] -ne $cha[1] -and $hel[0] -ne $mP.Groups[3].Value -and $cha[0] -ne $mC.Groups[4].Value) "HELLO points $($hel.Count), CHAL points $($cha.Count)"
Result 'sec14 B5: commands and answers stay encrypted (no status words, PC name or Windows name in clear)' ($cap -notmatch 'status' -and $cap -notmatch 'SEC14-PC' -and $cap -notmatch 'Windows')
# offline guessing: someone who recorded the pairing and even KNOWS the right code cannot check it, because the proof
# also needs the ECDH secret. Compute what a code-only proof would be (PBKDF2 + HMAC over the recorded transcript).
$okGuess = $false
if ($mP.Success -and $mC.Success -and $mF.Success) {
    $cid = $mP.Groups[1].Value; $nc = $mP.Groups[2].Value; $epkC = $mP.Groups[3].Value
    $aid = $mC.Groups[1].Value; $na = $mC.Groups[2].Value; $salt = $mC.Groups[3].Value; $epkA = $mC.Groups[4].Value
    $tr = "$cid|$aid|$nc|$na|$salt|$epkC|$epkA"
    $kdf = [Security.Cryptography.Rfc2898DeriveBytes]::new([Text.Encoding]::ASCII.GetBytes($code.Replace('-', '')), [Text.Encoding]::ASCII.GetBytes($tr), 100000, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $kp = $kdf.GetBytes(32)
    $h = [Security.Cryptography.HMACSHA256]::new($kp)
    $codeOnly = ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::ASCII.GetBytes("SKLAN2-PAIR-C|$tr"))) -replace '-', '').ToLower()
    $old = ([BitConverter]::ToString($h.ComputeHash([Text.Encoding]::ASCII.GetBytes("SKLAN1-PAIR-C|$tr"))) -replace '-', '').ToLower()
    $okGuess = ($codeOnly -ne $mF.Groups[1].Value) -and ($old -ne $mF.Groups[1].Value)
    Log "  recorded proof $($mF.Groups[1].Value.Substring(0,16))..., code-only proof $($codeOnly.Substring(0,16))..."
}
Result 'sec14 B6: a recorded pairing cannot be checked against the code offline (proof needs the ECDH secret)' $okGuess

# ---- C. GUI text
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui-selftest-$gx.txt"
    $t = if (Test-Path $glog) { Get-Content $glog -Raw -Encoding UTF8 } else { '' }
    $sec = @(($t -split "`r?`n") | Where-Object { $_ -match 'sec14:' })
    Result "sec14 C: $gx - Add PC shows the 12-character code format (English + Arabic)" ($sec.Count -eq 2 -and @($sec | Where-Object { $_ -match '^PASS' }).Count -eq 2) ($sec -join ' | ')
}
if ($pA -and -not $pA.HasExited) { Stop-Process -Id $pA.Id -Force -ErrorAction SilentlyContinue }
Remove-Item $s14 -Recurse -Force -ErrorAction SilentlyContinue
