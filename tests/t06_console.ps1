# ---------------------------------------------------------------- 0.6 feature 6: LAN console (office console + agents)
# Standalone (needs only the smoke section: T: test disk + its snapshot). One CI runner, loopback only: two real agents
# ("agent run" on TCP 47611/UDP 47610 as OFFICE-PC1 and TCP 47621/UDP 47620 as OFFICE-PC2 with its own state folder)
# and a relay "mock" in the middle (PowerShell) that captures the bytes (no code / names / commands in clear) and
# flips one byte (a changed request or answer is refused). Covers: discovery, pairing code (none active, wrong, right,
# single use, by name), encrypted status of both PCs, snapshot now, remote restore (refused without a restore
# password on that PC, wrong password, real restore of T:), alerts, health, PDF report, unpair from both sides, idle
# CPU + idle priority, 32-bit engine, agent on/off (boot task + firewall Private/Domain only, local subnet), audit,
# GUI (EN + AR, screen loads both PCs through the real engine).
Log "---- 0.6: LAN console (two agents + console on loopback) ----"
$pd = Join-Path $env:ProgramData 'SnapKit'
$skx86 = Join-Path $bin 'snapkit32.exe'
$lb = "$env:TEMP\sk-lanB"; Remove-Item $lb -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $lb | Out-Null
$lt = "$env:TEMP\sk-lan"; Remove-Item $lt -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $lt | Out-Null
foreach ($e in 'SK_LAN_DIR', 'SK_LAN_NAME', 'SK_LAN_VIA', 'SK_LAN_PORTS', 'SK_PASSWORD') { Remove-Item "Env:$e" -ErrorAction SilentlyContinue }
$taskWasOn = (Run 'schtasks.exe' @('/query','/tn','SnapKit LAN Agent')).code -eq 0
Run $sk @('agent','off') | Out-Null          # an agent installed by setup (full run) must not hold port 47611 during the test
foreach ($f in 'agent.dat', 'console.dat', 'console-job.log') { Remove-Item "$pd\$f" -Force -ErrorAction SilentlyContinue }
Run $sk @('password','clear','--password','LanRestore-2468') | Out-Null
$ports = '47610,47620'
# own snapshot store for this test (a full run has no S: any more at this point): a marked store is listed by every agent without --store
$lS = [char[]](72..89) | Where-Object { -not (Test-Path "$($_):\") } | Select-Object -First 1
$okLS = NewVhd "$vdir\lanstore.vhdx" 4096 'SKLAN' $lS
Run $sk @('store-init', "${lS}:") | Out-Null
Result 'console test: own snapshot store' ($okLS -and (Test-Path "${lS}:\snapkit")) "${lS}:"
function StartAgent($port, $udp, $dir, $name) {
    if ($dir) { $env:SK_LAN_DIR = $dir } else { Remove-Item Env:SK_LAN_DIR -ErrorAction SilentlyContinue }
    $env:SK_LAN_NAME = $name
    $p = Start-Process $sk -ArgumentList @('agent','run','--port',"$port",'--udp',"$udp") -PassThru -WindowStyle Hidden -RedirectStandardOutput "$lt\agent-$name.out" -RedirectStandardError "$lt\agent-$name.err"
    Remove-Item Env:SK_LAN_DIR, Env:SK_LAN_NAME -ErrorAction SilentlyContinue
    return $p
}
function AsB([scriptblock]$b) { $env:SK_LAN_DIR = $lb; $env:SK_LAN_NAME = 'OFFICE-PC2'; try { & $b } finally { Remove-Item Env:SK_LAN_DIR, Env:SK_LAN_NAME -ErrorAction SilentlyContinue } }
function Listening($port) { [bool](Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) }
function WaitPort($port, $sec) { for ($i = 0; $i -lt $sec * 4 -and -not (Listening $port); $i++) { Start-Sleep -Milliseconds 250 }; Listening $port }
function StatusOf($name) { $r = Run $sk @('console','status',$name,'--tsv'); $f = @(($r.out -split "`n") | Where-Object { $_ -match "^\d+`t$name`t" } | Select-Object -First 1); if ($f.Count) { ,($f[0] -split "`t") } else { ,@() } }
function WaitJob($name, $sec) { for ($i = 0; $i -lt $sec / 3; $i++) { $s = StatusOf $name; if ($s.Count -ge 15 -and $s[14] -notmatch '^running') { return $s[14] }; Start-Sleep 3 }; return 'timeout' }
# relay "mock" between console and agent: mode cap = copy + capture, req = flip a byte of the console's encrypted request, ans = flip a byte of the agent's encrypted answer
$relay = {
    param($listen, $to, $modes, $capFile)
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $listen); $l.Start()
    $cap = New-Object IO.MemoryStream; $buf = New-Object byte[] 65536
    foreach ($mode in $modes) {
        $c = $l.AcceptTcpClient(); $s = [Net.Sockets.TcpClient]::new('127.0.0.1', $to); $a = $c.Client; $b = $s.Client
        $up = 0; $down = 0; $end = (Get-Date).AddSeconds(90)
        while ((Get-Date) -lt $end) {
            if ($a.Poll(20000, [Net.Sockets.SelectMode]::SelectRead)) {
                $n = $a.Receive($buf); if ($n -le 0) { break }
                if ($mode -eq 'req' -and $up -le 250 -and $up + $n -gt 250) { $buf[250 - $up] = $buf[250 - $up] -bxor 0x5A }   # sec fix 14: HELLO frame is 4 + 239 bytes (ECDH point); byte 250 is in the ciphertext
                $up += $n; $cap.Write($buf, 0, $n); [void]$b.Send($buf, 0, $n, [Net.Sockets.SocketFlags]::None)
            }
            if ($b.Poll(20000, [Net.Sockets.SelectMode]::SelectRead)) {
                $n = $b.Receive($buf); if ($n -le 0) { break }
                if ($mode -eq 'ans' -and $down -le 248 -and $down + $n -gt 248) { $buf[248 - $down] = $buf[248 - $down] -bxor 0x5A }   # sec fix 14: CHAL frame is 4 + 238 bytes
                $down += $n; $cap.Write($buf, 0, $n); [void]$a.Send($buf, 0, $n, [Net.Sockets.SocketFlags]::None)
            }
        }
        $a.Close(); $b.Close()
    }
    $l.Stop(); [IO.File]::WriteAllBytes($capFile, $cap.ToArray())
}

# ---- two agents on this runner
$pA = StartAgent 47611 47610 $null 'OFFICE-PC1'
$pB = StartAgent 47621 47620 $lb 'OFFICE-PC2'
$okA = WaitPort 47611 20; $okB = WaitPort 47621 20
Start-Sleep 1
Result 'agents: OFFICE-PC1 (TCP 47611) and OFFICE-PC2 (TCP 47621) listening' ($okA -and $okB -and -not $pA.HasExited -and -not $pB.HasExited) "$(Get-Content "$lt\agent-OFFICE-PC1.out" -Raw)"
Result 'agents run at idle priority (light service, no driver)' ((Get-Process -Id $pA.Id).PriorityClass -eq 'Idle' -and (Get-Process -Id $pB.Id).PriorityClass -eq 'Idle')
$r = Run $sk @('agent','run','--port','47611','--udp','47610','2'); Result 'a second agent on the same port is refused (already running)' ($r.out -match 'already running')

# ---- discovery
$r = Run $sk @('console','scan','--ports',$ports,'--tsv')
$rows = @($r.out -split "`n" | Where-Object { $_ -match "^\d+`t" })
# sec fix 13: discovery no longer tells the name of an unpaired PC (address + port only)
Result 'scan (UDP discovery) finds both PCs (LAN address preferred over 127.0.0.1), not paired yet' ($r.code -eq 0 -and $rows.Count -eq 2 -and $r.out -match "`t`t[0-9.]+`t47611`tnew" -and $r.out -match "`t`t[0-9.]+`t47621`tnew" -and $r.out -notmatch 'OFFICE-PC') "$($rows.Count) found"
$r = Run $sk @('console','scan','--ports',$ports); Result 'scan (plain text) explains how to pair' ($r.out -match 'Allow an office console' -and $r.out -match 'console pair')

# ---- pairing
$r = Run $sk @('console','pair','127.0.0.1:47611','ABCD-EFGH-JKLM'); Result 'pair without an active code on that PC: refused (74)' ($r.code -eq 74 -and $r.out -match 'Allow an office console')
$r = Run $sk @('agent','pair','--tsv'); $codeA = (($r.out -split "`n")[0] -split "`t")[0]
Result 'agent pair: one-time code shown on the PC (XXXX-XXXX-XXXX since sec fix 14, 10 minutes)' ($r.code -eq 0 -and $codeA -match '^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$' -and $r.out -match "`t10`t") $codeA
$raw = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$pd\agent.dat"))
Result 'agent.dat is DPAPI-encrypted (code not in clear)' ($raw.Length -gt 50 -and $raw -notmatch $codeA.Replace('-', ''))
$bad = if ($codeA -ne 'AAAA-AAAA-AAAA') { 'AAAA-AAAA-AAAA' } else { 'BBBB-BBBB-BBBB' }
$r = Run $sk @('console','pair','127.0.0.1:47611',$bad); Result 'pair with a wrong code: refused (73)' ($r.code -eq 73 -and $r.out -match 'wrong pairing code')
$r = Run $sk @('console','pair','127.0.0.1:47611','12'); Result 'pair: a code that is not 12 characters is refused before connecting (73)' ($r.code -eq 73)
# pair OFFICE-PC1 through the capturing relay (connection 1 = pairing, connection 2 = a status call)
$job = Start-Job -ScriptBlock $relay -ArgumentList 47631, 47611, @('cap', 'cap'), "$lt\capture.bin"
$okR = WaitPort 47631 40
$r = Run $sk @('console','pair','127.0.0.1:47631',$codeA.ToLower())
Result 'pair with the right code (typed in small letters): paired, shared key stored' ($okR -and $r.code -eq 0 -and $r.out -match 'Paired with OFFICE-PC1') "relay $okR"
$s = StatusOf 'OFFICE-PC1'
Result 'status of OFFICE-PC1 over the encrypted channel: online' ($s.Count -ge 17 -and $s[4] -eq 'online' -and $s[16] -match 'Windows') "$($s -join ' | ')"
Wait-Job $job -Timeout 60 | Out-Null; Receive-Job $job -ErrorAction SilentlyContinue | Out-Null; Remove-Job $job -Force -ErrorAction SilentlyContinue
$capT = if (Test-Path "$lt\capture.bin") { [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$lt\capture.bin")) } else { '' }
Log "  captured $($capT.Length) bytes"
Result 'on the wire: pairing handshake seen, the code itself never sent' ($capT.Length -gt 300 -and $capT -match 'SKLAN2 PAIR' -and $capT -match 'SKLAN2 PPROOF' -and $capT -notmatch $codeA.Replace('-', '') -and $capT -notmatch [regex]::Escape($codeA))
Result 'on the wire: commands and answers encrypted (no "status", PC name, snapshot data or Windows name in clear)' ($capT -match 'SKLAN2 HELLO' -and $capT -match 'SKLAN2 CHAL' -and $capT -notmatch 'status' -and
    $capT -notmatch 'OFFICE-PC1' -and $capT -notmatch 'snapshots' -and $capT -notmatch 'Windows')
$r = Run $sk @('console','pair','127.0.0.1:47611',$codeA); Result 'the code works only once (74 afterwards)' ($r.code -eq 74)
$r = AsB { Run $sk @('agent','pair','--tsv') }; $codeB = (($r.out -split "`n")[0] -split "`t")[0]
$r = Run $sk @('console','pair','127.0.0.1:47621',$codeB); Result 'pair a second PC by its address (sec fix 13: names only after pairing)' ($r.code -eq 0 -and $r.out -match 'Paired with OFFICE-PC2')
$r = Run $sk @('console','scan','--ports',$ports,'--tsv'); Result 'scan: both PCs now paired; addresses updated' ($r.out -match "OFFICE-PC1`t[0-9.]+`t47611`tpaired" -and $r.out -match "OFFICE-PC2`t[0-9.]+`t47621`tpaired")
$craw = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes("$pd\console.dat"))
Result 'console.dat is DPAPI-encrypted (no names, addresses or keys in clear)' ($craw -notmatch 'OFFICE' -and $craw -notmatch '127\.0\.0\.1' -and $craw -notmatch '4f46464943452d504331')
$r = AsB { Run $sk @('agent','status','--tsv') }; Result 'agent status on OFFICE-PC2: 1 paired console, no code left' ($r.out -match "`t1`t" -and $r.out -match "`tnocode`t")

# ---- status of every PC
$r = Run $sk @('console','list','--tsv'); Result 'console list: 2 paired PCs' (@($r.out -split "`n" | Where-Object { $_ -match "^\d+`t" }).Count -eq 2)
$r = Run $sk @('console','status','--tsv'); $st = @($r.out -split "`n" | Where-Object { $_ -match "^\d+`t" })
$s1 = $st | Where-Object { $_ -match "`tOFFICE-PC1`t" } | ForEach-Object { ,($_ -split "`t") } | Select-Object -First 1
Result 'console status: both PCs online with snapshots, last snapshot, shield, disk health, alerts, job, version' ($r.code -eq 0 -and $st.Count -eq 2 -and @($st | Where-Object { $_ -match "`tonline`t" }).Count -eq 2 -and
    [int]$s1[5] -ge 1 -and $s1[6] -match '^\d{4}-\d\d-\d\d ' -and $s1[7] -match '^(on|off)$' -and $s1[10] -match '^(OK|WARNING|FAILING|UNKNOWN)$' -and $s1[14] -eq 'idle' -and $s1[15] -ne '') "$($s1 -join ' | ')"
$r = Run $sk @('console','status','OFFICE-PC2'); Result 'console status (plain text) for one PC' ($r.code -eq 0 -and $r.out -match 'ONLINE' -and $r.out -match 'Disk health' -and $r.out -match 'Shield')
$r = Run $skx86 @('console','status','--tsv'); Result '32-bit engine as console: same status' ($r.code -eq 0 -and @($r.out -split "`n" | Where-Object { $_ -match "`tonline`t" }).Count -eq 2)

# ---- GUI (the screen loads both PCs from the real engine)
$env:SK_SELFTEST_CONSOLE = '2'
foreach ($gx in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui06-console-$gx.txt"
    $p = Start-Process (Join-Path $bin $gx) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    ($t2 -split "`r?`n") | Where-Object { $_ -match '0\.6 F6|FAIL' } | ForEach-Object { Log "    $_" }
    Result "GUI $gx : Office PCs button + console screen EN + AR (find, add by code, snapshot, snapshots, restore, alerts/health, report, remove, allow)" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.6 F6 GUI: Office PCs button')).Count -eq 2 -and ([regex]::Matches($t2, 'PASS\s+0\.6 F6 GUI: PC rows')).Count -eq 2)
    Result "GUI $gx : console rows text, command lines (password only by environment), plain words EN + AR" ($t2 -match 'PASS\s+0\.6 F6 GUI: console rows text' -and $t2 -match 'PASS\s+0\.6 F6 GUI: console command lines' -and $t2 -match 'PASS\s+0\.6 F6 GUI: plain words')
    Result "GUI $gx : console screen loads the 2 online PCs through the real engine" ($t2 -match 'PASS\s+0\.6 F6 GUI: console screen loads 2 online')
}
Remove-Item Env:SK_SELFTEST_CONSOLE -ErrorAction SilentlyContinue

# ---- snapshot now (remote, background) + view snapshots
$r = Run $sk @('console','snapshots','OFFICE-PC2','--tsv'); $n0 = @($r.out -split "`n" | Where-Object { $_ -match "^\d+`t" }).Count
"lan console test" | Set-Content 'T:\lanconsole.txt'
$r = Run $sk @('console','snapshot','OFFICE-PC2','T:','--store',"${lS}:"); $okS = $r.code -eq 0 -and $r.out -match 'started'
$j = WaitJob 'OFFICE-PC2' 240
$r = Run $sk @('console','snapshots','OFFICE-PC2','--tsv'); $sn = @($r.out -split "`n" | Where-Object { $_ -match "^\d+`t" })
$mine = @($sn | Where-Object { $_ -match "`tT:`t" -and $_ -match "`tOffice console`t" }) | Select-Object -Last 1
Result 'snapshot now on OFFICE-PC2: started in the background, finished, listed' ($okS -and $j -match '^done: snapshot T:' -and $sn.Count -eq $n0 + 1 -and $mine) "job: $j"
$r = Run $sk @('console','snapshots','OFFICE-PC2'); Result 'view snapshots (plain text)' ($r.code -eq 0 -and $r.out -match 'Snapshots on OFFICE-PC2' -and $r.out -match 'Office console')
$num = if ($mine -match '^(\d+)\t') { $Matches[1] } else { '0' }

# ---- remote restore: needs that PC's restore password
$r = Run $sk @('console','restore','OFFICE-PC1',$num,'--yes','--password','whatever1'); Result 'remote restore refused while that PC has no restore password (75)' ($r.code -eq 75 -and $r.out -match 'No restore password')
$r = Run $sk @('console','restore','OFFICE-PC1',$num); Result 'remote restore without a password: refused (20)' ($r.code -eq 20)
$r = Run $sk @('password','set','--new','LanRestore-2468'); $okPw = $r.code -eq 0
$r = Run $sk @('console','restore','OFFICE-PC1',$num,'--yes','--password','Wrong-0000'); Result 'remote restore with a wrong restore password: refused (20)' ($okPw -and $r.code -eq 20 -and $r.out -match 'Wrong restore password')
"changed after the snapshot" | Set-Content 'T:\lanconsole.txt'; "new file" | Set-Content 'T:\lan-new.txt'
$env:SK_PASSWORD = 'LanRestore-2468'; $r = Run $sk @('console','restore','OFFICE-PC1',$num,'--yes'); Remove-Item Env:SK_PASSWORD
$okR = $r.code -eq 0 -and $r.out -match 'Restore started on OFFICE-PC1'
$j = WaitJob 'OFFICE-PC1' 300
$txt = if (Test-Path 'T:\lanconsole.txt') { (Get-Content 'T:\lanconsole.txt' -Raw).Trim() } else { '' }
Result 'remote restore of T: (password by environment): T: is back to the snapshot' ($okR -and $j -match '^done: restore #' -and $txt -eq 'lan console test' -and -not (Test-Path 'T:\lan-new.txt')) "job: $j, file: $txt"
Run $sk @('password','clear','--password','LanRestore-2468') | Out-Null

# ---- alerts, health, report
Run $sk @('telegram','alert','LAN console test alert 4711') | Out-Null
$r = Run $sk @('console','alerts','OFFICE-PC1','5'); Result 'alerts of a PC (newest lines of its alert log)' ($r.code -eq 0 -and $r.out -match 'LAN console test alert 4711')
$s = StatusOf 'OFFICE-PC1'; Result 'status shows the alert count + last alert' ($s.Count -ge 13 -and [int]$s[11] -ge 1 -and $s[12] -match '4711')
$r = Run $sk @('console','health','OFFICE-PC2'); Result 'disk health of a PC' ($r.code -eq 0 -and $r.out -match 'Disk')
$rep = "$lt\pc1-report.pdf"
$r = Run $sk @('console','report','OFFICE-PC1',$rep,'--lang','ar')
$head = if (Test-Path $rep) { [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($rep), 0, 5) } else { '' }
Result 'health report PDF of a PC fetched over the encrypted channel (Arabic)' ($r.code -eq 0 -and $head -eq '%PDF-' -and (Get-Item $rep).Length -gt 2000) "$((Get-Item $rep -ErrorAction SilentlyContinue).Length) bytes"

# ---- a changed byte on the wire is refused (relay flips one byte of the request, then of the answer)
$job = Start-Job -ScriptBlock $relay -ArgumentList 47641, 47621, @('req', 'ans'), "$lt\capture2.bin"
$okR = WaitPort 47641 40
$env:SK_LAN_VIA = '127.0.0.1:47641'
$r1 = Run $sk @('console','snapshot','OFFICE-PC2','T:','--store',"${lS}:")
$r2 = Run $sk @('console','status','OFFICE-PC2')
Remove-Item Env:SK_LAN_VIA
Wait-Job $job -Timeout 60 | Out-Null; Remove-Job $job -Force -ErrorAction SilentlyContinue
$s = StatusOf 'OFFICE-PC2'; $n2 = @((Run $sk @('console','snapshots','OFFICE-PC2','--tsv')).out -split "`n" | Where-Object { $_ -match "^\d+`t" }).Count
Result 'changed request: the agent refuses it, nothing starts (72)' ($okR -and $r1.code -eq 72 -and $r1.out -match 'pairing key' -and $s[14] -match '^done: snapshot' -and $n2 -eq $sn.Count) "job: $($s[14]), snapshots $n2"
Result 'changed answer: the console refuses it (72)' ($r2.code -eq 72 -and $r2.out -match 'refused')

# ---- idle CPU
$c1 = (Get-Process -Id $pA.Id).TotalProcessorTime.TotalMilliseconds; Start-Sleep 10; $c2 = (Get-Process -Id $pA.Id).TotalProcessorTime.TotalMilliseconds
Result 'agent idle: under 0.3 s CPU in 10 s' (($c2 - $c1) -lt 300) "$([math]::Round($c2 - $c1)) ms"

# ---- unpair from both sides
$r = Run $sk @('console','remove','OFFICE-PC2'); $rb = AsB { Run $sk @('agent','status','--tsv') }
Result 'console remove: PC gone here and that PC forgot the console' ($r.code -eq 0 -and $r.out -match 'forgot' -and $rb.out -match "`t0`t" -and @((Run $sk @('console','list','--tsv')).out -split "`n" | Where-Object { $_ -match "^\d+`t" }).Count -eq 1)
$r = Run $sk @('agent','unpair','all'); $r2 = Run $sk @('console','status','OFFICE-PC1')
Result 'agent unpair on the PC: the console is refused afterwards (70, pair again)' ($r.code -eq 0 -and $r2.code -eq 70 -and $r2.out -match 'pair it again')

# ---- audit on the PCs
$a = Run $sk @('audit','0','--tsv')
Result 'audit: pairing, wrong code, wrong restore password, remote restore, refused changed command' ($a.out -match "`tconsole`tok`tpaired with office console" -and $a.out -match "`tconsole`tfail\(73\)`t" -and $a.out -match "`tconsole`tfail\(20\)`t" -and
    $a.out -match "`tconsole`tok`trestore #$num" -and $a.out -match "`tconsole`tfail\(75\)`t")
Result 'audit never holds the pairing code or the restore password' ($a.out -notmatch $codeA.Replace('-', '') -and $a.out -notmatch 'LanRestore' -and $a.out -notmatch 'Wrong-0000')

# ---- stop the test agents; agent on / off (boot task + firewall, Private + Domain only)
foreach ($p in $pA, $pB) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
Start-Sleep 2
$r = Run $sk @('agent','on')
$q = Run 'schtasks.exe' @('/query','/tn','SnapKit LAN Agent','/xml')
$fw = Run 'netsh.exe' @('advfirewall','firewall','show','rule','name=SnapKit LAN Agent','verbose')
Result 'agent on: boot task (SYSTEM, agent run)' ($r.code -eq 0 -and $q.code -eq 0 -and $q.out -match 'agent run' -and $q.out -match 'BootTrigger' -and $q.out -match 'S-1-5-18')
Result 'agent on: firewall rules TCP 47611 + UDP 47610, Private + Domain only (never Public), local subnet' ($fw.out -match '47611' -and $fw.out -match '47610' -and $fw.out -match 'Domain,Private' -and $fw.out -notmatch 'Public' -and $fw.out -match 'LocalSubnet')
$okL = WaitPort 47611 30
$r = Run $sk @('console','scan','--tsv'); $me = $env:COMPUTERNAME
Result 'agent started by the task (SYSTEM) answers discovery on the default port' ($okL -and $r.out -match "`t47611`t(new|paired)`t")   # paired: the console test above paired this PC's default agent identity (same state folder) "$okL"
$r = Run $sk @('agent','off'); Start-Sleep 2
$q = Run 'schtasks.exe' @('/query','/tn','SnapKit LAN Agent'); $fw = Run 'netsh.exe' @('advfirewall','firewall','show','rule','name=SnapKit LAN Agent')
Result 'agent off: task stopped + removed, firewall rules removed, port closed' ($r.code -eq 0 -and $q.code -ne 0 -and $fw.out -notmatch '47611' -and -not (Listening 47611))

# ---- clean up
foreach ($f in 'agent.dat', 'console.dat', 'console-job.log') { Remove-Item "$pd\$f" -Force -ErrorAction SilentlyContinue }
Remove-Item 'T:\lanconsole.txt', 'T:\lan-new.txt' -Force -ErrorAction SilentlyContinue
DiskPart @("select vdisk file=`"$vdir\lanstore.vhdx`"", "detach vdisk") | Out-Null
if ($taskWasOn) { Run $sk @('agent','on') | Out-Null }
