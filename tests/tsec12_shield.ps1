# sec fix 12 - ransomware shield picks the process to pause by FILES TOUCHED, not bytes written; programs signed by
# Microsoft (the Azure agent WaAppAgent.exe, Windows parts, PowerShell ...) only with strong file evidence; core Windows
# processes never. Dot-sourced by run-tests.ps1 (TSEC list). Needs the smoke disks T: (data) and S: (store).
#  A. decision rules (TEST build "shield decide": synthetic candidates, no system calls)
#  B. "shield check": signer / Microsoft / never-paused for real processes and files
#  C. live: a big writer (a lot of bytes into ONE file on T:) + a harmless "ransomware" simulator (300 files overwritten
#     with random bytes + renamed .locked) at the same time -> the simulator is paused (by pid), not the big writer,
#     never WaAppAgent.exe; the alarm names the files-touched count; the attack is stopped before it finished
Log "---- sec fix 12: ransomware shield - suspect by files touched"
$pd = Join-Path $env:ProgramData 'SnapKit'; $wl = "$pd\watch.log"

# ---- A. decision rules
function Decide($argsList) { $r = Run $sk (@('shield','decide') + $argsList); return (($r.out -split "`n") | Select-Object -Last 1) }
$d = Decide @('100','1','150','WaAppAgent.exe:2:1:900000','powershell.exe:140:1:300')
Result 'sec12 A1: most files touched wins over most bytes (Azure agent with 900000 writes, 2 files)' ($d -match '^powershell\.exe\t140 files touched') "$d"
$d = Decide @('100','1','40','WaAppAgent.exe:12:1:5','evil.exe:3:0:9')
Result 'sec12 A2: Microsoft-signed agent with weak evidence (12 files) is not paused' ($d -match '^none\t.*signed by Microsoft') "$d"
$d = Decide @('100','1','100','evil.exe:6:0:1')
Result 'sec12 A3: unsigned program with 6 touched files is paused' ($d -match '^evil\.exe\t') "$d"
$d = Decide @('100','1','100','evil.exe:4:0:99999')
Result 'sec12 A4: fewer than 5 touched files -> nothing paused' ($d -match '^none\t.*only 4') "$d"
$d = Decide @('100','1','100','svchost.exe:30:1:0')
Result 'sec12 A5: Microsoft-signed with 30 of 100 matched files (less than half) -> not paused' ($d -match '^none\t') "$d"
$d = Decide @('100','1','50','svchost.exe:30:1:0')
Result 'sec12 A6: Microsoft-signed with strong evidence (30 files, more than half) -> paused' ($d -match '^svchost\.exe\t') "$d"
$d = Decide @('100','1','300','csrss.exe:300:1:0','lsass.exe:200:1:0','snapkit64.exe:250:0:0')
Result 'sec12 A7: core Windows processes and SnapKit are never paused' ($d -match '^none\t') "$d"
$d = Decide @('100','0','0','WaAppAgent.exe:0:1:90000','evil.exe:0:0:500')
Result 'sec12 A8: Windows 7 estimate (write operations): Microsoft-signed skipped, unsigned top writer paused' ($d -match '^evil\.exe\t.*write operations') "$d"
$d = Decide @('100','0','0','WaAppAgent.exe:0:1:90000')
Result 'sec12 A9: Windows 7 estimate never pauses a Microsoft-signed program' ($d -match '^none\t.*never paused') "$d"

# ---- B. shield check
$waa = Get-Process -Name 'WaAppAgent' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($waa) {
    $r = Run $sk @('shield','check',"$($waa.Id)")
    Result 'sec12 B1: WaAppAgent.exe (Azure agent on this runner) is recognised as signed by Microsoft' ($r.code -eq 0 -and $r.out -match 'microsoft=yes') ($r.out)
} else { Log "  (WaAppAgent.exe not running on this runner - B1 skipped)" }
$r = Run $sk @('shield','check',"$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe")
Result 'sec12 B2: powershell.exe (catalog-signed Windows file) -> Microsoft' ($r.code -eq 0 -and $r.out -match 'microsoft=yes') ($r.out)
$r = Run $sk @('shield','check',"$env:WINDIR\System32\notepad.exe")
Result 'sec12 B3: notepad.exe -> Microsoft' ($r.code -eq 0 -and $r.out -match 'microsoft=yes') ($r.out)
$r = Run $sk @('shield','check',$sk)
Result 'sec12 B4: the unsigned TEST engine -> not Microsoft, never paused (SnapKit)' ($r.code -eq 0 -and $r.out -match 'microsoft=no' -and $r.out -match 'never-paused=yes') ($r.out)
$r = Run $sk @('shield','check','csrss.exe')
Result 'sec12 B5: csrss.exe is on the never-pause list' ($r.out -match 'never-paused=yes') ($r.out)

# ---- C. live attack with a big writer next to it
Remove-Item 'T:\victim12','T:\big12' -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force 'T:\victim12','T:\big12' | Out-Null
for ($i = 0; $i -lt 300; $i++) { ("Quarterly report line $i " * 40) | Set-Content "T:\victim12\doc$i.txt" }
Run $sk @('shield','drives','T:') | Out-Null; Run $sk @('shield','threshold','100') | Out-Null; Run $sk @('shield','pause','on') | Out-Null
$wlStart = if (Test-Path $wl) { (Get-Item $wl).Length } else { 0 }
$sp = Start-Process $sk -ArgumentList @('shield','run','150') -PassThru -WindowStyle Hidden
Start-Sleep 8
# big writer: about 8 MB per loop into ONE file (overwrite in place), for up to 3 minutes
$bw = "$env:TEMP\sk-bigwriter12.ps1"
@'
$b = New-Object byte[] (8MB); [Random]::new(7).NextBytes($b); $t = [Diagnostics.Stopwatch]::StartNew()
while ($t.Elapsed.TotalSeconds -lt 180) { $f = [IO.File]::Open('T:\big12\big.bin', 'OpenOrCreate', 'Write'); $f.Write($b, 0, $b.Length); $f.Close() }
'@ | Set-Content $bw
$pb = Start-Process 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$bw) -PassThru -WindowStyle Hidden
Start-Sleep 6
$sim = "$env:TEMP\sk-ransim12.ps1"
@'
$rng = [Random]::new(1)
foreach ($f in Get-ChildItem 'T:\victim12' -File) { $b = New-Object byte[] 6000; $rng.NextBytes($b); [IO.File]::WriteAllBytes($f.FullName, $b); Rename-Item $f.FullName ($f.Name + '.locked'); Start-Sleep -Milliseconds 40 }
'done' | Set-Content "$env:TEMP\sk-ransim12.done"
'@ | Set-Content $sim
Remove-Item "$env:TEMP\sk-ransim12.done" -Force -ErrorAction SilentlyContinue
$t0 = Get-Date
$ps = Start-Process 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',$sim) -PassThru -WindowStyle Hidden
Log "  simulator pid $($ps.Id), big writer pid $($pb.Id)$(if ($waa) { ", WaAppAgent pid $($waa.Id)" })"
$alarm = $false; $log = ''
for ($i = 0; $i -lt 45 -and -not $alarm; $i++) {
    Start-Sleep 2
    if (Test-Path $wl) { $fs = [IO.File]::Open($wl, 'Open', 'Read', 'ReadWrite'); $fs.Seek($wlStart, 'Begin') | Out-Null; $log = [IO.StreamReader]::new($fs).ReadToEnd(); $fs.Close() }
    $alarm = $log -match 'RANSOMWARE SHIELD: \d+ files overwritten'
}
$secs = ((Get-Date) - $t0).TotalSeconds
($log -split "`r?`n") | Where-Object { $_ -match 'shield|SHIELD' } | ForEach-Object { Log "  watch.log: $_" }
$enc = @(Get-ChildItem 'T:\victim12' -Filter '*.locked').Count
Result 'sec12 C1: mass encryption detected' $alarm ("{0:N0}s" -f $secs)
Result 'sec12 C2: the shield watched which program opened the changed files' ($log -match 'watching which program opens them')
Result 'sec12 C3: the simulator (by pid) was paused, with its files-touched count' ($log -match ("Paused process powershell\.exe \(pid $($ps.Id), \d+ files touched\)")) "encrypted=$enc"
Result 'sec12 C4: the big writer (most bytes, one file) was NOT paused' ($alarm -and $log -notmatch "\(pid $($pb.Id)[,)]")
Result 'sec12 C5: WaAppAgent.exe was NOT paused' ($alarm -and $log -notmatch 'Paused process WaAppAgent')
Result 'sec12 C6: attack stopped before it finished (fewer than 300 files hit)' ($enc -lt 300 -and -not (Test-Path "$env:TEMP\sk-ransim12.done")) "encrypted=$enc"
$pb.Refresh(); Result 'sec12 C7: big writer still running (not frozen)' (-not $pb.HasExited -and $pb.Threads.Count -gt 0 -and (@($pb.Threads | Where-Object { $_.WaitReason -ne 'Suspended' }).Count -gt 0))
$r = Run $sk @('shield','resume',"$($ps.Id)"); Result 'sec12 C8: shield resume <pid> releases the simulator' ($r.code -eq 0)
Stop-Process -Id $ps.Id, $pb.Id -Force -ErrorAction SilentlyContinue
$sp.Refresh(); $cpu = if (-not $sp.HasExited) { $sp.TotalProcessorTime.TotalSeconds } else { -1 }
Result 'sec12 C9: shield CPU stays low with the file watch on (under 8 s)' ($cpu -ge 0 -and $cpu -lt 8) ("cpu={0:N2}s" -f $cpu)
Stop-Process -Id $sp.Id -Force -ErrorAction SilentlyContinue
Start-Sleep 2
$r = Run $sk @('shield','run','4') $null 60   # a clean start + stop removes a trace session the killed shield left behind
$ses = Run 'logman.exe' @('query','-ets')
Result 'sec12 C10: no SnapKit trace session left running after the shield stops' ($r.code -eq 0 -and $ses.code -eq 0 -and $ses.out -notmatch 'SnapKit Shield Files')
Run $sk @('shield','drives','auto') | Out-Null
Remove-Item 'T:\victim12','T:\big12',"$bw","$sim" -Recurse -Force -ErrorAction SilentlyContinue
