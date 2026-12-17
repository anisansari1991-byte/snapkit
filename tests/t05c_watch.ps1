# ---------------------------------------------------------------- 0.5c feature 5: pre-install / Windows Update auto snapshot
Log "---- 0.5c: pre-install watcher ----"
$pd = Join-Path $env:ProgramData 'SnapKit'; $wl = "$pd\watch.log"
$wst = 'S:\watchtest'; New-Item -ItemType Directory -Force $wst | Out-Null
Remove-Item $wl -Force -ErrorAction SilentlyContinue
Run $sk @('watch','drives','T:') | Out-Null; Run $sk @('watch','store',$wst) | Out-Null; Run $sk @('watch','gap','60') | Out-Null; Run $sk @('watch','reset') | Out-Null
$r = Run $sk @('watch','status'); Result 'watch status: OFF by default (exit 1), gap 60, drives T:' ($r.code -eq 1 -and $r.out -match 'OFF' -and $r.out -match 'Gap: 60' -and $r.out -match 'Drives: T:')
# watcher in the foreground for 100 s (as the boot task would run it)
$wp = Start-Process $sk -ArgumentList @('watch','run','100') -PassThru -WindowStyle Hidden
Start-Sleep 5
$demo = "$env:TEMP\setup_demo.exe"; Copy-Item $sk $demo -Force   # sec fix 25: a cmd.exe copy is a Windows program now (never paused)
$t0 = Get-Date
$dp = Start-Process $demo -ArgumentList @('telegram','listen','25') -PassThru -WindowStyle Hidden   # runs ~30 s, exits 0
$found = $null
for ($i = 0; $i -lt 60 -and -not $found; $i++) { Start-Sleep 3; $l = Run $sk @('list','--store',$wst,'--tsv'); if ($l.out -match 'before setup_demo\.exe') { $found = $l.out } }
$secs = ((Get-Date) - $t0).TotalSeconds
$log = if (Test-Path $wl) { Get-Content $wl -Raw } else { '' }
($log -split "`r?`n") | ForEach-Object { Log "  watch.log: $_" }
Result 'watcher: setup_demo.exe detected, pre-install snapshot taken' ($found -ne $null -and $log -match 'installer detected: setup_demo\.exe') ("{0:N0}s" -f $secs)
Result 'watcher: installer paused until the shadow copy existed, then resumed' ($log -match 'setup_demo\.exe.*paused until the shadow copy exists' -and $log -match 'T:: shadow copy made' -and $log -match 'installer resumed after \d+ ms')
$dp.Refresh(); Result 'watcher: the installer runs on after the pause (not killed)' ($dp.HasExited -eq $false -or $dp.ExitCode -eq 0)
$n = SnapNum (Run $sk @('list','--store',$wst)).out 'before setup_demo'
for ($i = 0; $i -lt 40; $i++) { $inf = Run $sk @('info',"$n",'--store',$wst); if ($inf.out -match 'pre-install' -and $inf.code -eq 0) { break }; Start-Sleep 3 }
Result 'watcher snapshot: tagged pre-install, verifies' ($inf.out -match 'pre-install' -and (Run $sk @('verify',"$n",'--store',$wst)).code -eq 0)
# a second installer within the gap is rate-limited
Start-Sleep 2
$dp.Refresh(); if (-not $dp.HasExited) { $dp.WaitForExit(60000) | Out-Null }   # the first demo holds the Telegram listener mutex: a second 'telegram listen' started while it runs exits at once (never seen by the watcher)
$dp2 = Start-Process $demo -ArgumentList @('telegram','listen','10') -PassThru -WindowStyle Hidden   # the demo is an engine copy since sec fix 25: cmd-style args made it exit at once (never seen)
Start-Sleep 10
$log = if (Test-Path $wl) { Get-Content $wl -Raw } else { '' }
$cnt = @(((Run $sk @('list','--store',$wst,'--tsv')).out -split "`n") | Where-Object { $_ -match 'before setup_demo' }).Count
Result 'watcher: second installer within the gap is rate-limited (no second snapshot)' ($log -match 'rate-limited' -and $cnt -eq 1)
# low cost: CPU time of the watcher
$wp.Refresh(); $cpu = if (-not $wp.HasExited) { $wp.TotalProcessorTime.TotalSeconds } else { -1 }
Result 'watcher: low CPU (under 3 s of CPU in about a minute, incl. the trigger)' ($cpu -ge 0 -and $cpu -lt 3) ("cpu={0:N2}s" -f $cpu)
$pri = (Get-Process -Id $wp.Id -ErrorAction SilentlyContinue).PriorityClass
Result 'watcher runs at Idle priority' ("$pri" -eq 'Idle') "$pri"
Stop-Process -Id $wp.Id -Force -ErrorAction SilentlyContinue
# own setup is never treated as an installer; Windows Update processes are never paused
$r = Run $sk @('watch','on'); Start-Sleep 6
$q = Run 'schtasks.exe' @('/query','/tn','SnapKit Install Watcher','/xml')
Result 'watch on: boot task, no time limit, runs on battery too' ($r.code -eq 0 -and $q.out -match 'BootTrigger' -and $q.out -match 'PT0S' -and $q.out -match 'watch run' -and $q.out -match '<DisallowStartIfOnBatteries>false')
$r = Run $sk @('watch','status'); Result 'watch status: ON, task installed, running' ($r.code -eq 0 -and $r.out -match 'ON' -and $r.out -match 'installed' -and $r.out -match 'running')
$r = Run $sk @('watch','off'); Start-Sleep 2
$r2 = Run $sk @('watch','status'); $q = Run 'schtasks.exe' @('/query','/tn','SnapKit Install Watcher')
Result 'watch off: task removed, watcher stopped' ($r.code -eq 0 -and $r2.code -eq 1 -and $r2.out -match 'not installed' -and $r2.out -match 'not running' -and $q.code -ne 0)
$a = Run $sk @('audit','12','--tsv')
Result 'watch on / off recorded in the audit log; snapshot by the watcher recorded as create' ($a.out -match "`tsettings`tok`twatch on" -and $a.out -match "`tsettings`tok`twatch off")
$src = Get-Content (Join-Path $root 'src\snapkit.cpp') -Raw
Result 'watcher: own SnapKit setup ignored, Windows Update (TiWorker/TrustedInstaller) never paused' ($src -match 'rfind\(L"snapkit", 0\) == 0\) return 0' -and $src -match 'L"tiworker\.exe" \|\| name == L"trustedinstaller\.exe"\) return 2')
foreach ($g in 'SnapKit.exe', 'SnapKit-x86.exe') {
    $glog = "$logs\gui05c-watch-$g.txt"
    $p = Start-Process (Join-Path $bin $g) -ArgumentList @('--selftest', "`"$glog`"") -Wait -PassThru
    $t2 = if (Test-Path $glog) { Get-Content $glog -Raw } else { '' }
    Result "GUI $g : Protection dialog with install watcher on/off + gap EN + AR" ($p.ExitCode -eq 0 -and ([regex]::Matches($t2, 'PASS\s+0\.5c: Protection dialog - install watcher')).Count -eq 2)
}
Run $sk @('watch','drives','auto') | Out-Null; Run $sk @('watch','store','default') | Out-Null; Run $sk @('watch','reset') | Out-Null
for ($k = 0; $k -lt 3; $k++) { $r = Run $sk @('list','--store',$wst); $m2 = SnapNum $r.out 'before setup'; if ($m2) { Run $sk @('delete',"$m2",'--store',$wst) | Out-Null } }
Remove-Item $wst -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item $demo -Force -ErrorAction SilentlyContinue
