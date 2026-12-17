# sec fix 25 (audit L6) - install watcher:
#  - a part of Windows (in the Windows system folders, or signed "Microsoft Windows") gets its pre-install snapshot but is
#    never paused; another installer is paused until the shadow copy exists, at most 3 minutes in all;
#  - a pause left behind by a watcher that was stopped / crashed is undone at the next start (only the same process:
#    pid + start time checked).
# Dot-sourced by run-tests.ps1 (TSEC list). Needs the smoke disks T: + S:.
Log "---- sec fix 25: install watcher never pauses Windows programs, never leaves a program paused"
$pd25 = Join-Path $env:ProgramData 'SnapKit'; $wl25 = "$pd25\watch.log"; $st25 = 'S:\sk25w'; $d25 = 'C:\sk25'
foreach ($d in $st25, $d25) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null }
Run $sk @('watch', 'drives', 'T:') | Out-Null; Run $sk @('watch', 'store', $st25) | Out-Null; Run $sk @('watch', 'gap', '0') | Out-Null; Run $sk @('watch', 'reset') | Out-Null
Remove-Item $wl25 -Force -ErrorAction SilentlyContinue
Copy-Item "$env:WINDIR\System32\cmd.exe" "$d25\setup_win.exe" -Force
Copy-Item $sk "$d25\setup_app.exe" -Force
$wp25 = Start-Process $sk -ArgumentList @('watch', 'run', '90') -PassThru -WindowStyle Hidden
Start-Sleep 5
function WLog25 { if (Test-Path $wl25) { Get-Content $wl25 -Raw } else { '' } }
$p1 = Start-Process "$d25\setup_win.exe" -ArgumentList @('/c', 'ping -n 8 127.0.0.1 >nul') -PassThru -WindowStyle Hidden
for ($i = 0; $i -lt 40 -and (WLog25) -notmatch 'setup_win\.exe[^\r\n]*not paused'; $i++) { Start-Sleep 1 }
for ($i = 0; $i -lt 30 -and (WLog25) -notmatch 'T:: (shadow copy made|snapshot process ended)'; $i++) { Start-Sleep 1 }
$p2 = Start-Process "$d25\setup_app.exe" -ArgumentList @('telegram', 'listen', '20') -PassThru -WindowStyle Hidden
for ($i = 0; $i -lt 60 -and (WLog25) -notmatch 'setup_app\.exe[\s\S]*installer resumed after'; $i++) { Start-Sleep 1 }
$log25 = WLog25; ($log25 -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Log "  watch.log: $_" }
Result 'sec25 A1: a Windows program (signed Microsoft Windows) named like an installer: snapshot taken, NOT paused' ($log25 -match 'installer detected: setup_win\.exe \(pid \d+\) - a Windows program \(signed by Microsoft Windows[^)]*\), not paused')
Result 'sec25 A2: another installer is still paused until the shadow copy exists, then resumed' ($log25 -match 'setup_app\.exe \(pid \d+\) - paused until the shadow copy exists' -and $log25 -match 'installer resumed after \d+ ms' -and -not (Test-Path "$pd25\watch-paused.txt"))
Stop-Process -Id $wp25.Id -Force -ErrorAction SilentlyContinue; Start-Sleep 2
foreach ($p in $p1, $p2) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }

# B. a program left paused (as if the watcher was killed in the middle) is resumed at the next watcher start
Add-Type -Namespace Sk25 -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h); [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);'
function Suspended25($id) { $pp = Get-Process -Id $id -ErrorAction SilentlyContinue; if (-not $pp) { return $false }; $th = @($pp.Threads); return ($th.Count -gt 0 -and @($th | Where-Object { $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' }).Count -eq $th.Count) }
$v1 = Start-Process "$env:WINDIR\System32\ping.exe" -ArgumentList @('-n', '60', '127.0.0.1') -PassThru -WindowStyle Hidden
$v2 = Start-Process "$env:WINDIR\System32\ping.exe" -ArgumentList @('-n', '60', '127.0.0.1') -PassThru -WindowStyle Hidden
Start-Sleep 1; [void][Sk25.Nt]::NtSuspendProcess($v1.Handle); [void][Sk25.Nt]::NtSuspendProcess($v2.Handle); Start-Sleep 1
$susB = (Suspended25 $v1.Id) -and (Suspended25 $v2.Id)
# wrong start time for the same pid (= a new process that got an old pid): must NOT be resumed
"$($v2.Id) 12345`r`n" | Set-Content "$pd25\watch-paused.txt" -Encoding ascii -NoNewline
Run $sk @('watch', 'run', '3') | Out-Null
$b2 = Suspended25 $v2.Id
"$($v1.Id) $($v1.StartTime.ToFileTimeUtc())`r`n" | Set-Content "$pd25\watch-paused.txt" -Encoding ascii -NoNewline
$rb = Run $sk @('watch', 'run', '3')
Start-Sleep 1; $b1 = Suspended25 $v1.Id
Result 'sec25 B1: a program left paused is resumed at the next watcher start (pid + start time match), the record removed' ($susB -and -not $b1 -and $rb.out -match "installer pid $($v1.Id) resumed" -and -not (Test-Path "$pd25\watch-paused.txt")) "suspended before: $susB, after: $b1"
Result 'sec25 B2: a record whose start time does not match (pid reused) is ignored - that process is not touched' ($b2) "still suspended: $b2"
foreach ($v in $v1, $v2) { [void][Sk25.Nt]::NtResumeProcess($v.Handle); Stop-Process -Id $v.Id -Force -ErrorAction SilentlyContinue }
Run $sk @('watch', 'gap', '60') | Out-Null; Run $sk @('watch', 'drives', 'auto') | Out-Null; Run $sk @('watch', 'store', 'default') | Out-Null
Remove-Item $st25, $d25 -Recurse -Force -ErrorAction SilentlyContinue
