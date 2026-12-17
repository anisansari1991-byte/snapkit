# sec fix 28 - MSI installs paused again:
#  - sec fix 25 never paused a part of Windows, but msiexec.exe lives in System32, so an MSI install was no longer held
#    until its pre-install shadow copy existed. Now the real %windir%\System32 (or SysWOW64) msiexec.exe / wusa.exe started
#    by a user or a tool IS paused (at most 3 minutes, a pause left by a stopped watcher undone at the next start);
#  - every other Windows program stays snapshot-only, never paused (here: a cmd.exe copy NAMED msiexec.exe outside System32).
# msiexec.exe /? shows its help box and waits for OK, so it lives long enough for the 2-second watcher.
# Dot-sourced by run-tests.ps1 (TSEC list). Needs the smoke disks T: + S:.
Log "---- sec fix 28: MSI installs (msiexec.exe from System32) paused again, other Windows programs still never paused"
$pd28 = Join-Path $env:ProgramData 'SnapKit'; $wl28 = "$pd28\watch.log"; $st28 = 'S:\sk28w'; $d28 = 'C:\sk28'
$msi28 = Join-Path $env:WINDIR 'System32\msiexec.exe'
foreach ($d in $st28, $d28) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null }
Run $sk @('watch', 'drives', 'T:') | Out-Null; Run $sk @('watch', 'store', $st28) | Out-Null; Run $sk @('watch', 'gap', '0') | Out-Null; Run $sk @('watch', 'reset') | Out-Null
Remove-Item $wl28, "$pd28\watch-paused.txt" -Force -ErrorAction SilentlyContinue
Copy-Item "$env:WINDIR\System32\cmd.exe" "$d28\msiexec.exe" -Force
Add-Type -Namespace Sk28 -Name Nt -MemberDefinition '[DllImport("ntdll.dll")] public static extern int NtSuspendProcess(IntPtr h); [DllImport("ntdll.dll")] public static extern int NtResumeProcess(IntPtr h);'
function Suspended28($id) { $pp = Get-Process -Id $id -ErrorAction SilentlyContinue; if (-not $pp) { return $false }; $th = @($pp.Threads); return ($th.Count -gt 0 -and @($th | Where-Object { $_.ThreadState -eq 'Wait' -and $_.WaitReason -eq 'Suspended' }).Count -eq $th.Count) }
function WLog28 { if (Test-Path $wl28) { Get-Content $wl28 -Raw } else { '' } }
$wp28 = Start-Process $sk -ArgumentList @('watch', 'run', '120') -PassThru -WindowStyle Hidden
Start-Sleep 5
# A2 first: a core Windows program named msiexec.exe (cmd.exe copy, not the System32 one) -> snapshot, NOT paused
$f28 = Start-Process "$d28\msiexec.exe" -ArgumentList @('/c', 'ping -n 8 127.0.0.1 >nul') -PassThru -WindowStyle Hidden
for ($i = 0; $i -lt 40 -and (WLog28) -notmatch "msiexec\.exe \(pid $($f28.Id)\)[^\r\n]*not paused"; $i++) { Start-Sleep 1 }
for ($i = 0; $i -lt 30 -and (WLog28) -notmatch 'T:: (shadow copy made|snapshot process ended)'; $i++) { Start-Sleep 1 }
# A1: the real Windows Installer front end -> paused until the shadow copy exists, then resumed
$m28 = Start-Process $msi28 -ArgumentList @('/?') -PassThru
$sawSus = $false
for ($i = 0; $i -lt 150 -and (WLog28) -notmatch "msiexec\.exe \(pid $($m28.Id)\)[\s\S]*installer resumed after"; $i++) { if (Suspended28 $m28.Id) { $sawSus = $true }; Start-Sleep -Milliseconds 400 }
Start-Sleep 1
$alive28 = -not $m28.HasExited; $susAfter = Suspended28 $m28.Id
$log28 = WLog28; ($log28 -split "`r?`n") | Where-Object { $_ } | ForEach-Object { Log "  watch.log: $_" }
Result 'sec28 A1: msiexec.exe from System32 (MSI install) is paused until the shadow copy exists, then resumed, no record left' ($log28 -match "installer detected: msiexec\.exe \(pid $($m28.Id)\) - Windows Installer \(MSI install\), paused until the shadow copy exists" -and $log28 -match "msiexec\.exe \(pid $($m28.Id)\)[^\r\n]*\r?\n[\s\S]*installer resumed after \d+ ms" -and $alive28 -and -not $susAfter -and -not (Test-Path "$pd28\watch-paused.txt")) "seen suspended while waiting: $sawSus, alive after: $alive28, suspended after: $susAfter"
Result 'sec28 A2: a core Windows program (cmd.exe copy named msiexec.exe, not in System32) is still NOT paused' ($log28 -match "installer detected: msiexec\.exe \(pid $($f28.Id)\) - a Windows program \(signed by Microsoft Windows[^)]*\), not paused" -and $log28 -notmatch "msiexec\.exe \(pid $($f28.Id)\)[^\r\n]*paused until")
Stop-Process -Id $wp28.Id -Force -ErrorAction SilentlyContinue; Start-Sleep 2
foreach ($p in $f28, $m28) { if ($p -and -not $p.HasExited) { [void][Sk28.Nt]::NtResumeProcess($p.Handle); Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }

# B. an msiexec.exe left paused (as if the watcher was killed in the middle) is resumed at the next watcher start
$m2 = Start-Process $msi28 -ArgumentList @('/?') -PassThru
Start-Sleep 2; [void][Sk28.Nt]::NtSuspendProcess($m2.Handle); Start-Sleep 1
$susB = Suspended28 $m2.Id
"$($m2.Id) $($m2.StartTime.ToFileTimeUtc())`r`n" | Set-Content "$pd28\watch-paused.txt" -Encoding ascii -NoNewline
$rb28 = Run $sk @('watch', 'run', '3')
Start-Sleep 1; $b28 = Suspended28 $m2.Id
Result 'sec28 B1: an msiexec.exe left paused by a stopped watcher is resumed at the next watcher start, the record removed' ($susB -and -not $b28 -and -not $m2.HasExited -and $rb28.out -match "installer pid $($m2.Id) resumed" -and -not (Test-Path "$pd28\watch-paused.txt")) "suspended before: $susB, after: $b28"
if (-not $m2.HasExited) { [void][Sk28.Nt]::NtResumeProcess($m2.Handle); Stop-Process -Id $m2.Id -Force -ErrorAction SilentlyContinue }
Run $sk @('watch', 'gap', '60') | Out-Null; Run $sk @('watch', 'drives', 'auto') | Out-Null; Run $sk @('watch', 'store', 'default') | Out-Null
Remove-Item $st28, $d28 -Recurse -Force -ErrorAction SilentlyContinue
