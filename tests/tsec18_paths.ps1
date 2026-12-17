# sec fix 18 (audit M7) - SYSTEM tasks and DLL / program loading never trust a folder a normal user can change:
#  - a task is created only for the installed engine (Program Files\SnapKit) or an engine whose folder + file are
#    admin-only; from a user-writable folder it is refused (exit 9, plain message, audit line, no task);
#  - vssapi.dll / shell32.dll / wintrust.dll / iphlpapi.dll only from System32 (a planted vssapi.dll is ignored);
#  - winget only from the user's %LOCALAPPDATA%\Microsoft\WindowsApps, never PATH / the current folder.
# Dot-sourced by run-tests.ps1 (TSEC list). Needs the smoke disks T: + S:.
Log "---- sec fix 18: tasks only from admin-only folders, DLLs from System32, winget path"
$open18 = 'C:\sk18-open'; $lock18 = 'C:\sk18-locked'
foreach ($d in $open18, $lock18) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d | Out-Null }
icacls $open18 /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null                        # Users: modify (like Downloads / a USB stick)
icacls $lock18 /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
foreach ($d in $open18, $lock18) { Copy-Item $sk "$d\snapkit64.exe" -Force }
icacls "$lock18\snapkit64.exe" /reset | Out-Null
icacls $lock18 /setowner '*S-1-5-32-544' /T /C | Out-Null                          # owner Administrators (like Program Files)
schtasks.exe /delete /f /tn 'SnapKit Health Check' 2>$null | Out-Null
function TaskCmd18 { $q = Run 'schtasks.exe' @('/query', '/tn', 'SnapKit Health Check', '/xml'); if ($q.code -eq 0 -and $q.out -match '<Command>([^<]+)</Command>') { return $Matches[1] }; return $null }

# ---- A. tasks
$r = Run "$open18\snapkit64.exe" @('schedule', 'health', 'daily', '03:30')
$cmdA = TaskCmd18
Result 'sec18 A1: engine in a user-writable folder: SYSTEM task refused (9) with a plain message, no task' ($r.code -eq 9 -and $r.out -match 'Program Files' -and $r.out -match 'Users' -and -not $cmdA) ($r.out)
$a = Run $sk @('audit', '20', '--tsv')
Result 'sec18 A2: the refusal is in the audit log' ($a.out -match "`ttask`tfail\(9\)`t")
$r = Run "$lock18\snapkit64.exe" @('schedule', 'health', 'daily', '03:30')
$cmdB = TaskCmd18
Result 'sec18 A3: engine in an admin-only folder: task created, pointing at that engine' ($r.code -eq 0 -and $cmdB -eq "$lock18\snapkit64.exe") "task command: $cmdB"
Run "$lock18\snapkit64.exe" @('schedule', 'remove', 'health') | Out-Null
$pf = "$env:ProgramFiles\SnapKit\snapkit64.exe"
if (Test-Path $pf) { $r = Run "$open18\snapkit64.exe" @('schedule', 'health', 'daily', '03:30'); $cmdC = TaskCmd18
    Result 'sec18 A4: with SnapKit installed, a task made from anywhere points at Program Files\SnapKit' ($r.code -eq 0 -and $cmdC -eq $pf) "task command: $cmdC"
    Run $sk @('schedule', 'remove', 'health') | Out-Null
} else { Log "  (SnapKit not installed on this runner - A4 is covered by the full suite)" }

# ---- B. a planted vssapi.dll next to the engine is never loaded
Copy-Item "$env:WINDIR\System32\version.dll" "$lock18\vssapi.dll" -Force
$r = Run "$lock18\snapkit64.exe" @('create', 'T:', '--store', 'S:', '--desc', 'sec18-dll') $null 900
$lst = Run $sk @('list', '--store', 'S:'); $n18 = SnapNum $lst.out 'sec18-dll'
Result 'sec18 B1: a fake vssapi.dll next to the engine is ignored (the real one from System32 makes the snapshot)' ($r.code -eq 0 -and $n18) ($r.out -split "`n" | Select-Object -Last 2)
if ($n18) { Run $sk @('delete', "$n18", '--store', 'S:') | Out-Null }

# ---- C. winget
$wp = Run $sk @('winget-path')
$fakeDir = 'C:\sk18-path'; New-Item -ItemType Directory -Force $fakeDir | Out-Null; Copy-Item "$env:WINDIR\System32\whoami.exe" "$fakeDir\winget.exe" -Force
$la = "$env:TEMP\sk18-la"; Remove-Item $la -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force "$la\Microsoft\WindowsApps" | Out-Null
$oldPath = $env:PATH; $oldLa = $env:LOCALAPPDATA; Remove-Item Env:SK_WINGET -ErrorAction SilentlyContinue
try {
    $env:PATH = "$fakeDir;$oldPath"; $env:LOCALAPPDATA = $la
    $r1 = Run $sk @('winget-path')
    Copy-Item "$env:WINDIR\System32\whoami.exe" "$la\Microsoft\WindowsApps\winget.exe" -Force
    $r2 = Run $sk @('winget-path')
} finally { $env:PATH = $oldPath; $env:LOCALAPPDATA = $oldLa }
Result 'sec18 C1: a winget.exe on PATH is never used (only the App Installer link in the user''s WindowsApps)' ($r1.code -eq 0 -and $r1.out -notmatch 'sk18-path' -and $r2.out -match [regex]::Escape("$la\Microsoft\WindowsApps\winget.exe")) "PATH only: '$($r1.out)' / WindowsApps: '$($r2.out)'"
Log "  runner's own winget: $($wp.out)"
foreach ($d in $open18, $lock18, $fakeDir, $la) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }
