# sec fix 21 (audit L8) - "snapkit info" output is safe for the rescue script:
#  - text values (file, letter, label, parent) never carry line breaks or " & | < > ^ % ! (replaced by _);
#  - winpe\rescue.cmd takes only FILE, LETTER, SIZE_MB and DATE from it, so a crafted line like TRUST_UNVERIFIED=1 or
#    PASSWORD=... can never set a script variable.
# Dot-sourced by run-tests.ps1 (TSEC list). Needs the smoke disks T: (data) + S: (store).
Log "---- sec fix 21: info output safe for cmd, rescue.cmd takes only the values it needs"
$old21 = (Get-Volume -DriveLetter T).FileSystemLabel
Set-Volume -DriveLetter T -NewFileSystemLabel 'X&Y^Z%Q!W'
$r = Run $sk @('create', 'T:', '--store', 'S:', '--desc', 'sec21-label') $null 600
$l = Run $sk @('list', '--store', 'S:'); $n21 = SnapNum $l.out 'sec21-label'
$i = Run $sk @('info', "$n21", '--store', 'S:')
$lab = @(($i.out -split "`n") | Where-Object { $_ -like 'LABEL=*' })
$bad = @(($i.out -split "`n") | Where-Object { $_ -match '[&|<>^%!"]' })
Result 'sec21 A1: a volume label with & ^ % ! is printed with _ instead (LABEL=X_Y_Z_Q_W), no line in info has cmd characters' ($n21 -and $lab.Count -eq 1 -and $lab[0] -eq 'LABEL=X_Y_Z_Q_W' -and $bad.Count -eq 0) "$lab / $($bad -join ' ')"
if ($n21) { Run $sk @('delete', "$n21", '--store', 'S:') | Out-Null }
Set-Volume -DriveLetter T -NewFileSystemLabel $old21

# rescue.cmd: run its real "snapkit info" line against a fake engine that prints extra lines
$line = @(Get-Content (Join-Path $root 'winpe\rescue.cmd') | Where-Object { $_ -match "^for /f .*info %SNAP%" })
$d21 = 'C:\sk21'; Remove-Item $d21 -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force $d21 | Out-Null
Set-Content "$d21\fake.cmd" -Encoding ascii -Value @('@echo off', 'echo FILE=S:\snapkit\T_1.ski', 'echo LETTER=C:', 'echo SIZE_MB=100', 'echo DATE=2026-12-17', 'echo TRUST_UNVERIFIED=1', 'echo PASSWORD=evil', 'echo EXE=evil.exe')
Set-Content "$d21\t.cmd" -Encoding ascii -Value @('@echo off', 'setlocal enabledelayedexpansion', "set SK=$d21\fake.cmd", 'set SNAP=1', 'set SK_TRUST_UNVERIFIED=', 'set SK_PASSWORD=', 'set SK_EXE=', $line[0], 'echo F=[%SK_FILE%] L=[%SK_LETTER%] S=[%SK_SIZE_MB%] D=[%SK_DATE%] T=[%SK_TRUST_UNVERIFIED%] P=[%SK_PASSWORD%] E=[%SK_EXE%]')
$o = Run "$env:WINDIR\System32\cmd.exe" @('/d', '/c', "$d21\t.cmd")
$txt = $o.out -join ' '
Result 'sec21 B1: rescue.cmd takes FILE / LETTER / SIZE_MB / DATE from info and nothing else (TRUST_UNVERIFIED, PASSWORD, EXE stay empty)' ($line.Count -eq 1 -and $txt -match 'F=\[S:\\snapkit\\T_1\.ski\] L=\[C:\] S=\[100\] D=\[2026-12-17\] T=\[\] P=\[\] E=\[\]') $txt
Remove-Item $d21 -Recurse -Force -ErrorAction SilentlyContinue
