@echo off
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem Daily automatic snapshot of the protected drives (drives.txt) at the given time (default 13:00), runs as SYSTEM.
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
set T=%~1
if "%T%"=="" set T=13:00
schtasks /create /f /tn "SnapKit Daily Snapshot" /sc daily /st %T% /ru SYSTEM /rl HIGHEST /tr "\"%ProgramFiles%\SnapKit\snapshot-now.cmd\" auto \"Daily auto\""
