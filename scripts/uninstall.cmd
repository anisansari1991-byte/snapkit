@echo off
rem Removes the boot entry and the scheduled task. The SNAPSTORE partition is left in place
rem (delete it in Disk Management and extend your drive if you want the space back).
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
set /p GUID=<"%ProgramFiles%\SnapKit\bootentry.txt"
if defined GUID bcdedit /delete %GUID%
schtasks /delete /f /tn "SnapKit Daily Snapshot" 2>nul
rmdir /s /q "%ProgramFiles%\SnapKit"
echo SnapKit removed.
