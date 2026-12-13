@echo off
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem Removes the boot entry, the scheduled task and the program. Snapshot stores (the hidden SNAPSTORE
rem partition and any USB / second-disk store) are left in place so no snapshot is lost.
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
set /p GUID=<"%ProgramFiles%\SnapKit\bootentry.txt"
if defined GUID bcdedit /delete %GUID%
schtasks /delete /f /tn "SnapKit Daily Snapshot" 2>nul
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit" /f >nul 2>&1
if exist "%ProgramData%\SnapKit" rmdir /s /q "%ProgramData%\SnapKit"
cd /d "%TEMP%"
rmdir /s /q "%ProgramFiles%\SnapKit"
echo SnapKit removed.
