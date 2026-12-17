@echo off
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem Removes the boot entry, the scheduled tasks (snapshot, weekly verify, health check) and the program. Snapshot stores (the hidden SNAPSTORE
rem partition and any USB / second-disk store) are left in place so no snapshot is lost.
setlocal
rem sec fix 2: never run a program from the current folder (it may be a folder a normal user can write)
set NoDefaultCurrentDirectoryInExePath=1
cd /d "%SystemRoot%\System32"
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
set /p GUID=<"%ProgramFiles%\SnapKit\bootentry.txt"
if defined GUID bcdedit /delete %GUID%
set EXE=%ProgramFiles%\SnapKit\snapkit32.exe
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set EXE=%ProgramFiles%\SnapKit\snapkit64.exe
if defined PROCESSOR_ARCHITEW6432 set EXE=%ProgramFiles%\SnapKit\snapkit64.exe
if exist "%EXE%" "%EXE%" schedule remove all >nul 2>&1
if exist "%EXE%" "%EXE%" agent off >nul 2>&1
rem sec fix 7 (H5): remove the SnapKit certificate an older SnapKit made Windows trust (exactly that one, nothing else)
if exist "%EXE%" "%EXE%" cert-clean
if not exist "%EXE%" for %%S in (Root TrustedPublisher) do certutil -delstore %%S 38f97e4a6f8a85ae8be75db3a1dc1654788d67df >nul 2>&1
netsh advfirewall firewall delete rule name="SnapKit LAN Agent" >nul 2>&1
for %%T in ("SnapKit Daily Snapshot" "SnapKit Weekly Verify" "SnapKit Health Check" "SnapKit LAN Agent" "SnapKit Online Check") do schtasks /delete /f /tn %%T >nul 2>&1
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit" /f >nul 2>&1
rem gui pass 2: the "SnapKit" shortcuts made by setup (Start menu + desktop)
del /f /q "%ProgramData%\Microsoft\Windows\Start Menu\Programs\SnapKit.lnk" >nul 2>&1
if defined PUBLIC del /f /q "%PUBLIC%\Desktop\SnapKit.lnk" >nul 2>&1
if exist "%ProgramData%\SnapKit" rmdir /s /q "%ProgramData%\SnapKit"
cd /d "%SystemRoot%\System32"
rmdir /s /q "%ProgramFiles%\SnapKit"
echo SnapKit removed.
