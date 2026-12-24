@echo off
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem Removes the boot entry, the scheduled tasks (snapshot, weekly verify, health check) and the program.
rem Snapshots: KEPT by default (the hidden SNAPSTORE partition and any USB / second-disk store stay, and this PC's keys stay in
rem %ProgramData%\SnapKit, so a later install uses the same store again and its snapshots still open and restore).
rem reinstall fix (2026-12-23): when run from Apps and Features (a window), SnapKit asks (English + Arabic) whether to also
rem delete all snapshots and give the space back to C: - "keep" is the default, a second window confirms the delete.
rem   uninstall.cmd                     ask in a window (no window when run by a script: keep)
rem   uninstall.cmd /keep               keep the snapshots, do not ask
rem   uninstall.cmd /delete-snapshots   delete the hidden SnapKit partition and every snapshot on it, C: gets the space back
setlocal
rem sec fix 2: never run a program from the current folder (it may be a folder a normal user can write)
set NoDefaultCurrentDirectoryInExePath=1
cd /d "%SystemRoot%\System32"
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
set EXE=%ProgramFiles%\SnapKit\snapkit32.exe
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set EXE=%ProgramFiles%\SnapKit\snapkit64.exe
if defined PROCESSOR_ARCHITEW6432 set EXE=%ProgramFiles%\SnapKit\snapkit64.exe
set DELSNAP=
if /i "%~1"=="/keep" set DELSNAP=0
if /i "%~1"=="/delete-snapshots" set DELSNAP=1
if not defined DELSNAP (
  set DELSNAP=0
  if exist "%EXE%" (
    "%EXE%" store-part ask-uninstall
    if errorlevel 10 set DELSNAP=1
  )
)
rem self-repair (2026-12-24): the sealed copies of the program files go, and the locked program folder (owner SYSTEM, read +
rem run only) is opened again so it can be removed at the end (without the engine: icacls takes it back for Administrators)
if exist "%EXE%" "%EXE%" progfiles unseal >nul 2>&1
if exist "%EXE%" "%EXE%" progfiles unlock >nul 2>&1
if not exist "%EXE%" icacls "%ProgramFiles%\SnapKit" /setowner *S-1-5-32-544 /t /c /q >nul 2>&1
if not exist "%EXE%" icacls "%ProgramFiles%\SnapKit" /reset /t /c /q >nul 2>&1
set GUID=
if exist "%ProgramFiles%\SnapKit\bootentry.txt" set /p GUID=<"%ProgramFiles%\SnapKit\bootentry.txt"
if defined GUID bcdedit /delete %GUID%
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
rem the snapshots: delete them (only when chosen) or say clearly that they were kept and how to remove them later
if "%DELSNAP%"=="1" if exist "%EXE%" "%EXE%" store-part delete --yes
if "%DELSNAP%"=="1" if exist "%EXE%" call :delrc
if not "%DELSNAP%"=="1" if exist "%EXE%" "%EXE%" store-part kept
rem %ProgramData%\SnapKit: everything goes when the snapshots were deleted; when they are kept, this PC's keys stay
rem (machine.key = PC key that seals the snapshots and registers the store, recovery.key + auth.dat + auth.gen = restore
rem password and encrypted snapshots), so the next install opens the same snapshots without asking to trust them again
if exist "%ProgramData%\SnapKit" (
  if "%DELSNAP%"=="1" (
    rmdir /s /q "%ProgramData%\SnapKit"
  ) else (
    for /d %%D in ("%ProgramData%\SnapKit\*") do rmdir /s /q "%%D"
    for /f "delims=" %%F in ('dir /b /a-d "%ProgramData%\SnapKit" 2^>nul') do (
      if /i not "%%F"=="machine.key" if /i not "%%F"=="recovery.key" if /i not "%%F"=="auth.dat" if /i not "%%F"=="auth.gen" if /i not "%%F"=="security.v1" del /f /q /a "%ProgramData%\SnapKit\%%F"
    )
  )
)
rem the last line removes this script too: "(goto)" ends the script first and the rest of the SAME line still runs, so cmd
rem never reads the deleted file again (run 51321023880: "The system cannot find the path specified", exit 1)
(goto) 2>nul & cd /d "%SystemRoot%\System32" & ver >nul & rmdir /s /q "%ProgramFiles%\SnapKit" & echo SnapKit removed.
:delrc
rem the SnapKit partition is still there (the delete failed): keep this PC's keys too, the snapshots still need them
"%EXE%" store-part find --tsv >nul 2>&1
if not errorlevel 3 set DELSNAP=0
exit /b 0
