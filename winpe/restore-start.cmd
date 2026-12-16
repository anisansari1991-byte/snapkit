@echo off
setlocal
rem ==========================================================================
rem  SnapKit Restore - start-up of the restore system (WinPE / WinRE)
rem  SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem  Started by winpeshl.ini / startnet.cmd for the "SnapKit Restore" boot entry, the Rescue USB, the boot hotkey
rem  and the boot-fail rescue. Opens the simple picture screen (skboot.exe). When it cannot start (missing,
rem  crashed, no display), the old text menu (restore-menu.cmd) opens instead - so a restore is always possible.
rem  skboot exit codes: 10 restart, 11 turn off, 12 command prompt (skboot opened it only after the restore password or,
rem  when none is set, a technician unlock code - sec fix 3), anything else -> text menu (whose command prompt has the same gate)
rem  Runs as "cmd /c" from winpeshl.ini: Ctrl+C here ends the restore system (restart), it never leaves an open prompt.
rem  Test hooks: SK_BOOTGUI=<exe>, SK_MENU=<script>, SK_REBOOT / SK_POWEROFF=<command>, SK_ONCE=1 (one round only)
rem ==========================================================================
set "HERE=%~dp0"
set "GUI=%SK_BOOTGUI%"
if not defined GUI set "GUI=%HERE%skboot.exe"
set "MENU=%SK_MENU%"
if not defined MENU set "MENU=%HERE%restore-menu.cmd"
set "RB=%SK_REBOOT%"
if not defined RB set "RB=wpeutil reboot"
set "PO=%SK_POWEROFF%"
if not defined PO set "PO=wpeutil shutdown"
:gui
set RC=none
if not exist "%GUI%" goto text
start "" /wait "%GUI%" --boot
set RC=%errorlevel%
echo SnapKit boot screen exit code %RC%
if "%RC%"=="10" goto reboot
if "%RC%"=="11" goto poweroff
if "%RC%"=="12" goto cmdline
:text
echo.
echo   The picture screen could not start (code %RC%). Opening the text menu.
echo   SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
call "%MENU%"
if defined SK_ONCE exit /b 13
goto gui
:reboot
%RB%
if defined SK_ONCE exit /b 10
goto gui
:poweroff
%PO%
if defined SK_ONCE exit /b 11
goto gui
:cmdline
echo.
echo   Command prompt. Type EXIT to go back to the SnapKit Restore screen.
cd /d %SystemDrive%\
cmd.exe /k prompt SnapKit$G
if defined SK_ONCE exit /b 12
goto gui
