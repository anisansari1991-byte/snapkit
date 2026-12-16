@echo off
setlocal EnableExtensions DisableDelayedExpansion
rem Text menu of "SnapKit Restore" (boot entry, Rescue USB). Since 0.6 it opens only when the picture screen (skboot.exe,
rem started by restore-start.cmd) cannot start - the automatic fallback.
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem If a restore password is set, it is asked before restore, new-disk rescue and the command prompt.
rem sec fix 3 (audit H3c): nothing typed here is ever read by cmd itself or put into a command line. Every answer is
rem read by the engine (snapkit menu-ask), which prints only a checked token: a snapshot number, one letter, a drive like
rem E:, or a plain folder path (letters, digits, space _ - . \). Anything else is refused ("Not a valid choice").
rem sec fix 3 (H3a): the command prompt (C) needs the restore password or, when none is set, a technician unlock code
rem (snapkit boot-unlock gate). Test hooks: SK_ENGINE=<engine exe>, SK_REBOOT=<command>.
rem sec fix 5 (audit H2): before a restore the snapshot's seal is checked (snapkit trust-check). A snapshot changed outside
rem SnapKit is refused; one without this PC's seal (older SnapKit / another PC) is used only after the user types YES.
set "SK=snapkit.exe"
if defined SK_ENGINE set "SK=%SK_ENGINE%"
set "RB=wpeutil reboot"
if defined SK_REBOOT set "RB=%SK_REBOOT%"
:menu
set SK_PASSWORD=
cls
echo ==============================================================
echo                 SnapKit  -  Restore Menu
echo        Developed by Anis Ansari  -  anis.ansari1991@gmail.com
echo ==============================================================
call "%SK%" list
echo.
echo   [number]  restore that snapshot onto its own drive
echo   N         NEW disk: restore Windows onto a new / replaced hard disk
echo   H         NEW PC: fix a restored Windows for different hardware (disk drivers, boot)
echo   D         show disks
echo   C         command prompt (technicians only - locked)
echo   R         reboot without changes
echo.
set CH=
for /f "delims=" %%c in ('call "%SK%" menu-ask choice') do set "CH=%%c"
if not defined CH set CH=EOF
if "%CH%"=="EOF" exit /b 0
if "%CH%"=="EMPTY" goto menu
if "%CH%"=="BAD" (echo   Not a valid choice. Type a snapshot number or one of the letters shown. & call :waitkey & goto menu)
if "%CH%"=="R" (%RB% & goto menu)
if "%CH%"=="C" goto cmdline
if "%CH%"=="D" (call "%SK%" disks & call :waitkey & goto menu)
if "%CH%"=="N" (call :pwgate && call rescue.cmd & call :waitkey & goto menu)
if "%CH%"=="H" (call :pwgate && call :hwfix & goto menu)
rem only a snapshot number is left (menu-ask prints digits only)
echo.
echo   Restore mode for snapshot %CH%:
echo     F  Full restore - whole drive back to the snapshot, FAST (only changed parts are written)  [Enter]
echo     A  Full restore - write ALL parts of the drive (slower, same result)
echo     D  Restore DELETED files only - copy back just the files missing now (nothing is overwritten)
echo     X  back to the menu
set MODE=
for /f "delims=" %%m in ('call "%SK%" menu-ask mode') do set "MODE=%%m"
if not defined MODE goto menu
if "%MODE%"=="EOF" exit /b 0
if "%MODE%"=="X" goto menu
if "%MODE%"=="BAD" (echo   Not a valid choice. & call :waitkey & goto menu)
if "%MODE%"=="D" goto deleted
set SKX=
if "%MODE%"=="A" set SKX=--full
call :pwgate || goto menu
call :sealgate || goto menu
echo.
echo   ALL DATA ON THE DRIVE OF SNAPSHOT %CH% WILL BE REPLACED.
set OKR=
for /f "delims=" %%y in ('call "%SK%" menu-ask confirm') do set "OKR=%%y"
if not "%OKR%"=="YES" (echo   Cancelled. & set SK_PASSWORD=& call :waitkey & goto menu)
call "%SK%" restore %CH% --target auto %SKX% %SKT% --yes
set SK_PASSWORD=
set SKT=
echo.
call :waitkey
set RBQ=
for /f "delims=" %%y in ('call "%SK%" menu-ask yn "Reboot now? Y or N: "') do set "RBQ=%%y"
if "%RBQ%"=="Y" %RB%
goto menu

rem ---- (B) restore deleted files only: preview, then copy back only what is missing (never overwrites)
:deleted
call :pwgate || goto menu
call :sealgate || goto menu
call "%SK%" restore-deleted %CH% --preview %SKT%
set OKD=
for /f "delims=" %%y in ('call "%SK%" menu-ask yn "Copy these files back to their places? Y or N: "') do set "OKD=%%y"
if "%OKD%"=="Y" call "%SK%" restore-deleted %CH% %SKT% --yes
set SK_PASSWORD=
set SKT=
call :waitkey
goto menu

rem ---- C: command prompt - only after the restore password or a technician unlock code (sec fix 3, H3a)
:cmdline
call "%SK%" boot-unlock gate
if errorlevel 1 (echo   The command prompt stays locked. & call :waitkey & goto menu)
echo.
echo   Command prompt (technician). Type EXIT to go back to the SnapKit menu.
cmd.exe /k prompt SnapKit$G
goto menu

rem ---- H: restored Windows on DIFFERENT hardware: plan first (dry run), then apply after Y
rem Windows version and 32/64-bit never change; Windows 7 needs a driver folder for NVMe / USB 3.
:hwfix
set SK_PASSWORD=
echo.
call "%SK%" hwfix list
echo.
set HWD=
for /f "delims=" %%d in ('call "%SK%" menu-ask drive "Drive of the restored Windows - Enter = find it automatically: "') do set "HWD=%%d"
if not defined HWD exit /b 1
if "%HWD%"=="BAD" (echo   Not a drive letter. & call :waitkey & exit /b 1)
if "%HWD%"=="EOF" exit /b 1
set HWDRV=
for /f "delims=" %%d in ('call "%SK%" menu-ask folder "Driver folder for the new PC, e.g. E:\drivers - Enter = none: "') do set "HWDRV=%%d"
if "%HWDRV%"=="BAD" (echo   Not a plain folder path. & call :waitkey & exit /b 1)
if "%HWDRV%"=="EOF" exit /b 1
if "%HWDRV%"=="EMPTY" set HWDRV=
set SKX=
if defined HWDRV set SKX=--drivers "%HWDRV%"
call "%SK%" hwfix %HWD% %SKX% --dryrun
if errorlevel 1 (call :waitkey & exit /b 1)
set OKH=
for /f "delims=" %%y in ('call "%SK%" menu-ask yn "Apply these changes? Y or N: "') do set "OKH=%%y"
if "%OKH%"=="Y" call "%SK%" hwfix %HWD% %SKX% --yes
call :waitkey
exit /b 0

rem ---- wait for Enter (read by the engine, one line)
:waitkey
call "%SK%" menu-ask pause >nul
exit /b 0

rem ---- sec fix 5 (H2): seal gate for snapshot %CH%. 0 = go on (SKT=--trust-unverified when the user confirmed), 1 = stop
:sealgate
set SKT=
call "%SK%" trust-check %CH% >nul
if errorlevel 48 exit /b 0
if errorlevel 47 (echo   Snapshot %CH% was CHANGED outside SnapKit. It will not be used - choose another snapshot. & call :waitkey & exit /b 1)
if errorlevel 46 goto sealask
exit /b 0
:sealask
echo.
echo   Snapshot %CH% has NO SEAL from this PC (made by an older SnapKit or on another PC).
echo   SnapKit cannot prove that nobody changed it. Use it only if this disk was always in safe hands.
set OKT=
for /f "delims=" %%y in ('call "%SK%" menu-ask confirm') do set "OKT=%%y"
if not "%OKT%"=="YES" (echo   Cancelled. & call :waitkey & exit /b 1)
set SKT=--trust-unverified
exit /b 0

rem ---- restore password gate: sets SK_PASSWORD=hex:... for snapkit.exe (needed to open encrypted snapshots)
:pwgate
set SK_PASSWORD=
set SKPW=
for /f "delims=" %%p in ('call "%SK%" password prompt') do set "SKPW=%%p"
if not defined SKPW (echo Wrong restore password. & call :waitkey & exit /b 1)
if /i "%SKPW%"=="NOPASS" (set SKPW=& exit /b 0)
set "SK_PASSWORD=%SKPW%"
set SKPW=
exit /b 0
