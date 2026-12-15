@echo off
setlocal EnableDelayedExpansion
rem Text menu of "SnapKit Restore" (boot entry, Rescue USB). Since 0.6 it opens only when the picture screen (skboot.exe,
rem started by restore-start.cmd) cannot start - the automatic fallback.
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem If a restore password is set, it is asked before restore, new-disk rescue and the command prompt.
:menu
set SK_PASSWORD=
cls
echo ==============================================================
echo                 SnapKit  -  Restore Menu
echo        Developed by Anis Ansari  -  anis.ansari1991@gmail.com
echo ==============================================================
snapkit.exe list
echo.
echo   [number]  restore that snapshot onto its own drive
echo   N         NEW disk: restore Windows onto a new / replaced hard disk
echo   H         NEW PC: fix a restored Windows for different hardware (disk drivers, boot)
echo   D         show disks
echo   C         command prompt
echo   R         reboot without changes
echo.
set CH=
set /p CH=Choice: 
if /i "%CH%"=="R" wpeutil reboot
if /i "%CH%"=="C" (call :pwgate && (set SK_PASSWORD=& cmd) & goto menu)
if /i "%CH%"=="D" (snapkit.exe disks & pause & goto menu)
if /i "%CH%"=="N" (call :pwgate && call rescue.cmd & pause & goto menu)
if /i "%CH%"=="H" (call :pwgate && call :hwfix & goto menu)
if "%CH%"=="" goto menu
echo.
echo   Restore mode for snapshot %CH%:
echo     F  Full restore - whole drive back to the snapshot, FAST (only changed parts are written)  [Enter]
echo     A  Full restore - write ALL parts of the drive (slower, same result)
echo     D  Restore DELETED files only - copy back just the files missing now (nothing is overwritten)
echo     X  back to the menu
set MODE=
set /p MODE=Mode: 
if /i "%MODE%"=="X" goto menu
if /i "%MODE%"=="D" goto deleted
set SKX=
if /i "%MODE%"=="A" set SKX=--full
call :pwgate || goto menu
snapkit.exe restore %CH% --target auto %SKX%
set SK_PASSWORD=
echo.
pause
set /p RB=Reboot now? (Y/N): 
if /i "%RB%"=="Y" wpeutil reboot
goto menu

rem ---- (B) restore deleted files only: preview, then copy back only what is missing (never overwrites)
:deleted
call :pwgate || goto menu
snapkit.exe restore-deleted %CH% --preview
set OKD=
set /p OKD=Copy these files back to their places? (Y/N): 
if /i "%OKD%"=="Y" snapkit.exe restore-deleted %CH% --yes
set SK_PASSWORD=
pause
goto menu

rem ---- H: restored Windows on DIFFERENT hardware: plan first (dry run), then apply after Y
rem Windows version and 32/64-bit never change; Windows 7 needs a driver folder for NVMe / USB 3.
:hwfix
set SK_PASSWORD=
echo.
snapkit.exe hwfix list
echo.
set HWD=
set /p HWD=Drive of the restored Windows - Enter = find it automatically: 
if not defined HWD set HWD=auto
set HWDRV=
set /p HWDRV=Driver folder for the new PC, e.g. E:\drivers - Enter = none: 
set SKX=
if defined HWDRV set SKX=--drivers "%HWDRV%"
snapkit.exe hwfix %HWD% %SKX% --dryrun
if errorlevel 1 (pause & exit /b 1)
set OKH=
set /p OKH=Apply these changes? (Y/N): 
if /i "%OKH%"=="Y" snapkit.exe hwfix %HWD% %SKX% --yes
pause
exit /b 0

rem ---- restore password gate: sets SK_PASSWORD=hex:... for snapkit.exe (needed to open encrypted snapshots)
:pwgate
set SK_PASSWORD=
set SKPW=
for /f "delims=" %%p in ('snapkit.exe password prompt') do set "SKPW=%%p"
if not defined SKPW (echo Wrong restore password. & pause & exit /b 1)
if /i "%SKPW%"=="NOPASS" (set SKPW=& exit /b 0)
set "SK_PASSWORD=%SKPW%"
set SKPW=
exit /b 0
