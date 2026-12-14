@echo off
setlocal EnableDelayedExpansion
rem Runs automatically inside the WinPE "SnapKit Restore" boot entry and on the SnapKit Rescue USB.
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
