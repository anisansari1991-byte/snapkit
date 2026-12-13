@echo off
setlocal EnableDelayedExpansion
rem Runs automatically inside the WinPE "SnapKit Restore" boot entry.
:menu
cls
echo ==============================================
echo            SnapKit  -  Restore Menu
echo ==============================================
snapkit.exe list
echo.
echo   [number]  restore that snapshot
echo   C         command prompt
echo   R         reboot without changes
echo.
set CH=
set /p CH=Choice: 
if /i "%CH%"=="R" wpeutil reboot
if /i "%CH%"=="C" (cmd & goto menu)
if "%CH%"=="" goto menu
snapkit.exe restore %CH% --target auto
echo.
pause
set /p RB=Reboot now? (Y/N): 
if /i "%RB%"=="Y" wpeutil reboot
goto menu
