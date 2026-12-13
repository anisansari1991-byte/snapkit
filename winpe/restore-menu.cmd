@echo off
setlocal EnableDelayedExpansion
rem Runs automatically inside the WinPE "SnapKit Restore" boot entry and on the SnapKit Rescue USB.
:menu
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
if /i "%CH%"=="C" (cmd & goto menu)
if /i "%CH%"=="D" (snapkit.exe disks & pause & goto menu)
if /i "%CH%"=="N" (call rescue.cmd & pause & goto menu)
if "%CH%"=="" goto menu
snapkit.exe restore %CH% --target auto
echo.
pause
set /p RB=Reboot now? (Y/N): 
if /i "%RB%"=="Y" wpeutil reboot
goto menu
