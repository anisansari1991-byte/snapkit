@echo off
setlocal EnableDelayedExpansion
rem ==========================================================================
rem  Makes a SnapKit Rescue USB (pendrive or USB hard disk). Run as Administrator.
rem  Developed by Anis Ansari - anis.ansari1991@gmail.com
rem  Usage:  make-rescue-usb.cmd <disk#> [--default-store] [--yes]
rem    disk#            the USB disk number (shown when you run it without arguments)
rem    --default-store  disks of 16 GB+ also get an NTFS "SNAPDATA" part for snapshots;
rem                     this makes it the place new snapshots are saved
rem  THE WHOLE USB DISK IS ERASED. Boot from it when the PC's hard disk has failed.
rem ==========================================================================
rem sec fix 2: never run a program from the current folder (it may be a folder a normal user can write)
set NoDefaultCurrentDirectoryInExePath=1
cd /d "%SystemRoot%\System32"
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
set EXE=snapkit32.exe
set BOOTEFI=bootia32.efi
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" (set EXE=snapkit64.exe& set BOOTEFI=bootx64.efi)
if defined PROCESSOR_ARCHITEW6432 (set EXE=snapkit64.exe& set BOOTEFI=bootx64.efi)
set SK="%~dp0%EXE%"
if "%~1"=="" (
  %SK% disks
  echo.
  echo Usage: make-rescue-usb.cmd ^<disk#^> [--default-store]
  exit /b 1
)
set DISK=%~1
set FIX=
set DEF=
set YES=
for %%A in (%*) do (
  if /i "%%~A"=="--fixed-ok" set FIX=--fixed-ok
  if /i "%%~A"=="--default-store" set DEF=--default
  if /i "%%~A"=="--yes" set YES=1
)
set SIZE_MB=
for /f "tokens=1,* delims==" %%a in ('%SK% checkdisk %DISK% --usb %FIX%') do if "%%a"=="SIZE_MB" set SIZE_MB=%%b
%SK% checkdisk %DISK% --usb %FIX% >nul 2>&1 || (%SK% checkdisk %DISK% --usb %FIX% & exit /b 2)
if not defined SIZE_MB (echo Could not read the disk size. & exit /b 2)
if not defined YES (
  set OKW=
  set /p OKW=ALL DATA on disk %DISK% will be erased. Type ERASE to continue: 
  if /i not "!OKW!"=="ERASE" (echo Cancelled. & exit /b 1)
)
set RL=
set QL=
for %%L in (R Q P O N M L K J I H) do if not exist %%L:\ (if not defined RL (set RL=%%L) else if not defined QL set QL=%%L)
set SPLIT=
if %SIZE_MB% GEQ 16000 set SPLIT=1

rem sec fix 2: diskpart script in an admin-only folder, random name, not in %TEMP%. Self-repair (2026-12-24): the program
rem folder is read-only now, so %ProgramData%\SnapKit (SYSTEM + Administrators only, sec fix 1)
if not exist "%ProgramData%\SnapKit\" mkdir "%ProgramData%\SnapKit"
set DP=%ProgramData%\SnapKit\sk_usb_dp_%RANDOM%%RANDOM%.txt
if exist "%DP%" del /f /q "%DP%"
(
 echo select disk %DISK%
 echo clean
 echo convert mbr
 if defined SPLIT (echo create partition primary size=2048) else (echo create partition primary)
 echo format quick fs=fat32 label=SKRESCUE
 echo active
 echo assign letter=%RL%
 if defined SPLIT echo create partition primary
 if defined SPLIT echo format quick fs=ntfs label=SNAPDATA
 if defined SPLIT echo assign letter=%QL%
) > "%DP%"
echo [1/4] Preparing the USB disk ...
diskpart /s "%DP%" || (echo diskpart failed. & exit /b 3)
del "%DP%"
if not exist %RL%:\ (echo USB partition not found. & exit /b 3)

echo [2/4] Copying the restore system ...
%SK% copy-boot %RL%: || exit /b 4

echo [3/4] Writing boot files (UEFI + BIOS) ...
bcdboot %SystemRoot% /s %RL%: /f ALL >nul 2>&1 || bcdboot %SystemRoot% /s %RL%: || (echo bcdboot failed. & exit /b 5)
if not exist %RL%:\EFI\Boot\%BOOTEFI% if exist %RL%:\EFI\Microsoft\Boot\bootmgfw.efi (
  mkdir %RL%:\EFI\Boot 2>nul
  copy /y %RL%:\EFI\Microsoft\Boot\bootmgfw.efi %RL%:\EFI\Boot\%BOOTEFI% >nul
)
call :fixbcd "%RL%:\Boot\BCD" \windows\system32\boot\winload.exe
call :fixbcd "%RL%:\EFI\Microsoft\Boot\BCD" \windows\system32\boot\winload.efi

echo [4/4] Finishing ...
if defined SPLIT (
  %SK% store-init %QL%: %DEF%
  echo Drive %QL%: SNAPDATA on this USB can hold snapshots.
)
echo SnapKit Rescue - Developed by Anis Ansari> %RL%:\SnapKit-Rescue.txt
echo.
echo Rescue USB ready on disk %DISK% (%RL%:). Keep it safe.
echo If the hard disk fails: fit the new disk, boot from this USB, choose N in the menu.
exit /b 0

:fixbcd
set ST=%~1
if not exist "%ST%" exit /b 0
bcdedit /store "%ST%" /delete {default} /f >nul 2>&1
bcdedit /store "%ST%" /create {ramdiskoptions} /d "SnapKit Ramdisk" >nul 2>&1
bcdedit /store "%ST%" /set {ramdiskoptions} ramdisksdidevice boot >nul
bcdedit /store "%ST%" /set {ramdiskoptions} ramdisksdipath \boot\boot.sdi >nul
set G=
for /f "tokens=2 delims={}" %%G in ('bcdedit /store "%ST%" /create /d "SnapKit Rescue - by Anis Ansari" /application osloader') do set G={%%G}
if not defined G (echo Could not create the boot entry in %ST% & exit /b 1)
bcdedit /store "%ST%" /set %G% device ramdisk=[boot]\sources\boot.wim,{ramdiskoptions} >nul
bcdedit /store "%ST%" /set %G% osdevice ramdisk=[boot]\sources\boot.wim,{ramdiskoptions} >nul
bcdedit /store "%ST%" /set %G% path %~2 >nul
bcdedit /store "%ST%" /set %G% systemroot \windows >nul
bcdedit /store "%ST%" /set %G% winpe yes >nul
bcdedit /store "%ST%" /set %G% detecthal yes >nul
bcdedit /store "%ST%" /default %G% >nul
bcdedit /store "%ST%" /displayorder %G% >nul
bcdedit /store "%ST%" /timeout 3 >nul
exit /b 0
