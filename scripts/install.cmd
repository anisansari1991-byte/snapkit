@echo off
setlocal EnableDelayedExpansion
rem ==========================================================================
rem  SnapKit installer  -  run as Administrator on the target PC
rem  Usage:  install.cmd <drive-to-shrink> <store-size-GB>
rem  Example: install.cmd C 150
rem  Needs in the same folder: snapkit32.exe, snapkit64.exe,
rem                            boot.wim + boot.sdi  (from build-winpe.cmd)
rem ==========================================================================
net session >nul 2>&1 || (echo Run this as Administrator. & exit /b 1)
if "%~2"=="" (echo Usage: install.cmd ^<drive-to-shrink^> ^<store-size-GB^> & exit /b 1)
rem take only the letter: "C", "C:" and "C:\" all mean drive C (never use %~d1, it resolves "C" against the current folder)
set ARG1=%~1
set SRC=%ARG1:~0,1%:
if not exist %SRC%\ (echo Drive %SRC% not found. & exit /b 1)
set SIZEMB=%~2
set /a SIZEMB=SIZEMB*1024
set HERE=%~dp0
set LTR=S
for %%L in (S T U V W R Q P O N M) do if not exist %%L:\ (set LTR=%%L& goto :gotletter)
:gotletter

rem --- bitness ------------------------------------------------------------
set EXE=snapkit32.exe
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set EXE=snapkit64.exe
if defined PROCESSOR_ARCHITEW6432 set EXE=snapkit64.exe

rem --- firmware (UEFI or legacy BIOS) -------------------------------------
set FW=BIOS
bcdedit /enum {current} | find /i "winload.efi" >nul && set FW=UEFI
echo Firmware: %FW%   Store letter (temporary): %LTR%:   Shrinking %SRC% by %~2 GB

rem --- 1. shrink + create SNAPSTORE partition ----------------------------
set DP=%TEMP%\snapkit_dp.txt
(
 echo select volume %SRC:~0,1%
 echo shrink desired=%SIZEMB% minimum=%SIZEMB%
 echo create partition primary
 echo format fs=ntfs label=SNAPSTORE quick
 echo assign letter=%LTR%
) > "%DP%"
diskpart /s "%DP%" || (echo diskpart failed - not enough free/movable space? & exit /b 2)
if not exist %LTR%:\ (echo Store partition was not created. & exit /b 2)

rem --- 2. copy program + WinPE restore system ----------------------------
mkdir "%ProgramFiles%\SnapKit" 2>nul
copy /y "%HERE%snapkit32.exe" "%ProgramFiles%\SnapKit\" >nul
copy /y "%HERE%snapkit64.exe" "%ProgramFiles%\SnapKit\" >nul
for %%F in (snapshot-now.cmd schedule-daily.cmd uninstall.cmd trust-cert.cmd SnapKit.cer) do if exist "%HERE%%%F" copy /y "%HERE%%%F" "%ProgramFiles%\SnapKit\" >nul
mkdir %LTR%:\sources %LTR%:\boot %LTR%:\snapkit 2>nul
if not defined SK_WIM set SK_WIM=%HERE%boot.wim
if not defined SK_SDI set SK_SDI=%HERE%boot.sdi
copy /y "%SK_WIM%" %LTR%:\sources\boot.wim || (echo boot.wim missing - run build-winpe.cmd first & exit /b 3)
copy /y "%SK_SDI%" %LTR%:\boot\boot.sdi || exit /b 3

rem --- 3. boot menu entry "SnapKit Restore" -------------------------------
bcdedit /enum {ramdiskoptions} >nul 2>&1 || bcdedit /create {ramdiskoptions} /d "SnapKit Ramdisk" >nul
bcdedit /set {ramdiskoptions} ramdisksdidevice partition=%LTR%: >nul
bcdedit /set {ramdiskoptions} ramdisksdipath \boot\boot.sdi >nul
set GUID=
for /f "tokens=2 delims={}" %%G in ('bcdedit /create /d "SnapKit Restore" /application osloader') do set GUID={%%G}
if not defined GUID (echo Could not create boot entry. & exit /b 4)
bcdedit /set %GUID% device ramdisk=[%LTR%:]\sources\boot.wim,{ramdiskoptions} >nul
bcdedit /set %GUID% osdevice ramdisk=[%LTR%:]\sources\boot.wim,{ramdiskoptions} >nul
if "%FW%"=="UEFI" (bcdedit /set %GUID% path \windows\system32\boot\winload.efi >nul) else (bcdedit /set %GUID% path \windows\system32\boot\winload.exe >nul)
bcdedit /set %GUID% systemroot \windows >nul
bcdedit /set %GUID% winpe yes >nul
bcdedit /set %GUID% detecthal yes >nul
bcdedit /displayorder %GUID% /addlast >nul
bcdedit /timeout 5 >nul
echo %GUID%>"%ProgramFiles%\SnapKit\bootentry.txt"

rem --- 4. hide the store partition ----------------------------------------
(
 echo select volume %LTR%
 echo remove letter=%LTR% noerr
 rem the disk can be GPT or MBR whatever the firmware is, so try both; NOERR lets the wrong one fail quietly
 echo set id=de94bba4-06d1-4d40-a16a-bfd50179d6ac override noerr
 echo set id=27 override noerr
 rem last line: GPT only (on MBR it is a syntax error, which ends the script - nothing comes after it)
 echo gpt attributes=0x8000000000000001
) > "%DP%"
diskpart /s "%DP%" > "%TEMP%\snapkit_hide.log" 2>&1
if exist %LTR%:\ (echo WARNING: could not hide the store partition %LTR%: - see %TEMP%\snapkit_hide.log) else (echo Store partition hidden.)
del "%DP%"

rem --- 5. first snapshot ---------------------------------------------------
echo.
echo Taking the first snapshot of %SRC% ...
"%ProgramFiles%\SnapKit\%EXE%" create %SRC% --keep 5 --desc "First snapshot after install"
if errorlevel 1 (
  echo.
  echo WARNING: SnapKit is installed but the first snapshot FAILED - most likely the store is too small.
  echo Run uninstall.cmd, then install again with a bigger store.
  exit /b 5
)
echo.
echo Installed. Boot menu now shows "SnapKit Restore" for 5 seconds at every start.
exit /b 0
