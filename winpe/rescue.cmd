@echo off
setlocal EnableDelayedExpansion
rem ==========================================================================
rem  SnapKit Rescue - put a snapshot back onto a NEW / replaced hard disk
rem  Developed by Anis Ansari - anis.ansari1991@gmail.com
rem  Runs from the restore menu (option N) on the Rescue USB or the boot menu.
rem  Usage:  rescue.cmd                          (asks everything)
rem          rescue.cmd /auto <snapshot#|file> <disk#>   (no questions, for scripts)
rem  The new disk is ERASED. Snapshots must be on another disk (USB HDD / 2nd HDD).
rem ==========================================================================
set SK=snapkit.exe
if defined SK_EXE set SK="%SK_EXE%"
set AUTO=
set SNAP=
set DISK=
if /i "%~1"=="/auto" (set AUTO=1& set SNAP=%~2& set DISK=%~3)
rem restore password (skipped when the restore menu already asked, or when none is set)
set SKPW=
if not defined SK_PASSWORD for /f "delims=" %%p in ('%SK% password prompt') do set "SKPW=%%p"
if not defined SK_PASSWORD if not defined SKPW goto nopass
if /i "%SKPW%"=="NOPASS" set SKPW=
if defined SKPW set "SK_PASSWORD=%SKPW%"
set SKPW=
echo.
echo ===================== SnapKit Rescue - new disk =====================
echo        Developed by Anis Ansari  -  anis.ansari1991@gmail.com
echo.
if not defined AUTO (
  %SK% list
  echo.
  for /f "delims=" %%n in ('call %SK% menu-ask number "Snapshot number to put on the new disk - normally the C: one: "') do set "SNAP=%%n"
)
rem sec fix 3 (H3c): typed answers are read by the engine (menu-ask), which prints digits only - never cmd syntax
if "%SNAP%"=="" exit /b 1
if not defined AUTO for %%v in (BAD EMPTY EOF) do if "!SNAP!"=="%%v" (echo Not a snapshot number. & exit /b 1)
if defined AUTO for /f "delims=0123456789" %%x in ("!SNAP!") do if not exist "!SNAP!" (echo Not a snapshot number or file. & exit /b 1)
set SK_SIZE_MB=
set SK_FILE=
rem sec fix 21 (L8): only the four values this script needs are taken from "snapkit info" (never SK_TRUST_UNVERIFIED etc.)
for /f "tokens=1,* delims==" %%a in ('%SK% info %SNAP%') do for %%k in (FILE LETTER SIZE_MB DATE) do if /i "%%a"=="%%k" set "SK_%%a=%%b"
if not defined SK_SIZE_MB (echo Snapshot %SNAP% not found. & exit /b 2)
rem sec fix 5 (audit H2): a changed snapshot is refused; one without this PC's seal only after YES (or SK_TRUST_UNVERIFIED=1,
rem set by the boot screen after its own confirmation)
%SK% trust-check "%SK_FILE%" >nul
if errorlevel 48 goto sealok
if errorlevel 47 (echo Snapshot %SNAP% was CHANGED outside SnapKit - it will not be used. & exit /b 47)
if errorlevel 46 goto sealask
goto sealok
:sealask
if "%SK_TRUST_UNVERIFIED%"=="1" goto sealok
if defined AUTO (echo Snapshot %SNAP% has no seal from this PC - not used in /auto mode. & exit /b 46)
echo.
echo Snapshot %SNAP% has NO SEAL from this PC (made by an older SnapKit or on another PC).
echo SnapKit cannot prove that nobody changed it. Use it only if this disk was always in safe hands.
set OKT=
for /f "delims=" %%y in ('call %SK% menu-ask confirm') do set "OKT=%%y"
if not "!OKT!"=="YES" (echo Cancelled. & exit /b 1)
set SK_TRUST_UNVERIFIED=1
:sealok
set /a NEED=SK_SIZE_MB+400
echo Snapshot: %SK_LETTER% %SK_DATE%  (drive size %SK_SIZE_MB% MB)
if not defined AUTO (
  echo.
  %SK% disks
  echo.
  for /f "delims=" %%n in ('call %SK% menu-ask number "Disk number of the NEW disk - it will be ERASED: "') do set "DISK=%%n"
)
if "%DISK%"=="" exit /b 1
for /f "delims=0123456789" %%x in ("!DISK!") do (echo Not a disk number. & exit /b 1)
%SK% checkdisk %DISK% --need %NEED% || exit /b 3
if not defined AUTO (
  set OKW=
  for /f "delims=" %%y in ('call %SK% menu-ask erase "Type ERASE to wipe the new disk and restore onto it: "') do set "OKW=%%y"
  if not "!OKW!"=="ERASE" (echo Cancelled. & exit /b 1)
)

rem --- firmware of this PC: the new disk is laid out for it ---------------
set FW=%SK_FW%
if not defined FW (
  wpeutil UpdateBootInfo >nul 2>&1
  for /f "tokens=3" %%t in ('reg query HKLM\System\CurrentControlSet\Control /v PEFirmwareType 2^>nul') do set PEFW=%%t
)
if not defined FW if "%PEFW%"=="0x2" set FW=UEFI
if not defined FW if "%PEFW%"=="0x1" set FW=BIOS
if not defined FW (
  bcdedit /enum {current} 2>nul | find /i "winload.efi" >nul
  if errorlevel 1 (set FW=BIOS) else (set FW=UEFI)
)
echo Firmware: %FW%

rem --- free drive letters ----------------------------------------------
set WL=
set SL=
for %%L in (W V U T R Q P O N M L K J) do if not exist %%L:\ (if not defined WL (set WL=%%L) else if not defined SL set SL=%%L)

rem --- 1. partition the new disk --------------------------------------
set DP=%TEMP%\sk_rescue_dp.txt
if "%FW%"=="UEFI" (
 (
  echo select disk %DISK%
  echo clean
  echo convert gpt
  echo create partition efi size=260
  echo format quick fs=fat32 label=System
  echo assign letter=%SL%
  echo create partition msr size=16
  echo create partition primary
  echo format quick fs=ntfs label=Windows
  echo assign letter=%WL%
 ) > "%DP%"
) else (
 (
  echo select disk %DISK%
  echo clean
  echo convert mbr
  echo create partition primary
  echo format quick fs=ntfs label=Windows
  echo active
  echo assign letter=%WL%
 ) > "%DP%"
)
echo [1/4] Preparing disk %DISK% ...
diskpart /s "%DP%" || (echo diskpart failed. & exit /b 4)
if not exist %WL%:\ (echo New partition not found. & exit /b 4)

rem --- 2. restore ---------------------------------------------------------
echo [2/4] Restoring %SK_LETTER% onto the new disk ...
%SK% restore "%SK_FILE%" --target %WL%: --yes --full || (echo Restore failed. & exit /b 5)

rem --- 3. use the whole disk ---------------------------------------------
echo [3/4] Growing the drive to the full disk ...
(
 echo select volume %WL%
 echo extend filesystem
) > "%DP%"
diskpart /s "%DP%" >nul 2>&1

rem --- 4. make it bootable (only when the snapshot is a Windows drive) ----------
if exist %WL%:\Windows\System32\config\SYSTEM (
  echo [4/4] Writing boot files ...
  if "%FW%"=="UEFI" (
    bcdboot %WL%:\Windows /s %SL%: /f UEFI || bcdboot %WL%:\Windows /s %SL%:
  ) else (
    bcdboot %WL%:\Windows /s %WL%: /f BIOS || bcdboot %WL%:\Windows /s %WL%:
  )
  if errorlevel 1 (echo WARNING: boot files could not be written. & exit /b 6)
  if "%FW%"=="UEFI" (
    (echo select volume %SL%& echo remove letter=%SL%) > "%DP%"
    diskpart /s "%DP%" >nul 2>&1
  )
  echo.
  echo Done. Remove the USB and restart. After Windows starts, run SnapKitSetup
  echo again to bring back the hidden store and the "SnapKit Restore" boot menu.
  echo If this is a DIFFERENT PC and Windows does not start, choose H in the menu
  echo - fix for new hardware: disk drivers, boot files.
) else (
  echo [4/4] Not a Windows drive - no boot files needed.
  if "%FW%"=="UEFI" (
    (echo select volume %SL%& echo remove letter=%SL%) > "%DP%"
    diskpart /s "%DP%" >nul 2>&1
  )
  echo Done. The data is on drive %WL%: of the new disk.
)
del "%DP%" 2>nul
exit /b 0

:nopass
echo Wrong or missing restore password.
exit /b 20
