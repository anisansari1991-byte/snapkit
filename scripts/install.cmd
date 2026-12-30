@echo off
setlocal EnableDelayedExpansion
rem ==========================================================================
rem  SnapKit installer  -  run as Administrator on the target PC
rem  Usage:  install.cmd <drive-to-shrink> <store-size-GB> ["drives-to-protect"] [external-store-drive] [cross]
rem  Example: install.cmd C 150                 (protect C:, snapshots on the hidden partition)
rem           install.cmd C 150 "C:,D:"         (protect C: and D:)
rem           install.cmd C 2 "C:,D:" E         (snapshots on drive E: - second HDD / USB HDD)
rem           install.cmd C 60 "C:,D:" "" cross (2 disks: C: snapshots on D:'s disk, D: snapshots on the hidden part of C:'s disk)
rem  SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem  Needs in the same folder: snapkit32.exe, snapkit64.exe,
rem                            boot.wim + boot.sdi  (from build-winpe.cmd)
rem ==========================================================================
rem sec fix 2: never run a program from the current folder (it may be a folder a normal user can write)
set NoDefaultCurrentDirectoryInExePath=1
cd /d "%SystemRoot%\System32"
net session >nul 2>&1 || (echo Run this as Administrator. & exit /b 1)
if "%~2"=="" (echo Usage: install.cmd ^<drive-to-shrink^> ^<store-size-GB^> & exit /b 1)
rem take only the letter: "C", "C:" and "C:\" all mean drive C (never use %~d1, it resolves "C" against the current folder)
set ARG1=%~1
set SRC=%ARG1:~0,1%:
if not exist %SRC%\ (echo Drive %SRC% not found. & exit /b 1)
set PROTECT=%~3
if "%PROTECT%"=="" set PROTECT=%SRC%
set EXT=%~4
if not "%EXT%"=="" set EXT=%EXT:~0,1%
if not "%EXT%"=="" if not exist %EXT%:\ (echo Store drive %EXT%: not found. & exit /b 1)
set MODE=%~5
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

rem --- 1. the SNAPSTORE partition: REUSE the one an earlier install left, else shrink + create ----------------
rem sec fix 2: the diskpart script lives next to this script (SnapKitSetup: its private admin-only folder), never at a
rem fixed name in %TEMP% (C:\Windows\Temp when run as SYSTEM) where a normal user could swap it before diskpart reads it
set DP=%HERE%snapkit_dp_%RANDOM%%RANDOM%.txt
if exist "%DP%" del /f /q "%DP%"
rem reinstall fix (2026-12-23, real Win10 32-bit MBR VM): uninstall keeps the hidden store partition (snapshots are never
rem deleted without asking). A reinstall used to shrink C: again and then fail on MBR disks that were full with 4 primary
rem partitions (System Reserved + C: + Recovery + the old store). Now the old store is found (label SNAPSTORE, fixed disk,
rem the one on %SRC%'s disk first), given a letter for this install and used again: C: is not shrunk, no new partition.
set REUSEGUID=
for /f "tokens=1-7" %%a in ('call "%HERE%%EXE%" store-part find %SRC% --tsv 2^>nul') do if "%%a"=="found" set REUSEGUID=%%b
if not defined REUSEGUID goto :newstore
if not defined SK_REUSE_SAID "%HERE%%EXE%" store-part reuse-note %~2
echo Firmware: %FW%   Store letter (temporary): %LTR%:   Reusing the SnapKit store partition %REUSEGUID%
mountvol %LTR%: %REUSEGUID% || (echo Could not open the SnapKit store partition from the earlier install. & exit /b 2)
rem an older SnapKit still installed here: its boot entry goes, the new one is made in step 3 (never two entries)
set OLDGUID=
if exist "%ProgramFiles%\SnapKit\bootentry.txt" set /p OLDGUID=<"%ProgramFiles%\SnapKit\bootentry.txt"
if defined OLDGUID bcdedit /delete %OLDGUID% >nul 2>&1
goto :partok
:newstore
echo Firmware: %FW%   Store letter (temporary): %LTR%:   Shrinking %SRC% by %~2 GB
rem how the new partition is made on this disk (engine reads the partition table): primary | extended (MBR with 3 primary
rem partitions and no extended one: an extended partition in the freed space, the store as a logical drive in it, so the
rem disk keeps room for more drives) | logical (an extended partition exists and all 4 entries are used) | full (MBR with
rem 4 primary partitions: stop BEFORE shrinking, nothing is changed)
set PLAN=primary
for /f "tokens=1" %%a in ('call "%HERE%%EXE%" store-part plan %SRC% 2^>nul') do set PLAN=%%a
if /i "%PLAN%"=="full" goto :noroom
(
 echo select volume %SRC:~0,1%
 echo shrink desired=%SIZEMB% minimum=%SIZEMB%
) > "%DP%"
diskpart /s "%DP%" || (del /f /q "%DP%" 2>nul & echo diskpart could not shrink %SRC% - not enough free/movable space? & exit /b 2)
if /i "%PLAN%"=="extended" (
  (
   echo select volume %SRC:~0,1%
   echo create partition extended
   echo create partition logical
   echo format fs=ntfs label=SNAPSTORE quick
   echo assign letter=%LTR%
  ) > "%DP%"
  echo Creating the store partition ^(extended partition + logical drive^)...
  diskpart /s "%DP%"
  if not exist %LTR%:\ "%HERE%%EXE%" store-part drop-empty-extended %SRC% >nul 2>&1
)
for %%K in (primary logical) do (
 if not exist %LTR%:\ (
  (
   echo select volume %SRC:~0,1%
   echo create partition %%K
   echo format fs=ntfs label=SNAPSTORE quick
   echo assign letter=%LTR%
  ) > "%DP%"
  echo Creating the store partition ^(%%K^)...
  diskpart /s "%DP%"
 )
)
if exist %LTR%:\ goto :partok
(
 echo select volume %SRC:~0,1%
 echo extend
) > "%DP%"
diskpart /s "%DP%" >nul 2>&1
del /f /q "%DP%" 2>nul
echo.
echo The hidden SnapKit partition could not be created on this disk ^(see the diskpart lines above^). %SRC% got its
echo space back. Choose "Another drive" for snapshots instead ^(a second internal disk or a USB hard disk^).
exit /b 2
:noroom
del /f /q "%DP%" 2>nul
echo.
echo No room for the hidden SnapKit partition on this disk: it already has 4 main ^(primary^) partitions, the most
echo this kind of disk ^(MBR^) can have. Nothing was changed - %SRC% keeps all its space.
echo Choose "Another drive" for snapshots instead ^(a second internal disk or a USB hard disk^).
exit /b 7
:partok

rem --- 2. copy program + WinPE restore system ----------------------------
rem self-repair (2026-12-24): an installed SnapKit has a locked program folder (owner SYSTEM, read + run only) - the new
rem engine takes it over for this install; step 10 locks it again
if exist "%ProgramFiles%\SnapKit\" "%HERE%%EXE%" progfiles unlock --dir "%ProgramFiles%\SnapKit" >nul 2>&1
mkdir "%ProgramFiles%\SnapKit" 2>nul
copy /y "%HERE%snapkit32.exe" "%ProgramFiles%\SnapKit\" >nul
copy /y "%HERE%snapkit64.exe" "%ProgramFiles%\SnapKit\" >nul
if exist "%HERE%SnapKit.exe" copy /y "%HERE%SnapKit.exe" "%ProgramFiles%\SnapKit\" >nul
for %%F in (snapshot-now.cmd schedule-daily.cmd uninstall.cmd make-rescue-usb.cmd) do if exist "%HERE%%%F" copy /y "%HERE%%%F" "%ProgramFiles%\SnapKit\" >nul
rem sec fix 7 (H5): SnapKit no longer ships trust-cert.cmd / SnapKit.cer - remove copies an older SnapKit left here
for %%F in (trust-cert.cmd SnapKit.cer) do if exist "%ProgramFiles%\SnapKit\%%F" del /f /q "%ProgramFiles%\SnapKit\%%F"
mkdir %LTR%:\sources %LTR%:\boot %LTR%:\snapkit 2>nul
if not defined SK_WIM set SK_WIM=%HERE%boot.wim
if not defined SK_SDI set SK_SDI=%HERE%boot.sdi
copy /y "%SK_WIM%" %LTR%:\sources\boot.wim || (echo boot.wim missing - run build-winpe.cmd first & exit /b 3)
copy /y "%SK_SDI%" %LTR%:\boot\boot.sdi || exit /b 3
rem sec fix 9: version note of the restore image (engine / menus / PC key hashes), read by SnapKitSetup /update
if exist "%LTR%:\sources\snapkit-image.txt" del /f /q "%LTR%:\sources\snapkit-image.txt"
if defined SK_IMGMARK copy /y "%SK_IMGMARK%" %LTR%:\sources\snapkit-image.txt >nul

rem --- 3. boot menu entry "SnapKit Restore" -------------------------------
bcdedit /enum {ramdiskoptions} >nul 2>&1 || bcdedit /create {ramdiskoptions} /d "SnapKit Ramdisk" >nul
bcdedit /set {ramdiskoptions} ramdisksdidevice partition=%LTR%: >nul
bcdedit /set {ramdiskoptions} ramdisksdipath \boot\boot.sdi >nul
set GUID=
for /f "tokens=2 delims={}" %%G in ('bcdedit /create /d "SnapKit Restore - by Anis Ansari" /application osloader') do set GUID={%%G}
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
rem reinstall fix: a store used again already has the hidden partition type from its first install; only the temporary
rem letter goes (mountvol /D also clears it from the mount manager - diskpart "select volume" does not see a letter on a
rem hidden partition, run 51319103954)
if defined REUSEGUID (
  mountvol %LTR%: /D
  if exist %LTR%:\ (echo WARNING: could not remove the temporary letter %LTR%: of the store partition.) else (echo Store partition hidden.)
  del "%DP%" 2>nul
  goto :hidden
)
(
 echo select volume %LTR%
 echo remove letter=%LTR% noerr
 rem the disk can be GPT or MBR whatever the firmware is, so try both; NOERR lets the wrong one fail quietly
 echo set id=de94bba4-06d1-4d40-a16a-bfd50179d6ac override noerr
 echo set id=27 override noerr
 rem last line: GPT only (on MBR it is a syntax error, which ends the script - nothing comes after it)
 echo gpt attributes=0x8000000000000001
) > "%DP%"
diskpart /s "%DP%" > "%ProgramFiles%\SnapKit\hide-store.log" 2>&1
if exist %LTR%:\ (echo WARNING: could not hide the store partition %LTR%: - see %ProgramFiles%\SnapKit\hide-store.log) else (echo Store partition hidden.)
del "%DP%"
:hidden

rem --- 5. where snapshots go + which drives -----------------------------------
echo %PROTECT%>"%ProgramFiles%\SnapKit\drives.txt"
if not "%EXT%"=="" (
  "%ProgramFiles%\SnapKit\%EXE%" store-init %EXT%: --default || (echo Could not use %EXT%: as the snapshot store. & exit /b 6)
)
rem 0.5b cross-store (2 disks): each drive's snapshots live on the OTHER disk, so one dead disk never takes its own snapshots
if /i "%MODE%"=="cross" (
  "%ProgramFiles%\SnapKit\%EXE%" store-plan %PROTECT% --init --apply || echo WARNING: cross-store plan could not be applied - every drive uses the hidden store.
)

rem sec fix 1 (C1 + C2): %ProgramData%\SnapKit, the licence folder and every store (hidden SNAPSTORE included) -> SYSTEM + Administrators only
"%ProgramFiles%\SnapKit\%EXE%" secure >nul || echo WARNING: SnapKit could not protect all of its folders - run "snapkit secure" as Administrator.
rem sec fix 7 (H5): Windows must NOT trust the SnapKit signing certificate. An older SnapKit added it to Root and
rem TrustedPublisher; remove exactly that certificate (other certificates are never touched). Nothing is ever added.
"%ProgramFiles%\SnapKit\%EXE%" cert-clean || echo WARNING: the old SnapKit certificate could not be removed - run "snapkit cert-clean" as Administrator.

rem --- 6. "Apps and Features" entry -------------------------------------------
set ARP=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SnapKit
reg add "%ARP%" /f /v DisplayName /d "SnapKit - Snapshot and Restore" >nul
reg add "%ARP%" /f /v DisplayVersion /d "0.7" >nul
reg add "%ARP%" /f /v Publisher /d "Anis Ansari" >nul
reg add "%ARP%" /f /v Contact /d "anis.ansari1991@gmail.com" >nul
reg add "%ARP%" /f /v HelpLink /d "mailto:anis.ansari1991@gmail.com" >nul
reg add "%ARP%" /f /v Comments /d "Developed by Anis Ansari" >nul
reg add "%ARP%" /f /v InstallLocation /d "%ProgramFiles%\SnapKit" >nul
reg add "%ARP%" /f /v UninstallString /d "\"%ComSpec%\" /c \"\"%ProgramFiles%\SnapKit\uninstall.cmd\"\"" >nul
reg add "%ARP%" /f /v NoModify /t REG_DWORD /d 1 >nul
reg add "%ARP%" /f /v NoRepair /t REG_DWORD /d 1 >nul

rem --- 7. licence: the 15-day trial starts now, BEFORE the first snapshot, so a failed first snapshot never keeps the
rem      trial from starting (a reinstall on the same PC never restarts it). A setup that stops before this script (exit 3:
rem      nothing installed) runs no licence command at all, so it never starts or touches the trial.
"%ProgramFiles%\SnapKit\%EXE%" license init 2>&1
if not "%SK_LICENSE_KEY%"=="" "%ProgramFiles%\SnapKit\%EXE%" license activate "%SK_LICENSE_KEY%" || echo WARNING: the activation key was not accepted - SnapKit runs as a trial.
rem 0.7 F2: light daily check (online activation confirm + signed automatic updates), background priority
"%ProgramFiles%\SnapKit\%EXE%" online task on >nul 2>&1
rem --- first snapshot ---------------------------------------------------
echo.
echo Taking the first snapshot of %PROTECT% ...
"%ProgramFiles%\SnapKit\%EXE%" create %PROTECT% --desc "First snapshot after install"
set SKRC=%errorlevel%
if %SKRC% GEQ 80 if %SKRC% LEQ 89 (
  echo.
  echo SnapKit is installed, but it is not activated on this PC ^(trial ended^). Open SnapKit and press "Activate SnapKit".
  goto :afterfirst
)
rem vss writers fix (2026-12-23): the REAL reason of a failed first snapshot (the engine keeps it in last-snapshot.txt);
rem "store too small" only when writing to the store really ran out of space. The install is NOT undone and the rest of
rem the steps below still run (weekly verify, health check, console agent; setup then adds the daily snapshot task).
set FIRSTFAIL=
if not %SKRC%==0 (
  set FIRSTFAIL=1
  echo.
  echo WARNING: SnapKit is installed, but the first snapshot was not taken ^(code %SKRC%^).
  "%ProgramFiles%\SnapKit\%EXE%" snapshot-why
  echo SnapKit works: open SnapKit and press "Take snapshot now". The daily snapshot still runs.
)
:afterfirst
rem --- 8. weekly verify + daily disk health check (Task Scheduler, SYSTEM, low priority, not on battery) ---
"%ProgramFiles%\SnapKit\%EXE%" schedule verify weekly SUN 12:00 >nul || echo WARNING: weekly verify task not registered.
"%ProgramFiles%\SnapKit\%EXE%" schedule health daily 12:30 >nul || echo WARNING: disk health task not registered.
rem --- 9. office console agent (sec fix 13): OFF until "Allow an office console" is pressed; an update keeps it on only while a console is paired
"%ProgramFiles%\SnapKit\%EXE%" agent refresh >nul || echo WARNING: office console agent state not checked.
rem --- 10. self-repair (2026-12-24): sealed clean copies of the program files (hidden SnapKit partition + %ProgramData%),
rem      then the program folder is locked: owner SYSTEM, Administrators + Users read + run only
rem      New 4 real PC fix: a virus changed installed files right after they were copied, so sealing the INSTALLED files
rem      refused them. Now sealed from SnapKitSetup's own checked copy (SK_SEAL_SRC, files named ^<name^>.sealed) and the
rem      files next to this script first, by the engine next to this script; the installed files are only the last place.
set SEALFROM=
if defined SK_SEAL_SRC set SEALFROM=--from "%SK_SEAL_SRC%"
"%HERE%%EXE%" progfiles seal --dir "%ProgramFiles%\SnapKit" %SEALFROM% --from "%HERE%." || echo WARNING: not all sealed copies of the program files were made - SnapKit makes the missing ones at its next check.
"%HERE%%EXE%" progfiles lock --dir "%ProgramFiles%\SnapKit" || echo WARNING: the SnapKit program folder could not be locked ^(see the reason above^) - SnapKit locks it again at its next check.
echo.
echo Installed. Boot menu now shows "SnapKit Restore" for 5 seconds at every start.
if defined FIRSTFAIL exit /b 5
exit /b 0
