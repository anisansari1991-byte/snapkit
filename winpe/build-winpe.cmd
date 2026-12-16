@echo off
rem ==========================================================================
rem  SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem  Builds boot.wim + boot.sdi for the restore menu.  Run on YOUR dev PC once.
rem  Needs (free from Microsoft): Windows ADK + "Windows PE add-on".
rem    x64 : any current ADK
rem    x86 : ADK for Windows 10 version 2004 (last one with 32-bit WinPE)
rem  Open "Deployment and Imaging Tools Environment" as Administrator, then:
rem      build-winpe.cmd amd64      or      build-winpe.cmd x86
rem ==========================================================================
setlocal
set NoDefaultCurrentDirectoryInExePath=1
set ARCH=%~1
if "%ARCH%"=="" set ARCH=amd64
set EXE=snapkit64.exe
set BOOT=skboot64.exe
if /i "%ARCH%"=="x86" (set EXE=snapkit32.exe& set BOOT=skboot32.exe)
set HERE=%~dp0
rem sec fix 2 (audit H1): never the old fixed C:\SnapKitPE_<arch> (a normal user could make it first, or edit the mounted
rem image there, since new folders in C:\ give Authenticated Users write access). A NEW folder with a random name in
rem %SystemRoot%\Temp, made admin-only (SYSTEM + Administrators, protected) before anything goes into it; mkdir fails
rem if the name exists. Deleted at the end, also after a failure (the image is unmounted with /Discard first).
set WROOT=
for /l %%i in (1,1,8) do if not defined WROOT call :mkwork
if not defined WROOT (echo Could not create a private work folder in %SystemRoot%\Temp. & exit /b 1)
set WORK=%WROOT%\pe
call copype %ARCH% "%WORK%" || goto :fail
dism /Mount-Image /ImageFile:"%WORK%\media\sources\boot.wim" /Index:1 /MountDir:"%WORK%\mount" || goto :fail
set MOUNTED=1
copy /y "%HERE%..\bin\%EXE%" "%WORK%\mount\Windows\System32\snapkit.exe"
copy /y "%HERE%restore-menu.cmd" "%WORK%\mount\Windows\System32\restore-menu.cmd"
copy /y "%HERE%rescue.cmd" "%WORK%\mount\Windows\System32\rescue.cmd"
rem 0.6: simple picture screen (skboot.exe) + its starter; the text menu above stays as the automatic fallback
set BOOTSRC=%HERE%..\out\%BOOT%
if not exist "%BOOTSRC%" set BOOTSRC=%HERE%..\bin\%BOOT%
copy /y "%BOOTSRC%" "%WORK%\mount\Windows\System32\skboot.exe"
copy /y "%HERE%restore-start.cmd" "%WORK%\mount\Windows\System32\restore-start.cmd"
rem Arabic letters: the ADK font package where it exists, plus this PC's own Arabic-capable fonts (loaded privately by skboot)
set OCS=%WinPERoot%\%ARCH%\WinPE_OCs
if exist "%OCS%\WinPE-FontSupport-WinRE.cab" dism /Image:"%WORK%\mount" /Add-Package /PackagePath:"%OCS%\WinPE-FontSupport-WinRE.cab"
mkdir "%WORK%\mount\Windows\System32\SnapKitFonts" 2>nul
for %%f in (segoeui.ttf segoeuib.ttf tahoma.ttf tahomabd.ttf arial.ttf) do if exist "%WINDIR%\Fonts\%%f" copy /y "%WINDIR%\Fonts\%%f" "%WORK%\mount\Windows\System32\SnapKitFonts\" >nul
rem sec fix 3 (H3a): winpeshl.ini starts the restore screen with "cmd /c", so leaving it (Ctrl+C) restarts the PC instead of
rem leaving an open SYSTEM command prompt (startnet.cmd runs inside an open "cmd /k" window). The command prompt is only
rem reachable through the restore password or a technician unlock code. This image has no PC key (it is built for any PC):
rem setup adds the key of each PC when it installs from it.
(
 echo [LaunchApps]
 echo %%SYSTEMROOT%%\System32\wpeinit.exe
 echo %%SYSTEMROOT%%\System32\cmd.exe, /c %%SYSTEMROOT%%\System32\restore-start.cmd
) > "%WORK%\mount\Windows\System32\winpeshl.ini"
dism /Unmount-Image /MountDir:"%WORK%\mount" /Commit || goto :fail
set MOUNTED=
mkdir "%HERE%..\dist\%ARCH%" 2>nul
copy /y "%WORK%\media\sources\boot.wim" "%HERE%..\dist\%ARCH%\boot.wim" || goto :fail
copy /y "%WORK%\media\Boot\boot.sdi"    "%HERE%..\dist\%ARCH%\boot.sdi" || goto :fail
rmdir /s /q "%WROOT%"
echo Done: dist\%ARCH%\boot.wim and boot.sdi
exit /b 0

:fail
if defined MOUNTED dism /Unmount-Image /MountDir:"%WORK%\mount" /Discard
rmdir /s /q "%WROOT%" 2>nul
echo Build failed - nothing was written to dist.
exit /b 1

:mkwork
set W=%SystemRoot%\Temp\SnapKitPE-%RANDOM%%RANDOM%%RANDOM%%RANDOM%
mkdir "%W%" 2>nul || exit /b 0
icacls "%W%" /setowner *S-1-5-32-544 >nul 2>&1
icacls "%W%" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F >nul || (rmdir "%W%" & exit /b 0)
set WROOT=%W%
exit /b 0
