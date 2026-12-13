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
set ARCH=%~1
if "%ARCH%"=="" set ARCH=amd64
set EXE=snapkit64.exe
if /i "%ARCH%"=="x86" set EXE=snapkit32.exe
set WORK=C:\SnapKitPE_%ARCH%
set HERE=%~dp0
if exist "%WORK%" rmdir /s /q "%WORK%"
call copype %ARCH% "%WORK%" || exit /b 1
dism /Mount-Image /ImageFile:"%WORK%\media\sources\boot.wim" /Index:1 /MountDir:"%WORK%\mount" || exit /b 1
copy /y "%HERE%..\bin\%EXE%" "%WORK%\mount\Windows\System32\snapkit.exe"
copy /y "%HERE%restore-menu.cmd" "%WORK%\mount\Windows\System32\restore-menu.cmd"
copy /y "%HERE%rescue.cmd" "%WORK%\mount\Windows\System32\rescue.cmd"
(
 echo wpeinit
 echo restore-menu.cmd
) > "%WORK%\mount\Windows\System32\startnet.cmd"
dism /Unmount-Image /MountDir:"%WORK%\mount" /Commit || exit /b 1
mkdir "%HERE%..\dist\%ARCH%" 2>nul
copy /y "%WORK%\media\sources\boot.wim" "%HERE%..\dist\%ARCH%\boot.wim"
copy /y "%WORK%\media\Boot\boot.sdi"    "%HERE%..\dist\%ARCH%\boot.sdi"
echo Done: dist\%ARCH%\boot.wim and boot.sdi
