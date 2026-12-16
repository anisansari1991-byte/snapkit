@echo off
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem Take a snapshot now (old ones are thinned by the retention setting: smart 7 daily / 4 weekly / 12 monthly).
rem Usage: snapshot-now.cmd [drives|auto] ["description"]
rem   no drive / auto = the drives chosen in setup (drives.txt), e.g. C:,D:
setlocal
rem sec fix 2: never run a program from the current folder (it may be a folder a normal user can write)
set NoDefaultCurrentDirectoryInExePath=1
set D=%~1
if /i "%D%"=="auto" set D=
if "%D%"=="" if exist "%~dp0drives.txt" set /p D=<"%~dp0drives.txt"
if "%D%"=="" set D=C:
set EXE=%~dp0snapkit32.exe
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set EXE=%~dp0snapkit64.exe
if defined PROCESSOR_ARCHITEW6432 set EXE=%~dp0snapkit64.exe
"%EXE%" create %D% --desc "%~2"
