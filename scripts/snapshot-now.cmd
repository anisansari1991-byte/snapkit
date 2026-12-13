@echo off
rem Take a snapshot of C: now (keeps the newest 5). Usage: snapshot-now.cmd [drive] ["description"]
set D=%~1
if "%D%"=="" set D=C:
set EXE=%~dp0snapkit32.exe
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set EXE=%~dp0snapkit64.exe
if defined PROCESSOR_ARCHITEW6432 set EXE=%~dp0snapkit64.exe
"%EXE%" create %D% --keep 5 --desc "%~2"
