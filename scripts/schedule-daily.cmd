@echo off
rem SnapKit - Developed by Anis Ansari - anis.ansari1991@gmail.com
rem Daily automatic snapshot of the protected drives (drives.txt) at the given time (default 13:00).
rem Runs as SYSTEM at low CPU + I/O priority, does not start on battery and pauses if the laptop goes on battery.
rem Usage: schedule-daily.cmd [HH:MM | off]
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
set T=%~1
if "%T%"=="" set T=13:00
set EXE=%~dp0snapkit32.exe
if /i "%PROCESSOR_ARCHITECTURE%"=="AMD64" set EXE=%~dp0snapkit64.exe
if defined PROCESSOR_ARCHITEW6432 set EXE=%~dp0snapkit64.exe
if /i "%T%"=="off" ("%EXE%" schedule remove snapshot & exit /b)
"%EXE%" schedule snapshot daily %T%
