@echo off
rem Makes this PC trust the SnapKit self-signed certificate (removes "Unknown publisher").
rem Run as Administrator on each of your own/test PCs.
net session >nul 2>&1 || (echo Run as Administrator. & exit /b 1)
certutil -addstore -f Root "%~dp0SnapKit.cer"
certutil -addstore -f TrustedPublisher "%~dp0SnapKit.cer"
echo SnapKit certificate trusted on this PC.
