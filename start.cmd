@echo off
rem Starts Watchfloor and opens it in your browser. Close this window to stop it.
cd /d "%~dp0"
start "" http://localhost:7788
node server.mjs %*
pause
