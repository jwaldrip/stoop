@echo off
setlocal
set "MSYS2_ARG_CONV_EXCL=*"
set "STOOP_BASH=%ProgramFiles%\Git\bin\bash.exe"
if not exist "%STOOP_BASH%" set "STOOP_BASH=bash"
"%STOOP_BASH%" "%~dp0stoop" %*
exit /b %errorlevel%
