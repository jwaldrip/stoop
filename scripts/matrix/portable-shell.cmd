@echo off
"C:\Program Files\Git\bin\bash.exe" "%GITHUB_WORKSPACE%\scripts\matrix\portable-shell.sh" %*
exit /b %ERRORLEVEL%
