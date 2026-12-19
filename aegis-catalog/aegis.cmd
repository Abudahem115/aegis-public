@echo off
rem Run `aegis` from this folder with the main AEGis checkout.
set "AEGIS_ROOT=%~dp0..\aegis-workspace"
call "%AEGIS_ROOT%\aegis.cmd" %*
exit /b %ERRORLEVEL%
