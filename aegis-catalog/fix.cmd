@echo off
rem Copy a repair project to a fresh folder and walk it through scan, repair, tests and approval.
rem   fix.cmd                              any project
rem   fix.cmd cwe772                       one family
rem   fix.cmd cwe89\02-fstring-in-the-call  one project
set CATALOG=%~dp0
set "AEGIS_ROOT=%~dp0..\aegis-workspace"
cd /d "%AEGIS_ROOT%"
"%AEGIS_ROOT%\.venv\Scripts\python.exe" -m benchmark.catalog.run_repair_project --catalog "%CATALOG%." %*
