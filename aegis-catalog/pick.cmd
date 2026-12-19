@echo off
rem Pick a random sample from this catalog and scan it with AEGis.
rem   pick.cmd                 any family
rem   pick.cmd CWE-89          one family
set CATALOG=%~dp0
set "AEGIS_ROOT=%~dp0..\aegis-workspace"
cd /d "%AEGIS_ROOT%"
"%AEGIS_ROOT%\.venv\Scripts\python.exe" -m benchmark.catalog.pick_random_sample --catalog "%CATALOG%." %*
