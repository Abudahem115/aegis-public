@echo off
rem Show one labelling row: label.cmd 1
set "AEGIS_ROOT=%~dp0..\..\aegis-workspace"
set "PYTHONPATH=%AEGIS_ROOT%"
"%AEGIS_ROOT%\.venv\Scripts\python.exe" -P -m benchmark.independent_cve.show_labeling_pair %*
