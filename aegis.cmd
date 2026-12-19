@echo off
rem Run the AEGis engine in this checkout, from any directory:
rem
rem   aegis scan C:\path\to\project --fix
rem
rem An installed aegis.exe runs whichever checkout its virtual environment was
rem installed from, which need not be this one. This runs the code beside this
rem file instead. Set AEGIS_PYTHON to choose the interpreter; otherwise a .venv
rem beside this file is used, then the one a .aegis\worktrees checkout shares
rem with its main checkout, then python on PATH.
setlocal
set "AEGIS_ROOT=%~dp0"
if not defined AEGIS_PYTHON if exist "%AEGIS_ROOT%.venv\Scripts\python.exe" set "AEGIS_PYTHON=%AEGIS_ROOT%.venv\Scripts\python.exe"
if not defined AEGIS_PYTHON if exist "%AEGIS_ROOT%..\..\..\.venv\Scripts\python.exe" set "AEGIS_PYTHON=%AEGIS_ROOT%..\..\..\.venv\Scripts\python.exe"
if not defined AEGIS_PYTHON set "AEGIS_PYTHON=python"
rem -P keeps the current directory off sys.path, so a directory that happens
rem to hold another checkout cannot shadow this one.
set "PYTHONPATH=%AEGIS_ROOT%"
"%AEGIS_PYTHON%" -P -m local.cli %*
exit /b %ERRORLEVEL%
