@echo off
rem Put every repair project back as it was before any repair was approved.
robocopy "%~dp0.pristine\repair-variants" "%~dp0repair-variants" /MIR /NFL /NDL /NJH /NJS /NP >nul
if %ERRORLEVEL% GEQ 8 (echo Reset failed. & exit /b 1)
echo All 35 repair projects are back to their original, vulnerable state.
