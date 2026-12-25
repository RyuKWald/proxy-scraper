@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto use_python
py -3 search.py
goto done
:use_python
python search.py
:done
pause
