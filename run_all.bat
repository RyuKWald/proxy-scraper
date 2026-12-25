@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto use_python
py -3 search.py
if errorlevel 1 goto failed
py -3 sort.py
goto done
:use_python
python search.py
if errorlevel 1 goto failed
python sort.py
goto done
:failed
echo.
echo One of the steps failed. Check the messages above.
:done
pause
