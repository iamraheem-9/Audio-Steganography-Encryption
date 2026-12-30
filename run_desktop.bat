@echo off
cd /d "%~dp0"
if not exist venv\Scripts\python.exe python -m venv venv || goto fail
venv\Scripts\python -m pip install -r backend\requirements.txt -r requirements-desktop.txt || goto fail
venv\Scripts\python desktop.py || goto fail
exit /b 0
:fail
echo Something went wrong. Read the message above.
pause
exit /b 1
