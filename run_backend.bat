@echo off
cd /d "%~dp0"
if not exist venv\Scripts\python.exe python -m venv venv || goto fail
venv\Scripts\python -m pip install -r requirements.txt || goto fail
venv\Scripts\python -m uvicorn main:app --app-dir backend --host 127.0.0.1 --port 8765
exit /b %errorlevel%
:fail
echo Backend setup failed. Read the message above.
pause
exit /b 1
